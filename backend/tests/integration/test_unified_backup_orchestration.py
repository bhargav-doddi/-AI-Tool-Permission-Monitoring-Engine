import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import create_engine, inspect, select

from permission_monitor.audit.chain import append_event, verify_chain
from permission_monitor.audit.checkpoints import AuditCheckpointStore, _key_id
from permission_monitor.audit.ledger_backup import LedgerBackupError
from permission_monitor.storage.backup import (
    PG_CUSTOM_DUMP_MAGIC,
    BackupResult,
    BackupToolError,
    encrypt_file_authenticated,
    generate_test_backup_keypair,
    key_fingerprint,
    save_private_key_pem,
    save_public_key_pem,
    validate_backup_database_url,
)
from permission_monitor.storage.backup_orchestrator import (
    BackupInventoryEntry,
    CoordinatedBackupError,
    CoordinatedPartialFailureError,
    LocalEncryptedStagingStore,
    LocalSimulatedOffHostStore,
    RetentionPolicy,
    build_integrity_report,
    evaluate_retention_policy,
    restore_coordinated_backup,
    run_coordinated_backup,
    verify_coordinated_backup,
)
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import AuditEvent, Role, User, UserRole

BACKEND = Path(__file__).resolve().parents[2]


def _write_encrypted_ed25519_key(path: Path, key: Ed25519PrivateKey, password: str) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode("utf-8")),
        )
    )


def _write_trusted_keyring(path: Path, keys: list[Ed25519PrivateKey]) -> None:
    entries: dict[str, str] = {}
    for k in keys:
        pub = k.public_key()
        pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        entries[_key_id(pub)] = base64.b64encode(pem).decode("ascii")
    path.write_text(json.dumps({"keys": entries}, sort_keys=True, indent=2), encoding="utf-8")


def _setup_ledger_source(tmp_path: Path):
    db_path = tmp_path / "ledger-src.sqlite3"
    engine = make_engine(f"sqlite:///{db_path.as_posix()}")
    initialize_database(engine)

    ledger_dir = tmp_path / "ext-ledger"
    ledger_dir.mkdir()
    keyring_path = tmp_path / "trusted_keys.json"
    cp_key = Ed25519PrivateKey.generate()
    cp_key_path = tmp_path / "cp_signing.pem"
    cp_pw = "Orchestrator-Checkpoint-Pw-1"
    _write_encrypted_ed25519_key(cp_key_path, cp_key, cp_pw)
    _write_trusted_keyring(keyring_path, [cp_key])

    store = AuditCheckpointStore.from_files(ledger_dir, cp_key_path, keyring_path, cp_pw)
    factory = make_session_factory(engine, info={"audit_checkpoint_store": store})
    with factory() as db:
        ev = append_event(
            db,
            request_id="orch-req-1",
            session_id="orch-sess-1",
            tool_name="read_file",
            decision="allow",
            arguments={"path": "doc.txt"},
            outcome={"ok": True},
        )
        store.create_checkpoint(db, sequence=ev.sequence, head_hash=ev.event_hash)
        db.commit()
        assert verify_chain(db, store) == (True, "ok")

    return engine, ledger_dir, keyring_path, cp_key_path, cp_pw


def _fake_backup_postgresql_factory(pg_keypair, *, tag: str = "1"):
    def _fake_backup_pg(
        *,
        database_url: str,
        output_dir: Path,
        encryption_public_key,
        target_mode: str = "disposable",
        pg_dump_path=None,
        chunk_size: int = 1048576,
    ) -> BackupResult:
        parsed = validate_backup_database_url(database_url, target_mode=target_mode)
        output_dir.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        backup_id = f"pg-synth-{tag}-{uuid.uuid4().hex[:8]}"
        raw_dump = output_dir / f".{backup_id}.raw"
        raw_dump.write_bytes(PG_CUSTOM_DUMP_MAGIC + f"synthetic-pgdump-{tag}".encode("ascii") * 10)
        artifact_path = output_dir / f"{backup_id}.pgdump.enc"
        manifest_path = output_dir / f"{backup_id}.manifest.json"
        c_sha, p_sha, c_sz, p_sz = encrypt_file_authenticated(
            raw_dump,
            artifact_path,
            public_key=encryption_public_key,
            backup_id=backup_id,
            chunk_size=chunk_size,
        )
        raw_dump.unlink()
        fp = key_fingerprint(encryption_public_key)
        manifest_path.write_text(
            json.dumps({
                "version": 1,
                "backup_id": backup_id,
                "created_at_utc": now.isoformat().replace("+00:00", "Z"),
                "database": {
                    "dialect": "postgresql",
                    "host": parsed.host,
                    "port": parsed.port,
                    "name": parsed.database,
                },
                "format": "pg_dump_custom",
                "encryption": {
                    "algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
                    "key_fingerprint": fp,
                    "chunk_size": chunk_size,
                },
                "artifact_filename": artifact_path.name,
                "ciphertext_size_bytes": c_sz,
                "ciphertext_sha256": c_sha,
                "plaintext_size_bytes": p_sz,
                "plaintext_sha256": p_sha,
            }, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return BackupResult(
            backup_id=backup_id,
            artifact_path=artifact_path,
            manifest_path=manifest_path,
            ciphertext_sha256=c_sha,
            plaintext_sha256=p_sha,
            ciphertext_size_bytes=c_sz,
            plaintext_size_bytes=p_sz,
            key_fingerprint=fp,
        )

    return _fake_backup_pg


def test_coordinated_backup_offhost_simulation_and_mismatch_tampering_checks(tmp_path, monkeypatch):
    engine, ledger_dir, keyring_path, _cp_k, _cp_pw = _setup_ledger_source(tmp_path)
    try:
        pg_kp = generate_test_backup_keypair()
        ledger_kp = generate_test_backup_keypair()
        staging = LocalEncryptedStagingStore(tmp_path / "staging")
        offhost = LocalSimulatedOffHostStore(tmp_path / "offhost")
        db_url = "postgresql+psycopg2://backup_probe:Secret-1@127.0.0.1:59999/p072_migration_tmp_orch"

        monkeypatch.setattr(
            "permission_monitor.storage.backup_orchestrator.backup_postgresql",
            _fake_backup_postgresql_factory(pg_kp, tag="ok"),
        )

        # Identical encryption keys for PG and ledger must be rejected
        with pytest.raises(CoordinatedBackupError, match="independent encryption keys"):
            run_coordinated_backup(
                database_url=db_url,
                ledger_dir=ledger_dir,
                trusted_keys_file=keyring_path,
                staging_store=staging,
                postgres_encryption_public_key=pg_kp.public_key,
                ledger_encryption_public_key=pg_kp.public_key,
            )

        res = run_coordinated_backup(
            database_url=db_url,
            ledger_dir=ledger_dir,
            trusted_keys_file=keyring_path,
            staging_store=staging,
            postgres_encryption_public_key=pg_kp.public_key,
            ledger_encryption_public_key=ledger_kp.public_key,
            postgres_private_key=pg_kp.private_key,
            ledger_private_key=ledger_kp.private_key,
            offhost_target=offhost,
        )
        assert res.overall_verified is True
        assert res.attempt_count == 1
        assert len(res.uploaded_keys) == 5

        # WORM enforcement: attempting to overwrite immutable ledger artifact fails closed
        with pytest.raises(CoordinatedBackupError, match="WORM overwrite"):
            offhost.upload_artifact(
                res.ledger_artifact_path,
                f"ledger/{res.ledger_artifact_path.name}",
                expected_sha256=hashlib.sha256(res.ledger_artifact_path.read_bytes()).hexdigest(),
                immutable=True,
            )

        # Download verification works into a clean path
        dl_target = tmp_path / "downloaded.tar.enc"
        offhost.download_artifact(
            f"ledger/{res.ledger_artifact_path.name}",
            dl_target,
            expected_sha256=hashlib.sha256(res.ledger_artifact_path.read_bytes()).hexdigest(),
        )
        assert dl_target.read_bytes() == res.ledger_artifact_path.read_bytes()

        # Verify coordinated pair explicitly
        ver = verify_coordinated_backup(
            coordination_manifest_path=res.coordination_manifest_path,
            postgres_dir=staging.postgres_dir(),
            ledger_dir=staging.ledger_dir(),
            postgres_private_key=pg_kp.private_key,
            ledger_private_key=ledger_kp.private_key,
        )
        assert ver.overall_verified is True
        assert ver.decrypted_verified is True

        # 1. Missing PostgreSQL artifact
        pg_art_bytes = res.postgres_artifact_path.read_bytes()
        res.postgres_artifact_path.unlink()
        with pytest.raises(CoordinatedBackupError.__mro__[1]):
            verify_coordinated_backup(
                coordination_manifest_path=res.coordination_manifest_path,
                postgres_dir=staging.postgres_dir(),
                ledger_dir=staging.ledger_dir(),
            )
        res.postgres_artifact_path.write_bytes(pg_art_bytes)

        # 2. Missing ledger artifact
        ledger_art_bytes = res.ledger_artifact_path.read_bytes()
        res.ledger_artifact_path.unlink()
        with pytest.raises(LedgerBackupError):
            verify_coordinated_backup(
                coordination_manifest_path=res.coordination_manifest_path,
                postgres_dir=staging.postgres_dir(),
                ledger_dir=staging.ledger_dir(),
            )
        res.ledger_artifact_path.write_bytes(ledger_art_bytes)

        # 3. Mismatched IDs / tampered pair digest / tampered coordination manifest
        orig_coord = res.coordination_manifest_path.read_text(encoding="utf-8")
        coord_doc = json.loads(orig_coord)

        bad_pair = dict(coord_doc, pair_digest_sha256="0" * 64)
        res.coordination_manifest_path.write_text(json.dumps(bad_pair), encoding="utf-8")
        with pytest.raises(CoordinatedBackupError, match="pair_digest_sha256"):
            verify_coordinated_backup(
                coordination_manifest_path=res.coordination_manifest_path,
                postgres_dir=staging.postgres_dir(),
                ledger_dir=staging.ledger_dir(),
            )

        bad_id_doc = json.loads(orig_coord)
        bad_id_doc["postgres"]["backup_id"] = "pg-mismatched-999"
        res.coordination_manifest_path.write_text(json.dumps(bad_id_doc), encoding="utf-8")
        with pytest.raises(CoordinatedBackupError, match="pair_digest_sha256"):
            verify_coordinated_backup(
                coordination_manifest_path=res.coordination_manifest_path,
                postgres_dir=staging.postgres_dir(),
                ledger_dir=staging.ledger_dir(),
            )

        bad_extra_doc = dict(coord_doc, unexpected="field")
        res.coordination_manifest_path.write_text(json.dumps(bad_extra_doc), encoding="utf-8")
        with pytest.raises(CoordinatedBackupError, match="missing or unexpected fields"):
            verify_coordinated_backup(
                coordination_manifest_path=res.coordination_manifest_path,
                postgres_dir=staging.postgres_dir(),
                ledger_dir=staging.ledger_dir(),
            )
        res.coordination_manifest_path.write_text(orig_coord, encoding="utf-8")
    finally:
        engine.dispose()


def test_partial_failure_safe_retry_and_interrupted_cleanup(tmp_path, monkeypatch):
    engine, ledger_dir, keyring_path, _cp_k, _cp_pw = _setup_ledger_source(tmp_path)
    try:
        pg_kp = generate_test_backup_keypair()
        ledger_kp = generate_test_backup_keypair()
        staging = LocalEncryptedStagingStore(tmp_path / "staging-retry")
        db_url = "postgresql+psycopg2://backup_probe:Secret-1@127.0.0.1:59999/p072_migration_tmp_retry"

        pg_calls = {"count": 0}
        base_pg_fake = _fake_backup_postgresql_factory(pg_kp, tag="retry")

        def _counting_pg_fake(**kwargs):
            pg_calls["count"] += 1
            return base_pg_fake(**kwargs)

        monkeypatch.setattr("permission_monitor.storage.backup_orchestrator.backup_postgresql", _counting_pg_fake)

        # 1. Partial failure: PG succeeds, ledger fails -> structured CoordinatedPartialFailureError, no coord manifest
        monkeypatch.setattr(
            "permission_monitor.storage.backup_orchestrator.backup_audit_ledger",
            lambda **_kw: (_ for _ in ()).throw(LedgerBackupError("Simulated transient ledger failure")),
        )
        with pytest.raises(CoordinatedPartialFailureError) as part_exc:
            run_coordinated_backup(
                database_url=db_url,
                ledger_dir=ledger_dir,
                trusted_keys_file=keyring_path,
                staging_store=staging,
                postgres_encryption_public_key=pg_kp.public_key,
                ledger_encryption_public_key=ledger_kp.public_key,
            )
        assert part_exc.value.status.postgres_succeeded is True
        assert part_exc.value.status.ledger_succeeded is False
        assert part_exc.value.status.overall_verified is False
        assert part_exc.value.status.postgres_manifest_path is not None
        assert list(staging.coordination_dir().glob("*.coord.json")) == []

        # 2. Safe operator retry reusing verified PG manifest succeeds without re-running backup_postgresql
        monkeypatch.undo()
        monkeypatch.setattr("permission_monitor.storage.backup_orchestrator.backup_postgresql", _counting_pg_fake)
        prior_pg_calls = pg_calls["count"]
        reused_res = run_coordinated_backup(
            database_url=db_url,
            ledger_dir=ledger_dir,
            trusted_keys_file=keyring_path,
            staging_store=staging,
            postgres_encryption_public_key=pg_kp.public_key,
            ledger_encryption_public_key=ledger_kp.public_key,
            reuse_verified_postgres_manifest=part_exc.value.status.postgres_manifest_path,
            postgres_private_key=pg_kp.private_key,
            ledger_private_key=ledger_kp.private_key,
        )
        assert pg_calls["count"] == prior_pg_calls  # Did not re-dump PostgreSQL
        assert reused_res.overall_verified is True

        # 3. Automatic max_attempts=2 retry recovers when first ledger attempt fails and second succeeds
        from permission_monitor.audit.ledger_backup import backup_audit_ledger as real_ledger_backup

        ledger_attempts = {"n": 0}

        def _flaky_ledger(**kwargs):
            ledger_attempts["n"] += 1
            if ledger_attempts["n"] == 1:
                raise LedgerBackupError("Transient attempt 1 error")
            return real_ledger_backup(**kwargs)

        monkeypatch.setattr("permission_monitor.storage.backup_orchestrator.backup_audit_ledger", _flaky_ledger)
        auto_res = run_coordinated_backup(
            database_url=db_url,
            ledger_dir=ledger_dir,
            trusted_keys_file=keyring_path,
            staging_store=staging,
            postgres_encryption_public_key=pg_kp.public_key,
            ledger_encryption_public_key=ledger_kp.public_key,
            max_attempts=2,
        )
        assert auto_res.overall_verified is True
        assert auto_res.attempt_count == 2

        # 4. Interrupted backup cleans up newly generated PG files & writes no coordination manifest
        staging_int = LocalEncryptedStagingStore(tmp_path / "staging-interrupt")
        monkeypatch.setattr(
            "permission_monitor.storage.backup_orchestrator.backup_audit_ledger",
            lambda **_kw: (_ for _ in ()).throw(KeyboardInterrupt("Simulated interrupt")),
        )
        with pytest.raises(KeyboardInterrupt):
            run_coordinated_backup(
                database_url=db_url,
                ledger_dir=ledger_dir,
                trusted_keys_file=keyring_path,
                staging_store=staging_int,
                postgres_encryption_public_key=pg_kp.public_key,
                ledger_encryption_public_key=ledger_kp.public_key,
            )
        assert list(staging_int.postgres_dir().iterdir()) == []
        assert list(staging_int.ledger_dir().iterdir()) == []
        assert list(staging_int.coordination_dir().iterdir()) == []
    finally:
        engine.dispose()


def test_integrity_report_and_retention_evaluation(tmp_path, monkeypatch):
    engine, ledger_dir, keyring_path, _cp_k, _cp_pw = _setup_ledger_source(tmp_path)
    try:
        pg_kp = generate_test_backup_keypair()
        ledger_kp = generate_test_backup_keypair()
        staging = LocalEncryptedStagingStore(tmp_path / "staging-rep")
        db_url = "postgresql+psycopg2://backup_probe:Secret-1@127.0.0.1:59999/p072_migration_tmp_rep"
        monkeypatch.setattr(
            "permission_monitor.storage.backup_orchestrator.backup_postgresql",
            _fake_backup_postgresql_factory(pg_kp, tag="rep"),
        )
        res = run_coordinated_backup(
            database_url=db_url,
            ledger_dir=ledger_dir,
            trusted_keys_file=keyring_path,
            staging_store=staging,
            postgres_encryption_public_key=pg_kp.public_key,
            ledger_encryption_public_key=ledger_kp.public_key,
        )
        report = build_integrity_report(
            staging_store=staging,
            postgres_private_key=pg_kp.private_key,
            ledger_private_key=ledger_kp.private_key,
            retention_policy=RetentionPolicy(daily_keep_days=30, ledger_keep_days=365, min_keep_sets=1),
        )
        assert report.total_coordinated_manifests == 1
        assert report.verified_count == 1
        assert report.failed_count == 0
        assert report.retention is not None
        assert report.retention.decisions[0].action == "retain"
        assert report.to_dict()["verified_count"] == 1

        # Retention evaluation over historical entries enforces min_keep_sets and unverified hold
        now = datetime(2026, 12, 18, tzinfo=timezone.utc)
        entries = [
            BackupInventoryEntry("c-new", (now - timedelta(days=1)).isoformat().replace("+00:00", "Z"), Path("a"), "p1", "l1", True),
            BackupInventoryEntry("c-old", (now - timedelta(days=45)).isoformat().replace("+00:00", "Z"), Path("b"), "p2", "l2", True),
            BackupInventoryEntry("c-bad", (now - timedelta(days=60)).isoformat().replace("+00:00", "Z"), Path("c"), "p3", "l3", False, "bad"),
        ]
        ret = evaluate_retention_policy(entries, policy=RetentionPolicy(daily_keep_days=30, ledger_keep_days=365, min_keep_sets=1), now=now)
        by_id = {d.coordination_id: d for d in ret.decisions}
        assert by_id["c-new"].action == "retain"
        assert by_id["c-old"].action == "eligible_for_archive_expiry"
        assert by_id["c-old"].ledger_retained is True
        assert by_id["c-bad"].action == "hold_unverified"
        assert res.overall_verified is True
    finally:
        engine.dispose()


def test_live_disposable_postgres_coordinated_backup_verify_cli_and_recovery(tmp_path, monkeypatch):
    source_url = os.getenv("P072_TEST_POSTGRES_SOURCE_URL") or os.getenv("P072_TEST_POSTGRES_URL")
    restore_url = os.getenv("P072_TEST_POSTGRES_RESTORE_URL")
    if not source_url or not restore_url:
        pytest.skip(
            "Set P072_TEST_POSTGRES_SOURCE_URL (or P072_TEST_POSTGRES_URL) and P072_TEST_POSTGRES_RESTORE_URL to empty disposable PostgreSQL databases"
        )

    parsed_src = validate_backup_database_url(source_url, target_mode="disposable")
    parsed_dst = validate_backup_database_url(restore_url, target_mode="disposable")
    assert parsed_src.database != parsed_dst.database

    for label, db_url in (("source", source_url), ("restore", restore_url)):
        probe = create_engine(db_url)
        try:
            if inspect(probe).get_table_names():
                pytest.fail(f"Disposable {label} database must be empty")
        finally:
            probe.dispose()

    monkeypatch.setenv("P072_MIGRATION_DATABASE_URL", source_url)
    monkeypatch.setenv("P072_MIGRATION_TARGET", "disposable")
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    command.upgrade(cfg, "head")

    ledger_dir = tmp_path / "live-ext-ledger"
    ledger_dir.mkdir()
    keyring_path = tmp_path / "trusted_keys.json"
    cp_key = Ed25519PrivateKey.generate()
    cp_key_path = tmp_path / "cp_signing.pem"
    cp_pw = "Live-Coord-Checkpoint-Pw-1"
    _write_encrypted_ed25519_key(cp_key_path, cp_key, cp_pw)
    _write_trusted_keyring(keyring_path, [cp_key])
    store = AuditCheckpointStore.from_files(ledger_dir, cp_key_path, keyring_path, cp_pw)

    user_id = str(uuid.uuid4())
    role_id = str(uuid.uuid4())
    src_engine = make_engine(source_url)
    try:
        with make_session_factory(src_engine, info={"audit_checkpoint_store": store})() as db:
            db.add(User(
                id=user_id,
                username="coord.dr@example.test",
                email="coord.dr@example.test",
                active=True,
                account_status="active",
            ))
            db.add(Role(id=role_id, name="coord_dr_role"))
            db.flush()
            db.add(UserRole(user_id=user_id, role_id=role_id))
            ev = append_event(
                db,
                request_id="coord-dr-req-1",
                session_id="coord-dr-sess-1",
                tool_name="read_file",
                decision="allow",
                arguments={"target": "policy.yaml"},
                outcome={"ok": True},
            )
            store.create_checkpoint(db, sequence=ev.sequence, head_hash=ev.event_hash)
            db.commit()
    finally:
        src_engine.dispose()

    pg_kp = generate_test_backup_keypair()
    ledger_kp = generate_test_backup_keypair()
    staging = LocalEncryptedStagingStore(tmp_path / "live-staging")
    offhost = LocalSimulatedOffHostStore(tmp_path / "live-offhost")

    coord_res = run_coordinated_backup(
        database_url=source_url,
        ledger_dir=ledger_dir,
        trusted_keys_file=keyring_path,
        staging_store=staging,
        postgres_encryption_public_key=pg_kp.public_key,
        ledger_encryption_public_key=ledger_kp.public_key,
        target_mode="disposable",
        postgres_private_key=pg_kp.private_key,
        ledger_private_key=ledger_kp.private_key,
        offhost_target=offhost,
    )
    assert coord_res.overall_verified is True

    recovery_res = restore_coordinated_backup(
        coordination_manifest_path=coord_res.coordination_manifest_path,
        postgres_dir=staging.postgres_dir(),
        ledger_dir=staging.ledger_dir(),
        postgres_private_key=pg_kp.private_key,
        ledger_private_key=ledger_kp.private_key,
        database_url=restore_url,
        ledger_restore_dir=tmp_path / "restored-ledger-bundle",
        checkpoint_signing_key_file=cp_key_path,
        checkpoint_signing_password=cp_pw,
        target_mode="disposable",
    )
    assert recovery_res.coordination_verified is True
    assert recovery_res.alembic_checked is True
    assert recovery_res.audit_chain_verified is True
    assert recovery_res.database_restore.table_row_counts["users"] >= 1
    assert recovery_res.database_restore.table_row_counts["audit_events"] == 1
    assert recovery_res.database_restore.table_row_counts["audit_checkpoints"] == 1

    # Also test CLI report output on the live staging store
    pg_priv_path = tmp_path / "pg-priv.pem"
    ledger_priv_path = tmp_path / "ledger-priv.pem"
    save_private_key_pem(pg_kp.private_key, pg_priv_path, password="Pg-CLI-Pw-1")
    save_private_key_pem(ledger_kp.private_key, ledger_priv_path, password="Ledger-CLI-Pw-1")
    cli_env = {
        **os.environ,
        "P072_PG_BACKUP_PRIVATE_KEY_PASSWORD": "Pg-CLI-Pw-1",
        "P072_LEDGER_BACKUP_PRIVATE_KEY_PASSWORD": "Ledger-CLI-Pw-1",
    }
    rep_proc = subprocess.run(
        [
            sys.executable,
            str(BACKEND / "scripts" / "backup_coordinated.py"),
            "report",
            "--staging-root", str(staging.root_dir),
            "--pg-private-key-file", str(pg_priv_path),
            "--ledger-private-key-file", str(ledger_priv_path),
        ],
        env=cli_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert rep_proc.returncode == 0, rep_proc.stderr
    parsed_rep = json.loads(rep_proc.stdout)
    assert parsed_rep["verified_count"] == 1
    assert parsed_rep["failed_count"] == 0


def test_restore_coordinated_backup_deterministic_and_cli_verify_report(tmp_path, monkeypatch):
    engine, ledger_dir, keyring_path, cp_k, cp_pw = _setup_ledger_source(tmp_path)
    try:
        pg_kp = generate_test_backup_keypair()
        ledger_kp = generate_test_backup_keypair()
        staging = LocalEncryptedStagingStore(tmp_path / "staging-det")
        src_url = "postgresql+psycopg2://backup_probe:Secret-1@127.0.0.1:59999/p072_migration_tmp_src"
        dst_url = "postgresql+psycopg2://backup_probe:Secret-1@127.0.0.1:59999/p072_migration_tmp_dst"

        monkeypatch.setattr(
            "permission_monitor.storage.backup_orchestrator.backup_postgresql",
            _fake_backup_postgresql_factory(pg_kp, tag="det"),
        )
        res = run_coordinated_backup(
            database_url=src_url,
            ledger_dir=ledger_dir,
            trusted_keys_file=keyring_path,
            staging_store=staging,
            postgres_encryption_public_key=pg_kp.public_key,
            ledger_encryption_public_key=ledger_kp.public_key,
        )

        # Verify CLI verify & report subcommands deterministically
        pg_priv_path = tmp_path / "pg-priv.pem"
        ledger_priv_path = tmp_path / "ledger-priv.pem"
        save_private_key_pem(pg_kp.private_key, pg_priv_path, password="Pg-Det-Pw-1")
        save_private_key_pem(ledger_kp.private_key, ledger_priv_path, password="Ledger-Det-Pw-1")
        cli_env = {
            **os.environ,
            "P072_PG_BACKUP_PRIVATE_KEY_PASSWORD": "Pg-Det-Pw-1",
            "P072_LEDGER_BACKUP_PRIVATE_KEY_PASSWORD": "Ledger-Det-Pw-1",
        }
        ver_proc = subprocess.run(
            [
                sys.executable,
                str(BACKEND / "scripts" / "backup_coordinated.py"),
                "verify",
                "--staging-root", str(staging.root_dir),
                "--coordination-manifest", str(res.coordination_manifest_path),
                "--pg-private-key-file", str(pg_priv_path),
                "--ledger-private-key-file", str(ledger_priv_path),
            ],
            env=cli_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert ver_proc.returncode == 0, ver_proc.stderr
        assert "COORD_VERIFY_OK" in ver_proc.stdout
        assert "decrypted=True" in ver_proc.stdout

        from permission_monitor.storage.backup import RestoreResult

        captured_store: dict[str, object] = {}

        def _fake_restore_pg(**kwargs):
            captured_store["store"] = kwargs.get("checkpoint_store")
            return RestoreResult(
                backup_id=res.postgres_backup_id,
                database={"dialect": "postgresql", "host": "127.0.0.1", "port": 59999, "name": "p072_migration_tmp_dst"},
                alembic_revision="e4a7c9b12d05 (head)",
                alembic_checked=True,
                table_row_counts={"users": 1, "audit_events": 1},
                audit_chain_verified=True,
                audit_chain_message="ok",
            )

        monkeypatch.setattr(
            "permission_monitor.storage.backup_orchestrator.restore_postgresql",
            _fake_restore_pg,
        )
        rec = restore_coordinated_backup(
            coordination_manifest_path=res.coordination_manifest_path,
            postgres_dir=staging.postgres_dir(),
            ledger_dir=staging.ledger_dir(),
            postgres_private_key=pg_kp.private_key,
            ledger_private_key=ledger_kp.private_key,
            database_url=dst_url,
            ledger_restore_dir=tmp_path / "det-restored-ledger",
            checkpoint_signing_key_file=cp_k,
            checkpoint_signing_password=cp_pw,
        )
        assert rec.coordination_verified is True
        assert rec.alembic_checked is True
        assert rec.audit_chain_verified is True
        assert isinstance(captured_store["store"], AuditCheckpointStore)
    finally:
        engine.dispose()
