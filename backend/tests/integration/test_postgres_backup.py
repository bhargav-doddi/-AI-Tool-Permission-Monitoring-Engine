"""Tests for Task 5D.5A encrypted PostgreSQL logical backup foundation."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, text

from permission_monitor.storage.backup import (
    BackupTargetError,
    BackupToolError,
    BackupVerificationError,
    PG_CUSTOM_DUMP_MAGIC,
    audit_backup_directory,
    backup_postgresql,
    encrypt_file_authenticated,
    generate_test_backup_keypair,
    load_private_key_pem,
    load_public_key_pem,
    resolve_pg_dump_executable,
    save_private_key_pem,
    save_public_key_pem,
    validate_backup_database_url,
    verify_backup,
)
from permission_monitor.storage.db import make_engine, make_session_factory
from permission_monitor.storage.models import User

ROOT = Path(__file__).resolve().parents[3]
BACKEND = ROOT / "backend"


def _write_synthetic_pgdump_manifest(output_dir: Path, payload: bytes, *, backup_id: str = "pg-test-1", chunk_size: int = 1024):
    keypair = generate_test_backup_keypair()
    raw_dump = output_dir / "source.pgdump"
    raw_dump.write_bytes(payload)
    artifact_name = f"{backup_id}.pgdump.enc"
    artifact_path = output_dir / artifact_name
    manifest_path = output_dir / f"{backup_id}.manifest.json"
    cipher_sha, plain_sha, cipher_size, plain_size = encrypt_file_authenticated(
        raw_dump,
        artifact_path,
        public_key=keypair.public_key,
        backup_id=backup_id,
        chunk_size=chunk_size,
    )
    raw_dump.unlink()
    manifest = {
        "version": 1,
        "backup_id": backup_id,
        "created_at_utc": "2026-12-18T10:00:00Z",
        "database": {"dialect": "postgresql", "host": "127.0.0.1", "port": 59999, "name": "p072_migration_tmp_test"},
        "format": "pg_dump_custom",
        "encryption": {
            "algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
            "key_fingerprint": keypair.key_fingerprint,
            "chunk_size": chunk_size,
        },
        "artifact_filename": artifact_name,
        "ciphertext_size_bytes": cipher_size,
        "ciphertext_sha256": cipher_sha,
        "plaintext_size_bytes": plain_size,
        "plaintext_sha256": plain_sha,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return keypair, artifact_path, manifest_path


def test_backup_target_validation_refuses_live_project072_and_non_postgres():
    with pytest.raises(BackupTargetError):
        validate_backup_database_url("sqlite:///:memory:")
    with pytest.raises(BackupTargetError):
        validate_backup_database_url("postgresql+psycopg2://project072_app:pw@127.0.0.1:55432/project072")
    with pytest.raises(BackupTargetError):
        validate_backup_database_url("postgresql+psycopg2://u:pw@db.example.test:59000/p072_migration_tmp_1")
    with pytest.raises(BackupTargetError):
        validate_backup_database_url("postgresql+psycopg2://u:pw@127.0.0.1:59000/other_db")

    parsed = validate_backup_database_url(
        "postgresql+psycopg2://p072_test:pw@127.0.0.1:59000/p072_migration_tmp_test"
    )
    assert parsed.database == "p072_migration_tmp_test"


def test_encrypt_verify_decrypt_roundtrip_and_tamper_detection(tmp_path):
    payload = PG_CUSTOM_DUMP_MAGIC + (b"synthetic-custom-dump-block-" * 180)
    keypair, artifact_path, manifest_path = _write_synthetic_pgdump_manifest(tmp_path, payload, chunk_size=1024)

    # Verification without private key checks manifest + ciphertext SHA-256.
    metadata_only = verify_backup(manifest_path)
    assert metadata_only.decrypted_verified is False
    assert metadata_only.plaintext_sha256 is None

    # Full verification with private key decrypts and verifies plaintext + PGDMP magic.
    decrypted_file = tmp_path / "restored.pgdump"
    full = verify_backup(manifest_path, private_key=keypair.private_key, decrypted_output_path=decrypted_file)
    assert full.decrypted_verified is True
    assert full.plaintext_sha256 == hashlib.sha256(payload).hexdigest()
    assert decrypted_file.read_bytes() == payload

    # 1. Flip a byte in ciphertext -> fails SHA-256 check.
    original_bytes = bytearray(artifact_path.read_bytes())
    original_bytes[-10] ^= 0xFF
    artifact_path.write_bytes(bytes(original_bytes))
    with pytest.raises(BackupVerificationError, match="checksum"):
        verify_backup(manifest_path)

    # 2. Even if manifest ciphertext_sha256 is rewritten to match tampered bytes -> AES-GCM tag fails.
    tampered_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tampered_manifest["ciphertext_sha256"] = hashlib.sha256(bytes(original_bytes)).hexdigest()
    manifest_path.write_text(json.dumps(tampered_manifest), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="authentication failed"):
        verify_backup(manifest_path, private_key=keypair.private_key)

    # 3. Truncated ciphertext fails framing/tag checks even with rewritten digest.
    truncated = bytes(original_bytes[:-25])
    artifact_path.write_bytes(truncated)
    tampered_manifest["ciphertext_size_bytes"] = len(truncated)
    tampered_manifest["ciphertext_sha256"] = hashlib.sha256(truncated).hexdigest()
    manifest_path.write_text(json.dumps(tampered_manifest), encoding="utf-8")
    with pytest.raises(BackupVerificationError):
        verify_backup(manifest_path, private_key=keypair.private_key)


def test_verify_rejects_wrong_private_key_and_does_not_write_partial_output(tmp_path):
    payload = PG_CUSTOM_DUMP_MAGIC + b"secret-content-bytes"
    _keypair, _artifact_path, manifest_path = _write_synthetic_pgdump_manifest(tmp_path, payload)
    wrong_keypair = generate_test_backup_keypair()
    partial_out = tmp_path / "should-not-exist.pgdump"

    with pytest.raises(BackupVerificationError, match="fingerprint"):
        verify_backup(manifest_path, private_key=wrong_keypair.private_key, decrypted_output_path=partial_out)
    assert not partial_out.exists()


def test_backup_missing_pg_dump_and_failed_pg_dump_scrubs_credentials(tmp_path, monkeypatch):
    keypair = generate_test_backup_keypair()
    db_secret = "SuperSecretPostgresPassword987654"
    db_url = f"postgresql+psycopg2://p072_test:{db_secret}@127.0.0.1:59111/p072_migration_tmp_fail"
    out_dir = tmp_path / "backups"

    with pytest.raises(BackupToolError):
        backup_postgresql(
            database_url=db_url,
            output_dir=out_dir,
            encryption_public_key=keypair.public_key,
            pg_dump_path=tmp_path / "nonexistent-pg_dump.exe",
        )

    fake_pg_dump = tmp_path / "pg_dump.exe"
    fake_pg_dump.write_text("stub", encoding="ascii")
    monkeypatch.setenv("P072_SENSITIVE_PARENT_SECRET", "MUST_NOT_REACH_SUBPROCESS")
    seen = {}

    def _failing_subprocess_run(cmd, *, shell, env, **_kwargs):
        seen["cmd"] = cmd
        seen["shell"] = shell
        seen["env"] = dict(env)
        pgpass = Path(env["PGPASSFILE"])
        seen["pgpass_exists_during_run"] = pgpass.is_file()
        return subprocess.CompletedProcess(
            cmd,
            returncode=1,
            stdout="",
            stderr=f"pg_dump: connection failed with password {db_secret}",
        )

    monkeypatch.setattr("permission_monitor.storage.backup.subprocess.run", _failing_subprocess_run)

    with pytest.raises(BackupToolError) as exc_info:
        backup_postgresql(
            database_url=db_url,
            output_dir=out_dir,
            encryption_public_key=keypair.public_key,
            pg_dump_path=fake_pg_dump,
        )

    assert db_secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
    assert seen["shell"] is False
    assert seen["pgpass_exists_during_run"] is True
    assert not any(db_secret in arg for arg in seen["cmd"])
    assert "P072_SENSITIVE_PARENT_SECRET" not in seen["env"]
    assert list(out_dir.iterdir()) == []


def test_backup_interrupted_cleans_temporary_and_partial_outputs(tmp_path, monkeypatch):
    keypair = generate_test_backup_keypair()
    db_url = "postgresql+psycopg2://p072_test:pw@127.0.0.1:59111/p072_migration_tmp_interrupt"
    out_dir = tmp_path / "backups"
    fake_pg_dump = tmp_path / "pg_dump.exe"
    fake_pg_dump.write_text("stub", encoding="ascii")

    def _stub_pg_dump(cmd, **_kwargs):
        dump_arg = next(item for item in cmd if item.startswith("--file="))
        Path(dump_arg.split("=", 1)[1]).write_bytes(PG_CUSTOM_DUMP_MAGIC + b"partial-dump-bytes")
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    def _interrupt_manifest(*_args, **_kwargs):
        raise KeyboardInterrupt("Simulated operator interrupt after artifact move")

    monkeypatch.setattr("permission_monitor.storage.backup.subprocess.run", _stub_pg_dump)
    monkeypatch.setattr("permission_monitor.storage.backup._atomic_write_json", _interrupt_manifest)

    with pytest.raises(KeyboardInterrupt):
        backup_postgresql(
            database_url=db_url,
            output_dir=out_dir,
            encryption_public_key=keypair.public_key,
            pg_dump_path=fake_pg_dump,
        )

    assert list(out_dir.iterdir()) == []


def test_backup_cli_subcommands_backup_and_verify(tmp_path):
    keypair = generate_test_backup_keypair()
    pub_path = tmp_path / "backup-public.pem"
    priv_path = tmp_path / "backup-private.pem"
    pw = "Synthetic-Backup-Key-Password-123"
    save_public_key_pem(keypair.public_key, pub_path)
    save_private_key_pem(keypair.private_key, priv_path, password=pw)

    assert key_equal(load_public_key_pem(pub_path), keypair.public_key)
    assert key_equal(load_private_key_pem(priv_path, password=pw).public_key(), keypair.public_key)

    payload = PG_CUSTOM_DUMP_MAGIC + b"cli-roundtrip-bytes" * 64
    _kp, _art, manifest_path = _write_synthetic_pgdump_manifest(tmp_path, payload)
    # Re-write with pub_path keypair so priv_path matches manifest.
    raw = tmp_path / "cli-src.pgdump"
    raw.write_bytes(payload)
    art = tmp_path / "pg-cli-1.pgdump.enc"
    c_sha, p_sha, c_sz, p_sz = encrypt_file_authenticated(
        raw, art, public_key=keypair.public_key, backup_id="pg-cli-1"
    )
    cli_manifest = tmp_path / "pg-cli-1.manifest.json"
    cli_manifest.write_text(json.dumps({
        "version": 1,
        "backup_id": "pg-cli-1",
        "created_at_utc": "2026-12-18T10:00:00Z",
        "database": {"dialect": "postgresql", "host": "127.0.0.1", "port": 59999, "name": "p072_migration_tmp_cli"},
        "format": "pg_dump_custom",
        "encryption": {
            "algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
            "key_fingerprint": keypair.key_fingerprint,
            "chunk_size": 1048576,
        },
        "artifact_filename": "pg-cli-1.pgdump.enc",
        "ciphertext_size_bytes": c_sz,
        "ciphertext_sha256": c_sha,
        "plaintext_size_bytes": p_sz,
        "plaintext_sha256": p_sha,
    }), encoding="utf-8")

    decrypted_out = tmp_path / "cli-restored.pgdump"
    env = os.environ.copy()
    env["P072_BACKUP_PRIVATE_KEY_PASSWORD"] = pw
    proc = subprocess.run(
        [
            sys.executable,
            str(BACKEND / "scripts" / "backup_postgres.py"),
            "verify",
            "--manifest", str(cli_manifest),
            "--private-key-file", str(priv_path),
            "--decrypted-out", str(decrypted_out),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "VERIFY_OK id=pg-cli-1 decrypted=True" in proc.stdout
    assert decrypted_out.read_bytes() == payload


def key_equal(left, right) -> bool:
    from cryptography.hazmat.primitives import serialization as _ser
    return (
        left.public_bytes(_ser.Encoding.Raw, _ser.PublicFormat.Raw)
        == right.public_bytes(_ser.Encoding.Raw, _ser.PublicFormat.Raw)
    )


def test_live_disposable_postgres_pg_dump_fc_encrypted_backup_and_verify(tmp_path, monkeypatch):
    database_url = os.getenv("P072_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set P072_TEST_POSTGRES_URL to a disposable PostgreSQL database")

    parsed = validate_backup_database_url(database_url, target_mode="disposable")
    probe = create_engine(database_url)
    try:
        if inspect(probe).get_table_names():
            pytest.fail("P072_TEST_POSTGRES_URL must point to an empty disposable database")
    finally:
        probe.dispose()

    monkeypatch.setenv("P072_MIGRATION_DATABASE_URL", database_url)
    monkeypatch.setenv("P072_MIGRATION_TARGET", "disposable")
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    command.upgrade(cfg, "head")

    engine = make_engine(database_url)
    try:
        with make_session_factory(engine)() as db:
            db.add(User(
                id=str(uuid.uuid4()),
                username="backup.probe@example.test",
                email="backup.probe@example.test",
                active=True,
                account_status="active",
            ))
            db.commit()
    finally:
        engine.dispose()

    keypair = generate_test_backup_keypair()
    backup_dir = tmp_path / "pg-backups"
    result = backup_postgresql(
        database_url=database_url,
        output_dir=backup_dir,
        encryption_public_key=keypair.public_key,
        target_mode="disposable",
    )

    manifest_text = result.manifest_path.read_text(encoding="utf-8")
    assert parsed.password not in manifest_text
    assert parsed.username not in manifest_text
    assert result.artifact_path.is_file()

    # Checksum-only verification without private key
    meta = verify_backup(result.manifest_path)
    assert meta.decrypted_verified is False
    assert meta.database["name"] == parsed.database

    # Full decryption + SHA-256 + pg_restore --list verification
    restored_dump = tmp_path / "verified-restore.pgdump"
    full = verify_backup(
        result.manifest_path,
        private_key=keypair.private_key,
        decrypted_output_path=restored_dump,
    )
    assert full.decrypted_verified is True
    assert restored_dump.read_bytes()[:5] == PG_CUSTOM_DUMP_MAGIC

    pg_dump_exe = resolve_pg_dump_executable()
    pg_restore_exe = pg_dump_exe.with_name("pg_restore.exe" if os.name == "nt" else "pg_restore")
    assert pg_restore_exe.is_file()
    listing = subprocess.run(
        [str(pg_restore_exe), "--list", str(restored_dump)],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
    assert listing.returncode == 0, listing.stderr
    assert "TABLE DATA public users" in listing.stdout
    assert "TABLE DATA public audit_events" in listing.stdout


def test_manifest_strict_schema_unexpected_fields_traversal_and_pgdmp_header(tmp_path):
    payload = PG_CUSTOM_DUMP_MAGIC + b"valid-dump-payload" * 32
    keypair, artifact_path, manifest_path = _write_synthetic_pgdump_manifest(tmp_path, payload)
    original_manifest = manifest_path.read_text(encoding="utf-8")

    # 1. Unexpected top-level field rejected
    bad_extra = json.loads(original_manifest)
    bad_extra["unexpected"] = "rogue"
    manifest_path.write_text(json.dumps(bad_extra), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="unexpected"):
        verify_backup(manifest_path)

    # 2. Unexpected nested database field rejected
    bad_nested = json.loads(original_manifest)
    bad_nested["database"]["password"] = "leak"
    manifest_path.write_text(json.dumps(bad_nested), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="database"):
        verify_backup(manifest_path)

    # 3. Boolean version / non-UTC timestamp rejected
    bad_bool = json.loads(original_manifest)
    bad_bool["version"] = True
    manifest_path.write_text(json.dumps(bad_bool), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="version"):
        verify_backup(manifest_path)

    bad_ts = json.loads(original_manifest)
    bad_ts["created_at_utc"] = "2026-12-18T10:00:00"
    manifest_path.write_text(json.dumps(bad_ts), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="UTC"):
        verify_backup(manifest_path)

    # 4. Path traversal & artifact_filename mismatch rejected
    bad_trav = json.loads(original_manifest)
    bad_trav["artifact_filename"] = "../escape.pgdump.enc"
    manifest_path.write_text(json.dumps(bad_trav), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="artifact_filename"):
        verify_backup(manifest_path)

    bad_mismatch = json.loads(original_manifest)
    bad_mismatch["artifact_filename"] = "pg-other-1.pgdump.enc"
    manifest_path.write_text(json.dumps(bad_mismatch), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="inconsistent"):
        verify_backup(manifest_path)

    # 5. Missing manifest or missing artifact fails closed
    manifest_path.write_text(original_manifest, encoding="utf-8")
    artifact_bytes = artifact_path.read_bytes()
    artifact_path.unlink()
    with pytest.raises(BackupVerificationError, match="missing"):
        verify_backup(manifest_path)
    artifact_path.write_bytes(artifact_bytes)

    with pytest.raises(BackupVerificationError, match="missing"):
        verify_backup(tmp_path / "pg-missing-1.manifest.json")

    # 6. Invalid key fingerprint rejected even when private key matches nothing or forged
    bad_fp = json.loads(original_manifest)
    bad_fp["encryption"]["key_fingerprint"] = "0" * 64
    manifest_path.write_text(json.dumps(bad_fp), encoding="utf-8")
    with pytest.raises(BackupVerificationError, match="fingerprint"):
        verify_backup(manifest_path, private_key=keypair.private_key)

    # 7. Non-PGDMP decrypted payload rejected cleanly
    bad_dir = tmp_path / "bad-header"
    bad_dir.mkdir()
    bad_kp, _bad_art, bad_manifest = _write_synthetic_pgdump_manifest(
        bad_dir, b"NOTPGDUMP_PAYLOAD_BYTES" * 10, backup_id="pg-badmagic-1"
    )
    with pytest.raises(BackupVerificationError, match="PostgreSQL custom dump"):
        verify_backup(bad_manifest, private_key=bad_kp.private_key)


def test_verify_protects_existing_output_creates_parent_and_cleans_interrupted_temp(tmp_path, monkeypatch):
    payload = PG_CUSTOM_DUMP_MAGIC + b"output-safety-check" * 40
    keypair, artifact_path, manifest_path = _write_synthetic_pgdump_manifest(tmp_path, payload)

    # Existing output file must NEVER be overwritten.
    existing = tmp_path / "existing.pgdump"
    existing.write_bytes(b"KEEP_EXISTING_BYTES")
    with pytest.raises(BackupVerificationError, match="Refusing to overwrite"):
        verify_backup(manifest_path, private_key=keypair.private_key, decrypted_output_path=existing)
    assert existing.read_bytes() == b"KEEP_EXISTING_BYTES"

    # Cannot target manifest or artifact itself.
    with pytest.raises(BackupVerificationError, match="cannot overwrite backup files"):
        verify_backup(manifest_path, private_key=keypair.private_key, decrypted_output_path=artifact_path)

    # Non-existent nested parent directory works cleanly.
    nested_out = tmp_path / "nested" / "sub" / "restored.pgdump"
    verified = verify_backup(manifest_path, private_key=keypair.private_key, decrypted_output_path=nested_out)
    assert verified.decrypted_verified is True
    assert nested_out.read_bytes() == payload

    # Interrupted verification cleans temporary verification directory and creates no partial output.
    interrupted_dir = tmp_path / "interrupted-out"
    interrupted_target = interrupted_dir / "should-not-appear.pgdump"

    def _interrupt_commit(*_args, **_kwargs):
        raise KeyboardInterrupt("Simulated verification interrupt")

    monkeypatch.setattr("permission_monitor.storage.backup._commit_new_file_exclusively", _interrupt_commit)
    with pytest.raises(KeyboardInterrupt):
        verify_backup(manifest_path, private_key=keypair.private_key, decrypted_output_path=interrupted_target)
    assert not interrupted_target.exists()
    assert not any(p.name.startswith(".p072-verify-tmp-") for p in interrupted_dir.iterdir())


def test_audit_backup_directory_detects_orphaned_unexpected_and_partial_artifacts(tmp_path):
    clean_dir = tmp_path / "clean-backups"
    clean_dir.mkdir()
    keypair, _art, _manifest = _write_synthetic_pgdump_manifest(
        clean_dir, PG_CUSTOM_DUMP_MAGIC + b"clean-dir-payload" * 20, backup_id="pg-dir-1"
    )
    results = audit_backup_directory(clean_dir, private_key=keypair.private_key)
    assert len(results) == 1 and results[0].decrypted_verified is True

    # CLI audit-dir succeeds on clean directory.
    priv_path = tmp_path / "audit-priv.pem"
    save_private_key_pem(keypair.private_key, priv_path, password="Audit-Dir-Password-123")
    cli_proc = subprocess.run(
        [
            sys.executable,
            str(BACKEND / "scripts" / "backup_postgres.py"),
            "audit-dir",
            "--backup-dir", str(clean_dir),
            "--private-key-file", str(priv_path),
        ],
        env={**os.environ, "P072_BACKUP_PRIVATE_KEY_PASSWORD": "Audit-Dir-Password-123"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 0, cli_proc.stderr
    assert "AUDIT_DIR_OK count=1" in cli_proc.stdout

    # Unexpected stray file fails audit.
    stray = clean_dir / "stray.tmp"
    stray.write_text("partial", encoding="ascii")
    with pytest.raises(BackupVerificationError, match="unexpected or partial"):
        audit_backup_directory(clean_dir)
    stray.unlink()

    # Orphaned encrypted artifact without manifest fails audit.
    orphan_enc = clean_dir / "pg-orphan-1.pgdump.enc"
    orphan_enc.write_bytes(b"orphan")
    with pytest.raises(BackupVerificationError, match="Orphaned encrypted artifact"):
        audit_backup_directory(clean_dir)
    orphan_enc.unlink()

    # Orphaned manifest without encrypted artifact fails audit.
    orphan_mf = clean_dir / "pg-orphan-2.manifest.json"
    orphan_mf.write_text("{}", encoding="ascii")
    with pytest.raises(BackupVerificationError, match="Missing encrypted artifact"):
        audit_backup_directory(clean_dir)
    orphan_mf.unlink()


def test_restore_rejects_live_non_disposable_and_unsafe_targets(tmp_path):
    from permission_monitor.storage.backup import (
        restore_postgresql,
        validate_restore_database_url,
    )

    keypair, _art, manifest_path = _write_synthetic_pgdump_manifest(
        tmp_path, PG_CUSTOM_DUMP_MAGIC + b"safe-restore-target-check" * 10
    )

    invalid_urls = [
        "postgresql+psycopg://project072_app:pw@127.0.0.1:55432/project072",
        "postgresql+psycopg://project072_app:pw@127.0.0.1:5432/project072",
        "postgresql+psycopg://postgres:pw@127.0.0.1:55432/p072_migration_tmp_badport",
        "postgresql+psycopg://postgres:pw@127.0.0.1:5432/p072_migration_tmp_badport",
        "postgresql+psycopg://postgres:pw@127.0.0.1:59999/other_db",
        "postgresql+psycopg://postgres:pw@db.internal:59999/p072_migration_tmp_remote",
        "sqlite:///C:/temp/not_postgres.db",
    ]
    for url in invalid_urls:
        with pytest.raises(BackupTargetError):
            validate_restore_database_url(url, target_mode="disposable")
        with pytest.raises(BackupTargetError):
            restore_postgresql(
                manifest_path=manifest_path,
                database_url=url,
                private_key=keypair.private_key,
                target_mode="disposable",
            )

    with pytest.raises(BackupTargetError, match="disposable"):
        validate_restore_database_url(
            "postgresql+psycopg://postgres:pw@127.0.0.1:59999/p072_migration_tmp_ok",
            target_mode="live",
        )


def test_restore_rejects_corrupted_backup_wrong_key_and_non_pgdmp_before_pg_restore(
    tmp_path, monkeypatch
):
    from permission_monitor.storage.backup import restore_postgresql

    target_url = "postgresql+psycopg://postgres:RestorePw-1@127.0.0.1:59999/p072_migration_tmp_dst"
    fake_restore = tmp_path / "pg_restore.exe"
    fake_restore.write_bytes(b"stub")

    def _forbid_run(*_args, **_kwargs):
        raise AssertionError("pg_restore must not run on unverified backup")

    monkeypatch.setattr("subprocess.run", _forbid_run)

    # 1. Tampered ciphertext
    dir_tampered = tmp_path / "tampered"
    dir_tampered.mkdir()
    kp1, art1, mf1 = _write_synthetic_pgdump_manifest(
        dir_tampered, PG_CUSTOM_DUMP_MAGIC + b"tamper-body" * 16, backup_id="pg-tamper-1"
    )
    art_bytes = bytearray(art1.read_bytes())
    art_bytes[-20] ^= 0xFF
    art1.write_bytes(bytes(art_bytes))
    with pytest.raises(BackupVerificationError):
        restore_postgresql(
            manifest_path=mf1,
            database_url=target_url,
            private_key=kp1.private_key,
            pg_restore_path=fake_restore,
        )

    # 2. Wrong decryption key
    dir_wrongkey = tmp_path / "wrongkey"
    dir_wrongkey.mkdir()
    _kp2, _art2, mf2 = _write_synthetic_pgdump_manifest(
        dir_wrongkey, PG_CUSTOM_DUMP_MAGIC + b"wrong-key-body" * 16, backup_id="pg-wrongkey-1"
    )
    wrong_kp = generate_test_backup_keypair()
    with pytest.raises(BackupVerificationError):
        restore_postgresql(
            manifest_path=mf2,
            database_url=target_url,
            private_key=wrong_kp.private_key,
            pg_restore_path=fake_restore,
        )

    # 3. Authenticated ciphertext whose plaintext lacks PGDMP magic header
    dir_badmagic = tmp_path / "badmagic"
    dir_badmagic.mkdir()
    kp3, _art3, mf3 = _write_synthetic_pgdump_manifest(
        dir_badmagic, b"NOT_PGDMP_HEADER" + b"body" * 16, backup_id="pg-badmagic-1"
    )
    with pytest.raises(BackupVerificationError, match="PostgreSQL custom dump"):
        restore_postgresql(
            manifest_path=mf3,
            database_url=target_url,
            private_key=kp3.private_key,
            pg_restore_path=fake_restore,
        )


def test_restore_refuses_non_empty_database_without_invoking_pg_restore(tmp_path, monkeypatch):
    from permission_monitor.storage.backup import BackupRestoreError, restore_postgresql

    keypair, _art, manifest_path = _write_synthetic_pgdump_manifest(
        tmp_path, PG_CUSTOM_DUMP_MAGIC + b"nonempty-check" * 16, backup_id="pg-nonempty-1"
    )
    fake_restore = tmp_path / "pg_restore.exe"
    fake_restore.write_bytes(b"stub")

    class _FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def execute(self, *_args, **_kwargs):
            return None

    class _FakeEngine:
        def connect(self):
            return _FakeConn()

        def dispose(self):
            return None

    class _FakeInspector:
        def get_table_names(self, schema=None):
            return ["users", "alembic_version"] if schema is None else []

    monkeypatch.setattr("permission_monitor.storage.db.make_engine", lambda _url: _FakeEngine())
    monkeypatch.setattr("sqlalchemy.inspect", lambda _engine: _FakeInspector())
    monkeypatch.setattr(
        "subprocess.run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("pg_restore must not run")),
    )

    with pytest.raises(BackupRestoreError, match="Refusing to overwrite non-empty PostgreSQL database"):
        restore_postgresql(
            manifest_path=manifest_path,
            database_url="postgresql+psycopg://postgres:RestorePw-1@127.0.0.1:59999/p072_migration_tmp_dst",
            private_key=keypair.private_key,
            pg_restore_path=fake_restore,
        )


def test_restore_subprocess_scrubs_secrets_and_cleans_temp_on_failure_and_interrupt(
    tmp_path, monkeypatch
):
    import tempfile
    from permission_monitor.storage.backup import BackupRestoreError, restore_postgresql

    secret_pw = "UltraSecretRestorePw-789!"
    target_url = f"postgresql+psycopg://restore_user:{secret_pw}@127.0.0.1:59999/p072_migration_tmp_dst"
    keypair, _art, manifest_path = _write_synthetic_pgdump_manifest(
        tmp_path, PG_CUSTOM_DUMP_MAGIC + b"scrub-and-cleanup" * 16, backup_id="pg-scrub-1"
    )
    fake_restore = tmp_path / "pg_restore.exe"
    fake_restore.write_bytes(b"stub")

    monkeypatch.setattr("permission_monitor.storage.backup._assert_empty_postgresql_target", lambda *_a: None)

    captured: dict[str, object] = {}

    def _failing_run(cmd, env=None, **_kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(env or {})
        captured["shell"] = _kwargs.get("shell")
        captured["pgpass_exists_during_run"] = Path(env["PGPASSFILE"]).is_file()
        captured["dump_exists_during_run"] = Path(cmd[-1]).is_file()
        captured["tmp_dir"] = Path(cmd[-1]).parent
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr=f"pg_restore: connection failure using {secret_pw}",
        )

    monkeypatch.setattr("subprocess.run", _failing_run)

    with pytest.raises(BackupRestoreError) as exc_info:
        restore_postgresql(
            manifest_path=manifest_path,
            database_url=target_url,
            private_key=keypair.private_key,
            pg_restore_path=fake_restore,
        )

    assert secret_pw not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
    assert captured["shell"] is False
    assert all(secret_pw not in arg for arg in captured["cmd"])
    assert all(secret_pw not in f"{k}={v}" for k, v in captured["env"].items())
    assert captured["pgpass_exists_during_run"] is True
    assert captured["dump_exists_during_run"] is True
    assert not captured["tmp_dir"].exists()

    # Interrupted restore must also remove temporary decrypted dump and .pgpass
    seen_dirs: list[Path] = []

    def _interrupt_run(cmd, **_kwargs):
        seen_dirs.append(Path(cmd[-1]).parent)
        raise KeyboardInterrupt("Simulated restore interrupt")

    monkeypatch.setattr("subprocess.run", _interrupt_run)
    with pytest.raises(KeyboardInterrupt):
        restore_postgresql(
            manifest_path=manifest_path,
            database_url=target_url,
            private_key=keypair.private_key,
            pg_restore_path=fake_restore,
        )
    assert len(seen_dirs) == 1
    assert not seen_dirs[0].exists()
    # No lingering restore temp dirs created by this test in system temp
    assert not any(
        Path(p) in seen_dirs
        for p in Path(tempfile.gettempdir()).glob(".p072-restore-tmp-*")
    )


def test_cli_restore_rejects_missing_or_live_destination(tmp_path):
    keypair, _art, manifest_path = _write_synthetic_pgdump_manifest(
        tmp_path, PG_CUSTOM_DUMP_MAGIC + b"cli-restore-negative" * 10, backup_id="pg-cli-restore-1"
    )
    priv_path = tmp_path / "cli-restore-priv.pem"
    save_private_key_pem(keypair.private_key, priv_path, password="Cli-Restore-Pw-1")

    env_missing = {k: v for k, v in os.environ.items() if k != "P072_RESTORE_DATABASE_URL"}
    env_missing["P072_BACKUP_PRIVATE_KEY_PASSWORD"] = "Cli-Restore-Pw-1"
    proc_missing = subprocess.run(
        [
            sys.executable,
            str(BACKEND / "scripts" / "backup_postgres.py"),
            "restore",
            "--manifest", str(manifest_path),
            "--private-key-file", str(priv_path),
        ],
        env=env_missing,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing.returncode == 1
    assert "P072_RESTORE_DATABASE_URL" in proc_missing.stderr

    env_live = {
        **env_missing,
        "P072_RESTORE_DATABASE_URL": "postgresql+psycopg://project072_app:LiveSecret@127.0.0.1:55432/project072",
    }
    proc_live = subprocess.run(
        [
            sys.executable,
            str(BACKEND / "scripts" / "backup_postgres.py"),
            "restore",
            "--manifest", str(manifest_path),
            "--private-key-file", str(priv_path),
        ],
        env=env_live,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_live.returncode == 1
    assert "BACKUP_ERROR:" in proc_live.stderr
    assert "LiveSecret" not in proc_live.stderr


def test_live_disposable_postgres_restore_and_recovery_verification(tmp_path, monkeypatch):
    import hashlib
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sqlalchemy import select, text
    from permission_monitor.audit.chain import append_event, verify_chain
    from permission_monitor.audit.checkpoints import AuditCheckpointStore
    from permission_monitor.storage.backup import restore_postgresql, verify_restored_database
    from permission_monitor.storage.models import AuditEvent, Role, UserRole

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
                pytest.fail(f"Disposable {label} database must be empty before running restore test")
        finally:
            probe.dispose()

    monkeypatch.setenv("P072_MIGRATION_DATABASE_URL", source_url)
    monkeypatch.setenv("P072_MIGRATION_TARGET", "disposable")
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    command.upgrade(cfg, "head")

    cp_dir = tmp_path / "audit-checkpoints"
    cp_dir.mkdir()
    signing_key = Ed25519PrivateKey.generate()
    pub_key = signing_key.public_key()
    key_id = hashlib.sha256(
        pub_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).hexdigest()
    checkpoint_store = AuditCheckpointStore(cp_dir, signing_key, {key_id: pub_key})

    user_id = str(uuid.uuid4())
    role_id = str(uuid.uuid4())
    src_engine = make_engine(source_url)
    try:
        with make_session_factory(src_engine)() as db:
            db.add(User(
                id=user_id,
                username="restore.verify@example.test",
                email="restore.verify@example.test",
                active=True,
                account_status="active",
            ))
            db.add(Role(id=role_id, name="restore_verifier"))
            db.flush()
            db.add(UserRole(user_id=user_id, role_id=role_id))
            ev1 = append_event(
                db,
                request_id="restore-req-1",
                session_id="restore-sess-1",
                tool_name="read_file",
                decision="allow",
                arguments={"path": "notes.txt"},
                outcome={"ok": True},
            )
            ev2 = append_event(
                db,
                request_id="restore-req-2",
                session_id="restore-sess-1",
                tool_name="run_command",
                decision="deny",
                arguments={"cmd": "echo blocked"},
                outcome={"ok": False},
            )
            checkpoint_store.create_checkpoint(db, sequence=ev2.sequence, head_hash=ev2.event_hash)
            db.commit()
            assert verify_chain(db, checkpoint_store) == (True, "ok")
    finally:
        src_engine.dispose()

    keypair = generate_test_backup_keypair()
    backup_dir = tmp_path / "backups"
    backup_res = backup_postgresql(
        database_url=source_url,
        output_dir=backup_dir,
        encryption_public_key=keypair.public_key,
        target_mode="disposable",
    )

    restore_res = restore_postgresql(
        manifest_path=backup_res.manifest_path,
        database_url=restore_url,
        private_key=keypair.private_key,
        target_mode="disposable",
        checkpoint_store=checkpoint_store,
    )

    assert restore_res.backup_id == backup_res.backup_id
    assert restore_res.database["name"] == parsed_dst.database
    assert restore_res.alembic_checked is True
    assert "(head)" in restore_res.alembic_revision or restore_res.alembic_revision
    assert restore_res.audit_chain_verified is True
    assert restore_res.audit_chain_message == "ok"
    assert restore_res.table_row_counts["users"] >= 1
    assert restore_res.table_row_counts["roles"] >= 1
    assert restore_res.table_row_counts["user_roles"] >= 1
    assert restore_res.table_row_counts["audit_events"] == 2
    assert restore_res.table_row_counts["audit_checkpoints"] == 1

    # Verify restored records & foreign-key constraint integrity directly on restored DB
    dst_engine = make_engine(restore_url)
    try:
        with make_session_factory(dst_engine)() as db:
            restored_user = db.get(User, user_id)
            assert restored_user is not None
            assert restored_user.email == "restore.verify@example.test"
            restored_ur = db.scalar(
                select(UserRole).where(UserRole.user_id == user_id, UserRole.role_id == role_id)
            )
            assert restored_ur is not None
            events = db.scalars(select(AuditEvent).order_by(AuditEvent.sequence)).all()
            assert [e.request_id for e in events] == ["restore-req-1", "restore-req-2"]
            # Foreign-key constraints still enforced post-restore
            with pytest.raises(Exception):
                db.execute(
                    text("INSERT INTO user_roles (user_id, role_id) VALUES (:u, :r)"),
                    {"u": str(uuid.uuid4()), "r": role_id},
                )
            db.rollback()
    finally:
        dst_engine.dispose()

    # Refusing second restore into the now-populated target database
    with pytest.raises(Exception, match="Refusing to overwrite non-empty"):
        restore_postgresql(
            manifest_path=backup_res.manifest_path,
            database_url=restore_url,
            private_key=keypair.private_key,
            target_mode="disposable",
        )

    # Also test CLI restore against a third empty DB if provided, or verify_restored_database standalone
    cli_restore_url = os.getenv("P072_TEST_POSTGRES_CLI_RESTORE_URL")
    if cli_restore_url:
        priv_path = tmp_path / "live-restore-priv.pem"
        save_private_key_pem(keypair.private_key, priv_path, password="Live-Restore-Pw-1")
        cli_env = {
            **os.environ,
            "P072_RESTORE_DATABASE_URL": cli_restore_url,
            "P072_BACKUP_PRIVATE_KEY_PASSWORD": "Live-Restore-Pw-1",
        }
        cli_proc = subprocess.run(
            [
                sys.executable,
                str(BACKEND / "scripts" / "backup_postgres.py"),
                "restore",
                "--manifest", str(backup_res.manifest_path),
                "--private-key-file", str(priv_path),
            ],
            env=cli_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_proc.returncode == 0, cli_proc.stderr
        assert f"RESTORE_OK id={backup_res.backup_id}" in cli_proc.stdout
        verify_restored_database(database_url=cli_restore_url, checkpoint_store=checkpoint_store)
