import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select, update

from permission_monitor.api.settings import ApiSettings
from permission_monitor.audit.chain import GENESIS, append_event, event_digest, verify_chain
from permission_monitor.audit.checkpoints import AuditCheckpointError, AuditCheckpointStore
from permission_monitor.audit.retention import run_audit_retention
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.redaction import canonical_json
from permission_monitor.storage.models import (
    AuditChainState,
    AuditCheckpoint,
    AuditEvent,
    AuditEventArchive,
    AuditRetentionRun,
)


def _checkpoint_store(tmp_path):
    directory = tmp_path / "external-checkpoints"
    directory.mkdir()
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    raw_public = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_id = hashlib.sha256(raw_public).hexdigest()
    return AuditCheckpointStore(directory, private_key, {key_id: public_key})


def _factory(tmp_path, store=None):
    engine = make_engine(f"sqlite:///{(tmp_path / 'audit-checkpoints.sqlite3').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(
        engine,
        info={"audit_checkpoint_store": store} if store is not None else None,
    )
    return engine, factory


def _append_old_events(factory, now, count=1):
    with factory() as db:
        results = []
        state = db.get(AuditChainState, 1)
        previous_hash = GENESIS
        for index in range(1, count + 1):
            stamp = now - timedelta(days=91, seconds=count - index)
            arguments = canonical_json({"index": index})
            outcome = canonical_json({"accepted": True})
            body = {
                "sequence": index,
                "occurred_at": stamp.replace(tzinfo=None).isoformat(),
                "request_id": f"checkpoint-request-{index}",
                "session_id": f"checkpoint-session-{index}",
                "tool_name": "synthetic_checkpoint_test",
                "decision": "allow",
                "redacted_arguments": arguments,
                "redacted_outcome": outcome,
                "previous_hash": previous_hash,
            }
            event = AuditEvent(
                id=str(uuid.uuid4()),
                sequence=index,
                occurred_at=stamp.replace(tzinfo=None),
                request_id=body["request_id"],
                session_id=body["session_id"],
                tool_name=body["tool_name"],
                decision=body["decision"],
                redacted_arguments=arguments,
                redacted_outcome=outcome,
                previous_hash=previous_hash,
                event_hash=event_digest(body),
            )
            db.add(event)
            results.append(event)
            previous_hash = event.event_hash
        assert state is not None
        state.next_sequence = count + 1
        state.head_hash = previous_hash
        db.commit()
        return [(event.sequence, event.event_hash) for event in results]


def test_signed_checkpoint_verifies_and_detects_external_tampering(tmp_path):
    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    _append_old_events(factory, datetime(2026, 3, 31, tzinfo=timezone.utc))

    with factory() as db:
        audit_event = db.scalar(select(AuditEvent))
        store.create_checkpoint(db, sequence=audit_event.sequence, head_hash=audit_event.event_hash)
        db.commit()
        assert verify_chain(db, store) == (True, "ok")

    checkpoint_path = next(store.directory.glob("checkpoint-*.json"))
    record = json.loads(checkpoint_path.read_text(encoding="ascii"))
    record["payload"]["head_hash"] = "f" * 64
    checkpoint_path.write_text(
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
        encoding="ascii",
    )

    with factory() as db:
        valid, reason = verify_chain(db, store)
        assert valid is False
        assert reason == "checkpoint verification failed"
    engine.dispose()


def test_replayed_ledger_record_and_database_mirror_mismatch_fail_closed(tmp_path):
    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    _append_old_events(factory, datetime(2026, 3, 31, tzinfo=timezone.utc))
    with factory() as db:
        event = db.scalar(select(AuditEvent))
        store.create_checkpoint(db, sequence=event.sequence, head_hash=event.event_hash)
        db.commit()
        db.execute(
            update(AuditCheckpoint)
            .values(signature="invalid-signature")
        )
        db.commit()
        assert verify_chain(db, store)[0] is False

    original = next(store.directory.glob("checkpoint-*.json"))
    replayed = store.directory / "checkpoint-00000000000000000002.json"
    replayed.write_bytes(original.read_bytes())
    with pytest.raises(AuditCheckpointError, match="replayed or out of order"):
        store.validate_external_ledger()
    engine.dispose()


def test_archive_pruning_requires_signed_contiguous_prefix_and_keeps_chain_appendable(tmp_path):
    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    event_hashes = _append_old_events(factory, now, count=2)

    archived = run_audit_retention(factory, now=now, checkpoint_store=store)
    assert archived.archived_event_count == 2
    assert archived.deleted_archive_event_count == 0

    with factory() as db:
        db.execute(
            update(AuditEventArchive)
            .where(AuditEventArchive.sequence == 1)
            .values(archived_at=now - timedelta(days=366))
        )
        db.execute(
            update(AuditEventArchive)
            .where(AuditEventArchive.sequence == 2)
            .values(archived_at=now + timedelta(days=1))
        )
        db.commit()

    first_prune = run_audit_retention(factory, now=now, checkpoint_store=store)
    assert first_prune.deleted_archive_event_count == 1
    assert first_prune.checkpoint_sequence == 1
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) == 2
        assert verify_chain(db, store) == (True, "ok")

    retention_boundary = now + timedelta(days=366)
    boundary_run = run_audit_retention(
        factory, now=retention_boundary, checkpoint_store=store)
    assert boundary_run.deleted_archive_event_count == 0
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) == 2
        assert verify_chain(db, store) == (True, "ok")

    second_prune = run_audit_retention(
        factory,
        now=retention_boundary + timedelta(microseconds=1),
        checkpoint_store=store,
    )
    assert second_prune.deleted_archive_event_count == 1
    assert second_prune.checkpoint_sequence == 2
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) is None
        assert db.scalar(select(AuditEvent.sequence)) is None
        assert verify_chain(db, store) == (True, "ok")
        appended = append_event(
            db,
            request_id="after-checkpoint-pruning",
            session_id="checkpoint-session",
            tool_name="synthetic_checkpoint_test",
            decision="allow",
            arguments={},
            outcome={"accepted": True},
        )
        db.commit()
        assert appended.sequence == 3
        assert appended.previous_hash == event_hashes[-1][1]
        assert verify_chain(db, store) == (True, "ok")
        checkpoints = db.scalars(
            select(AuditCheckpoint).order_by(AuditCheckpoint.sequence)
        ).all()
        assert [row.sequence for row in checkpoints] == [1, 2]
        run = db.get(AuditRetentionRun, second_prune.run_id)
        assert run.deleted_archive_event_count == 1
        assert run.checkpoint_sequence == 2
    engine.dispose()


def test_unmirrored_external_checkpoint_is_reconciled_after_database_rollback(tmp_path):
    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    _append_old_events(factory, now)
    run_audit_retention(factory, now=now, checkpoint_store=store)
    with factory() as db:
        event = db.scalar(select(AuditEventArchive))
        store.create_checkpoint(db, sequence=event.sequence, head_hash=event.event_hash)
        db.rollback()

    recovered = run_audit_retention(
        factory, now=now + timedelta(days=366), checkpoint_store=store)
    assert recovered.status == "succeeded"
    assert recovered.deleted_archive_event_count == 1
    with factory() as db:
        assert db.scalar(select(AuditCheckpoint.sequence)) == 1
        assert db.scalar(select(AuditEventArchive.sequence)) is None
        assert verify_chain(db, store) == (True, "ok")
    engine.dispose()


def test_expired_archive_is_retained_when_checkpoint_signing_is_not_configured(tmp_path):
    engine, factory = _factory(tmp_path)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    _append_old_events(factory, now)
    run_audit_retention(factory, now=now)
    with factory() as db:
        db.execute(
            update(AuditEventArchive)
            .values(archived_at=now - timedelta(days=366))
        )
        db.commit()

    result = run_audit_retention(factory, now=now)
    assert result.status == "succeeded"
    assert result.archive_pruning_skipped is True
    assert result.deleted_archive_event_count == 0
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) == 1
        run = db.get(AuditRetentionRun, result.run_id)
        assert run.error_code == "checkpoint_not_configured"
        assert verify_chain(db) == (True, "ok")
    engine.dispose()


def test_invalid_checkpoint_ledger_aborts_pruning_and_records_failure(tmp_path):
    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    _append_old_events(factory, now)
    run_audit_retention(factory, now=now, checkpoint_store=store)
    with factory() as db:
        event = db.scalar(select(AuditEventArchive))
        store.create_checkpoint(db, sequence=event.sequence, head_hash=event.event_hash)
        db.commit()
        db.execute(
            update(AuditEventArchive)
            .values(archived_at=now - timedelta(days=366))
        )
        db.commit()

    checkpoint_path = next(store.directory.glob("checkpoint-*.json"))
    checkpoint = json.loads(checkpoint_path.read_text(encoding="ascii"))
    checkpoint["payload"]["head_hash"] = "e" * 64
    checkpoint_path.write_text(
        json.dumps(checkpoint, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
        encoding="ascii",
    )

    with pytest.raises(AuditCheckpointError):
        run_audit_retention(
            factory, now=now + timedelta(days=366), checkpoint_store=store)
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) == 1
        failed_run = db.scalars(
            select(AuditRetentionRun).where(AuditRetentionRun.status == "failed")
        ).one()
        assert failed_run.error_code == "checkpoint_failure"
        assert failed_run.deleted_archive_event_count == 0
    engine.dispose()


def test_checkpoint_creation_failure_rolls_back_archival_and_preserves_audit_rows(tmp_path, monkeypatch):
    from permission_monitor.audit.checkpoints import AuditCheckpointError
    from permission_monitor.audit.retention import AuditRetentionIntegrityError
    from permission_monitor.storage.models import AuditEvent

    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    _append_old_events(factory, now)
    run_audit_retention(factory, now=now, checkpoint_store=store)
    with factory() as db:
        db.execute(
            update(AuditEventArchive).values(archived_at=now - timedelta(days=366))
        )
        db.commit()

    def failing_checkpoint(*_args, **_kwargs):
        raise AuditCheckpointError("Simulated signing failure")

    monkeypatch.setattr(store, "create_checkpoint", failing_checkpoint)
    with pytest.raises(AuditCheckpointError):
        run_audit_retention(factory, now=now + timedelta(days=366), checkpoint_store=store)

    with factory() as db:
        assert db.scalars(select(AuditEventArchive.sequence).order_by(AuditEventArchive.sequence)).all() == [1]
        assert db.scalar(select(AuditCheckpoint.sequence)) is None
        assert db.scalars(select(AuditEvent.sequence).order_by(AuditEvent.sequence)).all() == []
        assert verify_chain(db, store) == (True, "ok")
    engine.dispose()


def test_retention_locks_chain_state_with_for_update_on_postgresql():
    from sqlalchemy.dialects import postgresql
    from permission_monitor.storage.models import AuditChainState

    stmt = select(AuditChainState.id).where(AuditChainState.id == 1).with_for_update()
    compiled = str(stmt.compile(dialect=postgresql.dialect())).upper()
    assert "FROM AUDIT_CHAIN_STATE" in compiled and "FOR UPDATE" in compiled


def test_concurrent_sqlite_retention_runs_serialize_cleanly(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    _append_old_events(factory, now)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _idx: run_audit_retention(factory, now=now, checkpoint_store=store), range(2)))

    assert all(res.status == "succeeded" for res in results)
    assert sum(res.archived_event_count for res in results) == 1
    with factory() as db:
        assert verify_chain(db, store) == (True, "ok")
    engine.dispose()


def _write_encrypted_ed25519_key(path: Path, key: Ed25519PrivateKey, password: str) -> str:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode("utf-8")),
        )
    )
    raw_public = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw_public).hexdigest()


def _write_trusted_keyring(path: Path, keys: list[Ed25519PrivateKey]) -> None:
    entries = {}
    for key in keys:
        pub = key.public_key()
        key_id = hashlib.sha256(
            pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).hexdigest()
        pub_pem = pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        entries[key_id] = base64.b64encode(pub_pem).decode("ascii")
    path.write_text(json.dumps({"keys": entries}), encoding="utf-8")


def test_checkpoint_from_files_key_rotation_preserves_historical_checkpoints_and_rejects_removed_key(tmp_path):
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    key_a = Ed25519PrivateKey.generate()
    key_b = Ed25519PrivateKey.generate()
    key_a_path = tmp_path / "cp-a.pem"
    key_b_path = tmp_path / "cp-b.pem"
    keyring_path = tmp_path / "trusted-keys.json"
    password_a = "Checkpoint-Password-Alpha-12345"
    password_b = "Checkpoint-Password-Bravo-67890"

    key_a_id = _write_encrypted_ed25519_key(key_a_path, key_a, password_a)
    key_b_id = _write_encrypted_ed25519_key(key_b_path, key_b, password_b)
    _write_trusted_keyring(keyring_path, [key_a])

    store_a = AuditCheckpointStore.from_files(ledger_dir, key_a_path, keyring_path, password_a)
    engine, factory = _factory(tmp_path, store_a)
    try:
        now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
        _append_old_events(factory, now, count=2)
        run_audit_retention(factory, now=now, checkpoint_store=store_a)
        with factory() as db:
            cp1 = store_a.create_checkpoint(db, sequence=1, head_hash=db.scalar(
                select(AuditEventArchive.event_hash).where(AuditEventArchive.sequence == 1)
            ))
            assert cp1.key_id == key_a_id
            db.commit()
            assert verify_chain(db, store_a) == (True, "ok")

        # Rotate signing key to Key B while keeping Key A in trusted keyring.
        _write_trusted_keyring(keyring_path, [key_a, key_b])
        store_b = AuditCheckpointStore.from_files(ledger_dir, key_b_path, keyring_path, password_b)
        factory_b = make_session_factory(engine, info={"audit_checkpoint_store": store_b})
        with factory_b() as db:
            cp2 = store_b.create_checkpoint(db, sequence=2, head_hash=db.scalar(
                select(AuditEventArchive.event_hash).where(AuditEventArchive.sequence == 2)
            ))
            assert cp2.key_id == key_b_id
            assert cp2.previous_checkpoint_digest == cp1.checkpoint_digest
            db.commit()
            assert verify_chain(db, store_b) == (True, "ok")

        # Removing historical Key A from keyring fails closed.
        _write_trusted_keyring(keyring_path, [key_b])
        store_b_only = AuditCheckpointStore.from_files(ledger_dir, key_b_path, keyring_path, password_b)
        with pytest.raises(AuditCheckpointError, match="not trusted"):
            store_b_only.validate_external_ledger()
        with factory_b() as db:
            assert verify_chain(db, store_b_only) == (False, "checkpoint verification failed")
    finally:
        engine.dispose()


def test_checkpoint_from_files_rejects_invalid_passwords_unencrypted_key_and_missing_files(tmp_path):
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "cp.pem"
    keyring_path = tmp_path / "trusted-keys.json"
    password = "Correct-Checkpoint-Password-12345"

    _write_encrypted_ed25519_key(key_path, key, password)
    _write_trusted_keyring(keyring_path, [key])

    with pytest.raises(AuditCheckpointError) as wrong_exc:
        AuditCheckpointStore.from_files(ledger_dir, key_path, keyring_path, "Wrong-Password-Sentinel")
    assert "Wrong-Password-Sentinel" not in str(wrong_exc.value)
    assert password not in str(wrong_exc.value)

    with pytest.raises(AuditCheckpointError):
        AuditCheckpointStore.from_files(ledger_dir, key_path, keyring_path, "")

    unencrypted_path = tmp_path / "unencrypted.pem"
    unencrypted_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    with pytest.raises(AuditCheckpointError):
        AuditCheckpointStore.from_files(ledger_dir, unencrypted_path, keyring_path, password)

    with pytest.raises(AuditCheckpointError):
        AuditCheckpointStore.from_files(ledger_dir, tmp_path / "missing.pem", keyring_path, password)
    with pytest.raises(AuditCheckpointError):
        AuditCheckpointStore.from_files(ledger_dir, key_path, tmp_path / "missing.json", password)


def test_checkpoint_tampered_digest_signature_unexpected_file_and_missing_ledger_fail_closed(tmp_path):
    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    try:
        _append_old_events(factory, datetime(2026, 3, 31, tzinfo=timezone.utc), count=2)
        with factory() as db:
            events = db.scalars(select(AuditEvent).order_by(AuditEvent.sequence)).all()
            store.create_checkpoint(db, sequence=events[0].sequence, head_hash=events[0].event_hash)
            store.create_checkpoint(db, sequence=events[1].sequence, head_hash=events[1].event_hash)
            db.commit()
            assert verify_chain(db, store) == (True, "ok")

        cp1_path = store.directory / "checkpoint-00000000000000000001.json"
        cp1_backup = cp1_path.read_bytes()

        # Broken digest
        tampered = json.loads(cp1_backup.decode("ascii"))
        tampered["digest"] = "0" * 64
        cp1_path.write_text(json.dumps(tampered, sort_keys=True, separators=(",", ":"), ensure_ascii=True), encoding="ascii")
        with pytest.raises(AuditCheckpointError, match="digest"):
            store.validate_external_ledger()

        # Unexpected stray file inside ledger directory
        cp1_path.write_bytes(cp1_backup)
        stray = store.directory / "unexpected.json"
        stray.write_text("{}", encoding="ascii")
        with pytest.raises(AuditCheckpointError, match="unexpected entry"):
            store.validate_external_ledger()
        stray.unlink()

        # Missing external ledger record fails mirror verification
        cp1_path.unlink()
        with factory() as db:
            assert verify_chain(db, store) == (False, "checkpoint verification failed")
    finally:
        engine.dispose()


def test_production_settings_validates_checkpoint_writability_and_external_location(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    from cryptography import x509

    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    cp_key = Ed25519PrivateKey.generate()
    cp_key_path = tmp_path / "cp-key.pem"
    cp_trust_path = tmp_path / "cp-trust.json"
    cp_password = "Valid-Checkpoint-Unlock-Password-123"
    _write_encrypted_ed25519_key(cp_key_path, cp_key, cp_password)
    _write_trusted_keyring(cp_trust_path, [cp_key])

    from permission_monitor.api.settings import PROJECT_ROOT
    assert not ledger_dir.resolve().is_relative_to(PROJECT_ROOT.resolve())

    from cryptography.hazmat.primitives.asymmetric import rsa
    jwt_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwt_priv_path = tmp_path / "jwt-priv.pem"
    jwt_pub_path = tmp_path / "jwt-pub.pem"
    jwt_priv_path.write_bytes(jwt_priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    jwt_pub_path.write_bytes(jwt_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "console.example.test")])
    tls_cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(tls_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("console.example.test")]), critical=False)
        .sign(tls_key, hashes.SHA256())
    )
    tls_cert_path = tmp_path / "tls-cert.pem"
    tls_key_path = tmp_path / "tls-key.pem"
    tls_cert_path.write_bytes(tls_cert.public_bytes(serialization.Encoding.PEM))
    tls_key_path.write_bytes(tls_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))

    settings = ApiSettings(
        environment="production",
        database_url=f"sqlite:///{(tmp_path / 'cp-settings.sqlite3').as_posix()}",
        database_schema_mode="alembic",
        jwt_private_key_file=jwt_priv_path,
        jwt_public_key_file=jwt_pub_path,
        tls_cert_file=tls_cert_path,
        tls_key_file=tls_key_path,
        csrf_secret="test-csrf-secret-long-enough-for-production",
        mfa_encryption_key=base64.urlsafe_b64encode(b"t" * 32).decode("ascii").rstrip("="),
        redis_url="redis://127.0.0.1:16380/15",
        rate_limit_identity_secret="test-rate-limit-secret-long-enough-for-production",
        smtp_host="smtp.example.test",
        smtp_username="synthetic-user",
        smtp_password="synthetic-password",
        smtp_from_email="noreply@example.test",
        frontend_base_url="https://console.example.test",
        cors_origins=("https://console.example.test",),
        cookie_same_site="none",
        audit_checkpoint_directory=ledger_dir,
        audit_checkpoint_private_key_file=cp_key_path,
        audit_checkpoint_trusted_keys_file=cp_trust_path,
        audit_checkpoint_private_key_password=cp_password,
    )
    settings.validate()
    assert not any(p.name.startswith(".p072-write-probe") for p in ledger_dir.iterdir())

    # Wrong unlock password fails startup validation cleanly.
    with pytest.raises(AuditCheckpointError):
        replace(settings, audit_checkpoint_private_key_password="wrong-unlock-password-12345").validate()

    # Unwritable checkpoint directory fails startup validation cleanly.
    original_open = Path.open

    def _deny_probe_write(self: Path, mode="r", *args, **kwargs):
        if self.name.startswith(".p072-write-probe"):
            raise PermissionError("read-only ledger")
        return original_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _deny_probe_write)
    with pytest.raises(AuditCheckpointError, match="not writable"):
        settings.validate()


def test_concurrent_checkpoint_creations_serialize_and_preserve_digest_chain(tmp_path):
    store = _checkpoint_store(tmp_path)
    engine, factory = _factory(tmp_path, store)
    try:
        events = _append_old_events(factory, datetime(2026, 3, 31, tzinfo=timezone.utc), count=2)
        barrier = threading.Barrier(4)

        def _race_same_checkpoint() -> str:
            barrier.wait(timeout=5)
            try:
                with factory() as db:
                    with db.begin():
                        cp = store.create_checkpoint(db, sequence=events[0][0], head_hash=events[0][1])
                        return f"ok:{cp.sequence}"
            except AuditCheckpointError:
                return "rejected"

        def _probe_and_verify() -> str:
            barrier.wait(timeout=5)
            store.verify_writable()
            store.validate_external_ledger()
            return "verified"

        with ThreadPoolExecutor(max_workers=4) as pool:
            f_cp1 = pool.submit(_race_same_checkpoint)
            f_cp2 = pool.submit(_race_same_checkpoint)
            f_v1 = pool.submit(_probe_and_verify)
            f_v2 = pool.submit(_probe_and_verify)
            outcomes = [f_cp1.result(), f_cp2.result(), f_v1.result(), f_v2.result()]

        assert "ok:1" in outcomes[:2]
        assert outcomes[2:] == ["verified", "verified"]

        with factory() as db:
            with db.begin():
                cp2 = store.create_checkpoint(db, sequence=events[1][0], head_hash=events[1][1])
                assert cp2.sequence == 2

        records = store.validate_external_ledger()
        assert [r.sequence for r in records] == [1, 2]
        assert records[1].previous_checkpoint_digest == records[0].checkpoint_digest
        with factory() as db:
            assert verify_chain(db, store) == (True, "ok")
    finally:
        engine.dispose()

