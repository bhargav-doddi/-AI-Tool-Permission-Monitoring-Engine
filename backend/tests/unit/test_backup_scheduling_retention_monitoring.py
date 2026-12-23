"""Unit and API tests for Task 5D.13 backup scheduling, GFS retention, and operational monitoring."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from permission_monitor.audit.chain import append_event
from permission_monitor.audit.checkpoints import AuditCheckpointStore, _key_id
from permission_monitor.audit.ledger_backup import backup_audit_ledger
from permission_monitor.identity.tokens import issue_access_token
from permission_monitor.storage.backup import (
    PG_CUSTOM_DUMP_MAGIC,
    BackupError,
    encrypt_file_authenticated,
    generate_test_backup_keypair,
    key_fingerprint,
    save_public_key_pem,
)
from permission_monitor.storage.backup_monitoring import (
    BackupMonitoringStore,
    acquire_backup_operation_lock,
    evaluate_backup_health,
    resolve_contained_path,
    sanitize_monitoring_text,
)
from permission_monitor.storage.backup_orchestrator import (
    LocalEncryptedStagingStore,
    LocalSimulatedOffHostStore,
    _compute_pair_digest,
)
from permission_monitor.storage.backup_retention import (
    BackupRetentionApprovalError,
    GfsRetentionPolicy,
    execute_backup_retention,
)
from permission_monitor.storage.backup_scheduler import (
    BackupScheduler,
    BackupSchedulerError,
    JobRunResult,
    ScheduleRule,
    compute_due_slot,
    make_inventory_verify_runner,
    make_wal_verify_runner,
)
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import Session as UserSession, User, UserRole, Role

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = REPO_ROOT / "backend"
SCHEDULER_CLI = BACKEND_ROOT / "scripts" / "backup_scheduler.py"


class _NoopRateLimitBackend:
    def consume(self, _key, *, rule):
        return True, float(rule.window_seconds)

    def close(self):
        return None


def _write_wal_segment(wal_dir: Path, name: str, size: int = 1024) -> None:
    wal_dir.mkdir(parents=True, exist_ok=True)
    payload = b"W" * size
    (wal_dir / name).write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    (wal_dir / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")


def _write_synthetic_pg_backup(
    pg_dir: Path,
    *,
    keypair,
    created_at_utc: str,
    backup_id: str | None = None,
) -> tuple[Path, Path, str]:
    pg_dir.mkdir(parents=True, exist_ok=True)
    bid = backup_id or f"pg-{uuid.uuid4().hex[:10]}"
    raw = pg_dir / f".{bid}.tmp"
    raw.write_bytes(PG_CUSTOM_DUMP_MAGIC + b"synthetic-dump-payload" * 4)
    art = pg_dir / f"{bid}.pgdump.enc"
    mf = pg_dir / f"{bid}.manifest.json"
    c_sha, p_sha, c_sz, p_sz = encrypt_file_authenticated(
        raw, art, public_key=keypair.public_key, backup_id=bid, chunk_size=1024
    )
    raw.unlink()
    mf.write_text(
        json.dumps(
            {
                "version": 1,
                "backup_id": bid,
                "created_at_utc": created_at_utc,
                "database": {"dialect": "postgresql", "host": "127.0.0.1", "port": 55433, "name": "p072_migration_tmp_1"},
                "format": "pg_dump_custom",
                "encryption": {
                    "algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
                    "key_fingerprint": keypair.key_fingerprint,
                    "chunk_size": 1024,
                },
                "artifact_filename": art.name,
                "ciphertext_size_bytes": c_sz,
                "ciphertext_sha256": c_sha,
                "plaintext_size_bytes": p_sz,
                "plaintext_sha256": p_sha,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return mf, art, bid


def _setup_source_ledger(tmp_path: Path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "src.sqlite3"
    engine = make_engine(f"sqlite:///{db_path.as_posix()}")
    initialize_database(engine)
    ledger_dir = tmp_path / "ext_ledger"
    ledger_dir.mkdir()
    trusted_path = tmp_path / "trusted_keys.json"
    priv_path = tmp_path / "cp_priv.pem"
    cp_pw = "Ledger-Retention-Test-1"
    cp_key = Ed25519PrivateKey.generate()
    priv_path.write_bytes(
        cp_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(cp_pw.encode("utf-8")),
        )
    )
    pub = cp_key.public_key()
    pub_pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    trusted_path.write_text(json.dumps({"keys": {_key_id(pub): base64.b64encode(pub_pem).decode("ascii")}}), encoding="utf-8")

    store = AuditCheckpointStore.from_files(ledger_dir, priv_path, trusted_path, cp_pw)
    factory = make_session_factory(engine, info={"audit_checkpoint_store": store})
    with factory() as db:
        ev = append_event(
            db,
            request_id="ret-req-1",
            session_id="ret-sess-1",
            tool_name="read_file",
            decision="allow",
            arguments={"p": "x"},
            outcome={"ok": True},
        )
        store.create_checkpoint(db, sequence=ev.sequence, head_hash=ev.event_hash)
        db.commit()
    engine.dispose()
    return ledger_dir, trusted_path


def _write_synthetic_coordinated_set(
    staging: LocalEncryptedStagingStore,
    *,
    pg_kp,
    ledger_kp,
    src_ledger_dir: Path,
    trusted_keys_path: Path,
    created_at_utc: str,
    coord_id: str,
    offhost: LocalSimulatedOffHostStore | None = None,
) -> Path:
    pg_mf, pg_art, pg_id = _write_synthetic_pg_backup(
        staging.postgres_dir(), keypair=pg_kp, created_at_utc=created_at_utc, backup_id=f"pg-{coord_id}"
    )
    lg_res = backup_audit_ledger(
        ledger_dir=src_ledger_dir,
        trusted_keys_file=trusted_keys_path,
        output_dir=staging.ledger_dir(),
        encryption_public_key=ledger_kp.public_key,
        chunk_size=1024,
    )
    # Stamp ledger manifest created_at_utc & update hashes cleanly
    lg_doc = json.loads(lg_res.manifest_path.read_text(encoding="utf-8"))
    lg_doc["created_at_utc"] = created_at_utc
    lg_res.manifest_path.write_text(json.dumps(lg_doc, indent=2, sort_keys=True), encoding="utf-8")

    pg_doc = json.loads(pg_mf.read_text(encoding="utf-8"))
    pg_mf_sha = hashlib.sha256(pg_mf.read_bytes()).hexdigest()
    lg_mf_sha = hashlib.sha256(lg_res.manifest_path.read_bytes()).hexdigest()
    pair_digest = _compute_pair_digest(
        coordination_id=coord_id,
        postgres_backup_id=pg_id,
        postgres_ciphertext_sha256=pg_doc["ciphertext_sha256"],
        ledger_backup_id=lg_res.backup_id,
        ledger_ciphertext_sha256=lg_res.ciphertext_sha256,
    )
    coord_mf = staging.coordination_dir() / f"{coord_id}.coord.json"
    coord_mf.write_text(
        json.dumps(
            {
                "version": 1,
                "coordination_id": coord_id,
                "created_at_utc": created_at_utc,
                "format": "p072_coordinated_backup_v1",
                "attempt_count": 1,
                "postgres": {
                    "backup_id": pg_id,
                    "manifest_filename": pg_mf.name,
                    "artifact_filename": pg_art.name,
                    "manifest_sha256": pg_mf_sha,
                    "ciphertext_sha256": pg_doc["ciphertext_sha256"],
                    "plaintext_sha256": pg_doc["plaintext_sha256"],
                    "ciphertext_size_bytes": pg_doc["ciphertext_size_bytes"],
                    "plaintext_size_bytes": pg_doc["plaintext_size_bytes"],
                    "key_fingerprint": pg_kp.key_fingerprint,
                    "database": pg_doc["database"],
                },
                "ledger": {
                    "backup_id": lg_res.backup_id,
                    "manifest_filename": lg_res.manifest_path.name,
                    "artifact_filename": lg_res.artifact_path.name,
                    "manifest_sha256": lg_mf_sha,
                    "ciphertext_sha256": lg_res.ciphertext_sha256,
                    "plaintext_sha256": lg_res.plaintext_sha256,
                    "ciphertext_size_bytes": lg_res.ciphertext_size_bytes,
                    "plaintext_size_bytes": lg_res.plaintext_size_bytes,
                    "key_fingerprint": lg_res.key_fingerprint,
                    "checkpoint_count": lg_res.checkpoint_count,
                    "min_sequence": lg_doc["min_sequence"],
                    "max_sequence": lg_doc["max_sequence"],
                    "trusted_key_ids": list(lg_res.trusted_key_ids),
                },
                "pair_digest_sha256": pair_digest,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    if offhost is not None:
        offhost.upload_artifact(
            lg_res.artifact_path,
            f"ledger/{lg_res.artifact_path.name}",
            expected_sha256=lg_res.ciphertext_sha256,
            immutable=True,
        )
    return coord_mf


def _write_synthetic_basebackup_dir(
    staging_root: Path,
    *,
    bb_id: str,
    created_at_utc: str,
    start_lsn: str,
    end_lsn: str,
) -> Path:
    import io
    import tarfile

    bb_dir = staging_root / "basebackups" / bb_id
    bb_dir.mkdir(parents=True, exist_ok=True)
    tar_path = bb_dir / "base.tar.gz"
    with tarfile.open(tar_path, mode="w:gz") as tf:
        data = b"listen_addresses='*'\n"
        ti = tarfile.TarInfo("postgresql.conf")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    pg_mf = bb_dir / "backup_manifest"
    pg_mf.write_text(
        json.dumps(
            {
                "PostgreSQL-Backup-Manifest-Version": 2,
                "WAL-Ranges": [{"Timeline": 1, "Start-LSN": start_lsn, "End-LSN": end_lsn}],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    raw = tar_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    pg_sha = hashlib.sha256(pg_mf.read_bytes()).hexdigest()
    mf = bb_dir / f"{bb_id}.pitr.manifest.json"
    mf.write_text(
        json.dumps(
            {
                "version": 1,
                "basebackup_id": bb_id,
                "created_at_utc": created_at_utc,
                "format": "pg_basebackup_targz",
                "wal_method": "none",
                "encrypted": False,
                "encryption": None,
                "artifact_filename": "base.tar.gz",
                "pg_manifest_filename": "backup_manifest",
                "pg_manifest_sha256": pg_sha,
                "ciphertext_size_bytes": len(raw),
                "ciphertext_sha256": sha,
                "plaintext_size_bytes": len(raw),
                "plaintext_sha256": sha,
                "database": {"dialect": "postgresql", "host": "postgres", "port": 5432, "user": "p072_pitr_repl"},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return mf


def test_scheduler_disabled_by_default_and_duplicate_prevention(tmp_path: Path):
    staging = tmp_path / "staging"
    sched_off = BackupScheduler(staging_root=staging)  # default enabled=False
    calls = 0

    def _run_ok() -> JobRunResult:
        nonlocal calls
        calls += 1
        return JobRunResult(backup_id="pg-1", size_bytes=123)

    rule = ScheduleRule(name="nightly-pg", job_type="postgres_backup", cadence="daily", hour=2, minute=0)
    sched_off.register_job(rule, _run_ok)
    assert sched_off.run_pending(now=datetime(2026, 12, 19, 3, 0, tzinfo=timezone.utc)) == []
    assert calls == 0
    with pytest.raises(BackupSchedulerError, match="disabled by default"):
        sched_off.start()

    state = BackupMonitoringStore(staging).load_state()
    assert state["scheduler_health"]["enabled"] is False

    # Enable explicitly: rejects duplicate names and identical job schedules
    sched_on = BackupScheduler(staging_root=staging, enabled=True)
    sched_on.register_job(rule, _run_ok)
    with pytest.raises(BackupSchedulerError, match="Duplicate scheduled job name"):
        sched_on.register_job(rule, _run_ok)
    with pytest.raises(BackupSchedulerError, match="Duplicate schedule specification"):
        sched_on.register_job(
            ScheduleRule(name="nightly-pg-dup", job_type="postgres_backup", cadence="daily", hour=2, minute=0),
            _run_ok,
        )

    # Same slot does not re-execute (idempotent execution)
    t0 = datetime(2026, 12, 19, 3, 0, tzinfo=timezone.utc)
    first = sched_on.run_pending(now=t0)
    second = sched_on.run_pending(now=t0 + timedelta(minutes=10))
    assert len(first) == 1 and first[0]["status"] == "succeeded"
    assert second == []
    assert calls == 1


def test_scheduler_timezone_and_dst_slot_computation():
    rule_utc = ScheduleRule(name="daily-utc", job_type="wal_verify", cadence="daily", timezone_name="UTC", hour=1, minute=30)
    slot_key, _ = compute_due_slot(rule_utc, datetime(2026, 12, 19, 1, 29, tzinfo=timezone.utc))
    assert slot_key == "2026-12-18T01:30:00Z"

    rule_ny = ScheduleRule(
        name="daily-ny", job_type="coordinated_backup", cadence="daily", timezone_name="America/New_York", hour=2, minute=0
    )
    # 2026-12-19 06:59 UTC is 01:59 EST -> previous day slot 2026-12-18 02:00 EST = 07:00 UTC
    slot_ny, _ = compute_due_slot(rule_ny, datetime(2026, 12, 19, 6, 59, tzinfo=timezone.utc))
    assert slot_ny == "2026-12-18T07:00:00Z"

    rule_ist = ScheduleRule(
        name="weekly-ist", job_type="restore_drill", cadence="weekly", timezone_name="Asia/Kolkata", weekday=6, hour=8, minute=30
    )
    slot_ist, _ = compute_due_slot(rule_ist, datetime(2026, 12, 20, 4, 0, tzinfo=timezone.utc))
    assert slot_ist == "2026-12-20T03:00:00Z"

    with pytest.raises(BackupSchedulerError, match="Invalid schedule timezone"):
        ScheduleRule(name="bad-tz", job_type="wal_verify", timezone_name="Mars/Olympus")


def test_scheduler_overlap_prevention_retry_backoff_and_graceful_shutdown(tmp_path: Path):
    staging = LocalEncryptedStagingStore(tmp_path / "staging")
    wal_dir = tmp_path / "wal"
    _write_wal_segment(wal_dir, "000000010000000000000001", size=1024)

    # 1. Overlap locking: hold staging operation lock -> scheduler skips job safely
    sched = BackupScheduler(staging_root=staging.root_dir, enabled=True)
    sched.register_job(
        ScheduleRule(name="wal-chk", job_type="wal_verify", cadence="interval", interval_seconds=60),
        make_wal_verify_runner(wal_archive_dir=wal_dir, expected_segment_size=1024),
    )
    with acquire_backup_operation_lock(staging.root_dir):
        overlap_res = sched.run_pending(now=datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc))
        assert overlap_res[0]["status"] == "skipped_overlap"

    # Once unlocked, executes normally and updates wal_archive_health
    ok_res = sched.run_pending(now=datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc))
    assert ok_res[0]["status"] == "succeeded"

    # 2. Bounded backoff retries + secret scrubbing + recovery
    attempts = 0
    secret_str = "postgresql+psycopg2://p072_app:UltraSecret99@postgres:5432/project072"

    def _flaky_job() -> JobRunResult:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise BackupError(f"Transient connection error against {secret_str}")
        return JobRunResult(backup_id="pg-recovered-1", coordination_id="coord-recovered-1", size_bytes=4096)

    sched.register_job(
        ScheduleRule(
            name="coord-flaky",
            job_type="coordinated_backup",
            cadence="daily",
            hour=10,
            minute=0,
            max_retries=2,
            initial_backoff_seconds=10.0,
            max_backoff_seconds=15.0,
            backoff_multiplier=2.0,
        ),
        _flaky_job,
    )
    t_fail1 = datetime(2026, 12, 19, 10, 0, 5, tzinfo=timezone.utc)
    r1 = sched.run_pending(now=t_fail1)
    assert r1[0]["status"] == "failed"
    assert r1[0]["next_retry_at_utc"] == "2026-12-19T10:00:15Z"
    assert "UltraSecret99" not in r1[0]["error_message"]

    # Too early -> does not retry before backoff expires
    assert sched.run_pending(now=t_fail1 + timedelta(seconds=5)) == []
    assert attempts == 1

    # Second failure at +10s -> capped backoff at max_backoff_seconds=15s
    r2 = sched.run_pending(now=t_fail1 + timedelta(seconds=10))
    assert r2[0]["status"] == "failed"
    assert r2[0]["attempt"] == 2
    assert r2[0]["next_retry_at_utc"] == "2026-12-19T10:00:30Z"

    # Third attempt at +25s succeeds, clears pending_retries, resets consecutive_failures
    r3 = sched.run_pending(now=t_fail1 + timedelta(seconds=25))
    assert r3[0]["status"] == "succeeded"
    assert r3[0]["attempt"] == 3
    mon = BackupMonitoringStore(staging.root_dir)
    health = evaluate_backup_health(mon.load_state(), now=t_fail1 + timedelta(seconds=30))
    assert health["pending_retries"] == []
    assert health["scheduler_health"]["consecutive_failures"] == 0
    assert health["last_successful_backup"]["backup_id"] == "pg-recovered-1"
    raw_state_text = mon.state_path.read_text(encoding="utf-8") + mon.history_path.read_text(encoding="utf-8")
    assert "UltraSecret99" not in raw_state_text

    # 3. Graceful shutdown waits for in-flight job to complete
    started_evt = threading.Event()
    finish_evt = threading.Event()

    def _slow_drill() -> JobRunResult:
        started_evt.set()
        finish_evt.wait(timeout=2.0)
        return JobRunResult(details={"alembic_checked": True, "audit_chain_verified": True, "target": "disposable"})

    sched_bg = BackupScheduler(staging_root=staging.root_dir, enabled=True)
    sched_bg.register_job(
        ScheduleRule(name="slow-drill", job_type="restore_drill", cadence="interval", interval_seconds=5),
        _slow_drill,
    )
    sched_bg.start(poll_interval_seconds=0.05)
    assert started_evt.wait(timeout=2.0)
    finish_evt.set()
    assert sched_bg.stop(timeout_seconds=5.0) is True
    assert sched_bg.is_running() is False
    assert BackupMonitoringStore(staging.root_dir).load_state()["scheduler_health"]["running"] is False


def test_gfs_retention_protects_known_good_pitr_ledger_worm_and_requires_approval(tmp_path: Path):
    staging = LocalEncryptedStagingStore(tmp_path / "staging")
    wal_dir = tmp_path / "wal_archive"
    _write_wal_segment(wal_dir, "000000010000000000000001", size=1024)
    _write_wal_segment(wal_dir, "000000010000000000000002", size=1024)

    offhost = LocalSimulatedOffHostStore(tmp_path / "offhost")
    src_ledger, trusted_keys = _setup_source_ledger(tmp_path / "ledger_src")
    pg_kp = generate_test_backup_keypair()
    ledger_kp = generate_test_backup_keypair()

    # Create 4 coordinated sets across 2025..2026:
    # 1) latest (2026-12-19) -> known-good
    # 2) daily (2026-12-10) -> within 30d daily window
    # 3) old expired candidate (2024-01-10) -> eligible for PG/coord expiry, while ledger stays protected under 3650d or linked rule -> wait: test 1200d ledger window vs 400d!
    # 4) tampered unverified set -> held_unverified
    _write_synthetic_coordinated_set(
        staging,
        pg_kp=pg_kp,
        ledger_kp=ledger_kp,
        src_ledger_dir=src_ledger,
        trusted_keys_path=trusted_keys,
        created_at_utc="2026-12-19T02:00:00Z",
        coord_id="coord-20261219T020000Z-aaaa1111",
        offhost=offhost,
    )
    _write_synthetic_coordinated_set(
        staging,
        pg_kp=pg_kp,
        ledger_kp=ledger_kp,
        src_ledger_dir=src_ledger,
        trusted_keys_path=trusted_keys,
        created_at_utc="2026-12-10T02:00:00Z",
        coord_id="coord-20261210T020000Z-bbbb2222",
    )
    old_coord_mf = _write_synthetic_coordinated_set(
        staging,
        pg_kp=pg_kp,
        ledger_kp=ledger_kp,
        src_ledger_dir=src_ledger,
        trusted_keys_path=trusted_keys,
        created_at_utc="2024-06-15T02:00:00Z",
        coord_id="coord-20240615T020000Z-cccc3333",
    )
    tampered_mf = _write_synthetic_coordinated_set(
        staging,
        pg_kp=pg_kp,
        ledger_kp=ledger_kp,
        src_ledger_dir=src_ledger,
        trusted_keys_path=trusted_keys,
        created_at_utc="2024-01-05T02:00:00Z",
        coord_id="coord-20240105T020000Z-dddd4444",
    )
    # Tamper the encrypted PG artifact of dddd4444 -> integrity failure -> hold_unverified
    tampered_pg_art = staging.postgres_dir() / "pg-coord-20240105T020000Z-dddd4444.pgdump.enc"
    tampered_pg_art.write_bytes(b"TAMPERED")

    # Add two basebackups:
    # - bb-old-active covers Start-LSN 0/400..0/800 (segment 1..2 -> overlaps active wal_archive -> PITR protected!)
    # - bb-ancient-orphan covers 0/0100..0/0100? Let's use timeline 1 segment 0 vs timeline 9 or make newest + WAL-linked!
    # Wait: segment 0x1 is covered by 0/400. A basebackup on old timeline 2 (no WAL segments in archive) from 2024 is NOT needed for active timeline-1 WAL recovery.
    _write_synthetic_basebackup_dir(
        staging.root_dir,
        bb_id="bb-20240601T000000Z-pitrkeep",
        created_at_utc="2024-06-01T00:00:00Z",
        start_lsn="0/400",
        end_lsn="0/800",
    )
    import json as _json

    bb_orphan_mf = _write_synthetic_basebackup_dir(
        staging.root_dir,
        bb_id="bb-20240101T000000Z-orphan00",
        created_at_utc="2024-01-01T00:00:00Z",
        start_lsn="0/400",
        end_lsn="0/400",
    )
    # Change orphan basebackup to Timeline 9 so active Timeline 1 WAL does not depend on it
    orphan_pg_mf = bb_orphan_mf.parent / "backup_manifest"
    orphan_pg_mf.write_text(
        _json.dumps({"PostgreSQL-Backup-Manifest-Version": 2, "WAL-Ranges": [{"Timeline": 9, "Start-LSN": "0/400", "End-LSN": "0/400"}]}),
        encoding="utf-8",
    )
    orphan_doc = _json.loads(bb_orphan_mf.read_text(encoding="utf-8"))
    orphan_doc["pg_manifest_sha256"] = hashlib.sha256(orphan_pg_mf.read_bytes()).hexdigest()
    bb_orphan_mf.write_text(_json.dumps(orphan_doc, indent=2), encoding="utf-8")

    # Weekly snapshot selection test: 2026-10-06 (past 30d daily, within 12w weekly) vs older
    _write_synthetic_coordinated_set(
        staging,
        pg_kp=pg_kp,
        ledger_kp=ledger_kp,
        src_ledger_dir=src_ledger,
        trusted_keys_path=trusted_keys,
        created_at_utc="2026-10-06T02:00:00Z",
        coord_id="coord-20261006T020000Z-eeee5555",
    )

    policy = GfsRetentionPolicy(
        daily_keep_days=30,
        weekly_keep_weeks=12,
        monthly_keep_months=12,
        ledger_keep_days=1000,  # keeps 2024-06-15 ledger even when its DB snapshot expires!
        min_keep_sets=1,
    )
    now_dt = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
    mon = BackupMonitoringStore(staging.root_dir)

    # 1. Dry run (default): expires nothing
    dry_res = execute_backup_retention(
        staging_store=staging,
        policy=policy,
        postgres_private_key=pg_kp.private_key,
        ledger_private_key=ledger_kp.private_key,
        wal_archive_dir=wal_dir,
        expected_wal_segment_size=1024,
        offhost_target=offhost,
        monitoring_store=mon,
        now=now_dt,
    )
    assert dry_res.dry_run is True
    assert dry_res.expired_count == 0
    assert old_coord_mf.exists()
    assert dry_res.held_unverified_count == 1
    assert dry_res.pitr_protected_count >= 1
    assert dry_res.worm_protected_count == 1
    by_id = {(i.kind, i.artifact_id): i for i in dry_res.items}
    assert by_id[("coordinated", "coord-20261219T020000Z-aaaa1111")].known_good_protected is True
    assert by_id[("coordinated", "coord-20261006T020000Z-eeee5555")].tier == "weekly"
    assert by_id[("coordinated", "coord-20240615T020000Z-cccc3333")].action == "eligible_for_archive_expiry"
    assert by_id[("coordinated", "coord-20240105T020000Z-dddd4444")].action == "hold_unverified"
    assert by_id[("basebackup", "bb-20240601T000000Z-pitrkeep")].pitr_dependency_protected is True
    assert by_id[("basebackup", "bb-20240101T000000Z-orphan00")].action == "eligible_for_archive_expiry"

    # 2. Destructive mode without explicit approval fails closed
    with pytest.raises(BackupRetentionApprovalError, match="approve_destructive=True"):
        execute_backup_retention(
            staging_store=staging,
            policy=policy,
            dry_run=False,
            approve_destructive=False,
            wal_archive_dir=wal_dir,
            expected_wal_segment_size=1024,
            now=now_dt,
        )
    assert old_coord_mf.exists()

    # 3. Approved destructive run removes ONLY expired local PG/coord & orphan basebackup;
    # preserves known-good, weekly, PITR anchor, held tampered set, ledger archive, external src_ledger, and WORM object!
    applied = execute_backup_retention(
        staging_store=staging,
        policy=policy,
        dry_run=False,
        approve_destructive=True,
        postgres_private_key=pg_kp.private_key,
        ledger_private_key=ledger_kp.private_key,
        wal_archive_dir=wal_dir,
        expected_wal_segment_size=1024,
        offhost_target=offhost,
        monitoring_store=mon,
        now=now_dt,
    )
    assert applied.expired_count == 2
    assert not old_coord_mf.exists()
    assert not bb_orphan_mf.parent.exists()
    assert (staging.coordination_dir() / "coord-20261219T020000Z-aaaa1111.coord.json").is_file()
    assert tampered_mf.is_file() and tampered_pg_art.is_file()
    assert (staging.root_dir / "basebackups" / "bb-20240601T000000Z-pitrkeep").is_dir()
    assert any(src_ledger.glob("checkpoint-*.json"))
    assert len(list(staging.ledger_dir().glob("*.manifest.json"))) == 5
    assert len(offhost.list_objects()) == 1 and offhost.list_objects()[0].immutable is True

    # 4. Concurrent lock blocks retention safely
    with acquire_backup_operation_lock(staging.root_dir):
        pass
    # Verify lock non_blocking contention via worker thread holding staging lock
    held = threading.Event()
    release = threading.Event()

    def _hold():
        with acquire_backup_operation_lock(staging.root_dir):
            held.set()
            release.wait(timeout=3.0)

    t = threading.Thread(target=_hold)
    t.start()
    assert held.wait(timeout=2.0)
    try:
        # Attempt non_blocking lock directly to prove lock mutual exclusion without deadlocking test thread
        with pytest.raises(BackupError, match="already running"):
            with acquire_backup_operation_lock(staging.root_dir, non_blocking=True):
                pass
    finally:
        release.set()
        t.join(timeout=3.0)


def test_retention_path_traversal_and_symlink_protection(tmp_path: Path, monkeypatch):
    staging = LocalEncryptedStagingStore(tmp_path / "staging")
    outside = tmp_path / "outside.txt"
    outside.write_text("do-not-delete", encoding="utf-8")

    with pytest.raises(BackupError, match="outside configured backup root"):
        resolve_contained_path(staging.root_dir, outside, label="expiry target")

    # Reject relative '..' escaping configured backup root
    with pytest.raises(BackupError, match="outside configured backup root"):
        resolve_contained_path(staging.root_dir, staging.root_dir / "postgres" / ".." / ".." / "outside.txt", label="rel target")

    # Reject symlinked paths even on Windows hosts where OS symlink creation requires elevation
    fake_sym = tmp_path / "sym_target"
    fake_sym.mkdir()
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: True if self == fake_sym else orig_is_symlink(self))
    with pytest.raises(BackupError, match="symbolic link"):
        BackupMonitoringStore(fake_sym)


def test_monitoring_health_alerts_and_admin_api_endpoints(tmp_path: Path, monkeypatch):
    staging_root = tmp_path / "staging"
    mon = BackupMonitoringStore(staging_root)
    now = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)

    # Record backup, WAL verify, inventory verify, drill, retention
    mon.record_job_execution(
        run_id="r1",
        job_name="daily-coord",
        job_type="coordinated_backup",
        slot_key="2026-12-19T11:00:00Z",
        status="succeeded",
        started_at_utc="2026-12-19T11:00:00Z",
        completed_at_utc="2026-12-19T11:00:12Z",
        duration_seconds=12.4,
        size_bytes=8192,
        backup_id="pg-b1",
        coordination_id="coord-1",
        details={"ledger_backup_id": "ledger-1", "uploaded_keys": ["ledger/l1.enc"], "verified": True},
    )
    mon.record_job_execution(
        run_id="r2",
        job_name="wal-chk",
        job_type="wal_verify",
        slot_key="2026-12-19T11:55:00Z",
        status="succeeded",
        started_at_utc="2026-12-19T11:55:00Z",
        completed_at_utc="2026-12-19T11:55:02Z",
        duration_seconds=2.0,
        size_bytes=16384,
        details={"segment_count": 2, "earliest_segment": "000000010000000000000001", "latest_segment": "000000010000000000000002", "contiguous": True, "total_bytes": 16384},
    )
    mon.record_job_execution(
        run_id="r3",
        job_name="inv-chk",
        job_type="inventory_verify",
        slot_key="2026-12-19T11:56:00Z",
        status="succeeded",
        started_at_utc="2026-12-19T11:56:00Z",
        completed_at_utc="2026-12-19T11:56:01Z",
        duration_seconds=1.0,
        details={"verified_count": 2, "failed_count": 0},
    )
    mon.record_job_execution(
        run_id="r4",
        job_name="drill-weekly",
        job_type="restore_drill",
        slot_key="2026-12-19T10:00:00Z",
        status="succeeded",
        started_at_utc="2026-12-19T10:00:00Z",
        completed_at_utc="2026-12-19T10:00:20Z",
        duration_seconds=20.0,
        details={"alembic_checked": True, "audit_chain_verified": True, "target": "disposable"},
    )
    mon.record_retention_result(
        run_at_utc="2026-12-19T11:58:00Z",
        dry_run=True,
        retained_count=3,
        expired_count=0,
        held_unverified_count=0,
        pitr_protected_count=1,
        worm_protected_count=1,
    )

    healthy_report = evaluate_backup_health(mon.load_state(), now=now)
    assert healthy_report["overall_status"] == "healthy"
    assert healthy_report["ready"] is True
    assert healthy_report["last_successful_backup"]["backup_id"] == "pg-b1"
    assert healthy_report["wal_archive_health"]["latest_segment"] == "000000010000000000000002"
    assert healthy_report["audit_ledger_replication_status"]["worm_immutable_count"] == 1
    assert healthy_report["restore_drill_status"]["audit_chain_verified"] is True

    # Stale backup alert at +30h
    stale_report = evaluate_backup_health(mon.load_state(), now=now + timedelta(hours=30))
    assert stale_report["overall_status"] == "unhealthy"
    assert stale_report["ready"] is False
    assert any(a["code"] == "backup_stale" for a in stale_report["alerts"])

    # Status file API integration + RBAC
    status_file = tmp_path / "external_status" / "backup_health.json"
    status_file.parent.mkdir(parents=True)
    status_file.write_text(json.dumps(healthy_report), encoding="utf-8")

    db_path = tmp_path / "api.sqlite3"
    monkeypatch.setenv("P072_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    from permission_monitor.api.main import create_app
    from permission_monitor.api.settings import ApiSettings

    settings = ApiSettings(
        database_url=f"sqlite:///{db_path.as_posix()}",
        backup_monitoring_status_file=status_file,
    )
    app = create_app(settings, rate_limit_backend=_NoopRateLimitBackend(), enable_retention_job=False)

    with TestClient(app) as client:
        probe = client.get("/api/v1/health/backups")
        assert probe.status_code == 200
        assert probe.json() == {"status": "healthy", "ready": True}
        # Existing health endpoints untouched (NoopRateLimitBackend reports unavailable Redis -> degraded cleanly)
        assert client.get("/api/v1/health").json() == {"status": "ok", "api_version": "1.0.0", "database": "connected"}
        assert client.get("/api/v1/health/ready").json() == {
            "status": "degraded",
            "api_version": "1.0.0",
            "database": "connected",
            "redis": "unavailable",
        }

        # Admin endpoint enforces auth + role
        assert client.get("/api/v1/admin/backups/status").status_code == 401

        now_db = datetime.now(timezone.utc)
        with app.state.session_factory() as db:
            admin_role = Role(id="role-admin", name="admin")
            analyst_role = Role(id="role-analyst", name="analyst")
            admin_user = User(
                id="u-admin",
                username="adm",
                email="adm@example.test",
                account_status="active",
                active=True,
                email_verified_at=now_db,
                admin_approved_at=now_db,
            )
            analyst_user = User(
                id="u-ana",
                username="ana",
                email="ana@example.test",
                account_status="active",
                active=True,
                email_verified_at=now_db,
                admin_approved_at=now_db,
            )
            db.add_all([admin_role, analyst_role, admin_user, analyst_user])
            db.flush()
            db.add_all([
                UserRole(user_id=admin_user.id, role_id=admin_role.id),
                UserRole(user_id=analyst_user.id, role_id=analyst_role.id),
            ])
            db.add_all([
                UserSession(
                    id="s-adm", user_id=admin_user.id, created_at=now_db, expires_at=now_db + timedelta(hours=1), revoked=False,
                ),
                UserSession(
                    id="s-ana", user_id=analyst_user.id, created_at=now_db, expires_at=now_db + timedelta(hours=1), revoked=False,
                ),
            ])
            db.commit()

        ana_tok = issue_access_token(
            settings=app.state.settings,
            private_key=app.state.jwt_private_key,
            user_id="u-ana",
            session_id="s-ana",
        )
        adm_tok = issue_access_token(
            settings=app.state.settings,
            private_key=app.state.jwt_private_key,
            user_id="u-admin",
            session_id="s-adm",
        )

        assert client.get("/api/v1/admin/backups/status", cookies={"p072_access": ana_tok}).status_code == 403
        adm_resp = client.get("/api/v1/admin/backups/status", cookies={"p072_access": adm_tok})
        assert adm_resp.status_code == 200
        body = adm_resp.json()
        assert body["configured"] is True
        assert body["overall_status"] == "healthy"
        assert body["last_successful_backup"]["backup_id"] == "pg-b1"


def test_backup_scheduler_cli_safety_gates_and_secret_redaction(tmp_path: Path):
    staging = tmp_path / "staging"
    sched_cfg = tmp_path / "sched.json"
    sched_cfg.write_text(json.dumps({"jobs": [{"name": "inv", "job_type": "inventory_verify", "cadence": "daily"}]}), encoding="utf-8")

    # Disabled by default in CLI
    p_dis = subprocess.run(
        [sys.executable, str(SCHEDULER_CLI), "schedule-run", "--staging-root", str(staging), "--schedule-config", str(sched_cfg), "--once"],
        capture_output=True, text=True, check=False,
    )
    assert p_dis.returncode == 0
    assert '"status": "disabled"' in p_dis.stdout

    # CLI retention dry-run succeeds; --execute without --confirm-expire fails safely
    p_dry = subprocess.run(
        [sys.executable, str(SCHEDULER_CLI), "retention", "--staging-root", str(staging)],
        capture_output=True, text=True, check=False,
    )
    assert p_dry.returncode == 0
    assert '"dry_run": true' in p_dry.stdout

    p_no_confirm = subprocess.run(
        [sys.executable, str(SCHEDULER_CLI), "retention", "--staging-root", str(staging), "--execute"],
        capture_output=True, text=True, check=False,
    )
    assert p_no_confirm.returncode == 1
    assert "approve_destructive=True" in p_no_confirm.stderr

    # Secret redaction helper check
    scrubbed = sanitize_monitoring_text(
        "Failed postgresql+psycopg2://u:SecretPw99@db:5432/p and rediss://:RedisPw88@r:6379/0 "
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    )
    assert "SecretPw99" not in scrubbed and "RedisPw88" not in scrubbed and "PRIVATE KEY" not in scrubbed
