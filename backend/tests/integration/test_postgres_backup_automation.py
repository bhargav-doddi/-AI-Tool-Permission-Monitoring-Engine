"""Disposable PostgreSQL integration test for Task 5D.13 automated scheduling, retention, and monitoring."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from sqlalchemy import create_engine, inspect

from permission_monitor.audit.chain import append_event
from permission_monitor.audit.checkpoints import AuditCheckpointStore, _key_id
from permission_monitor.storage.backup import generate_test_backup_keypair, validate_backup_database_url
from permission_monitor.storage.backup_monitoring import BackupMonitoringStore, evaluate_backup_health
from permission_monitor.storage.backup_orchestrator import LocalEncryptedStagingStore, LocalSimulatedOffHostStore
from permission_monitor.storage.backup_retention import GfsRetentionPolicy, execute_backup_retention
from permission_monitor.storage.backup_scheduler import (
    BackupScheduler,
    ScheduleRule,
    make_coordinated_backup_runner,
    make_inventory_verify_runner,
)
from permission_monitor.storage.db import make_engine, make_session_factory
from permission_monitor.storage.models import User

ROOT = Path(__file__).resolve().parents[3]
BACKEND = ROOT / "backend"


def test_disposable_postgres_scheduled_coordinated_backup_retention_and_monitoring(monkeypatch, tmp_path: Path):
    database_url = os.getenv("P072_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set P072_TEST_POSTGRES_URL to an empty disposable PostgreSQL database")

    validate_backup_database_url(database_url, target_mode="disposable")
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

    ledger_dir = tmp_path / "ext_ledger"
    ledger_dir.mkdir()
    trusted_keys = tmp_path / "trusted_keys.json"
    cp_priv_path = tmp_path / "cp_priv.pem"
    cp_pw = "Disposable-Sched-Pw-1"
    cp_key = Ed25519PrivateKey.generate()
    cp_priv_path.write_bytes(
        cp_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(cp_pw.encode("utf-8")),
        )
    )
    pub = cp_key.public_key()
    trusted_keys.write_text(
        json.dumps(
            {
                "keys": {
                    _key_id(pub): base64.b64encode(
                        pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
                    ).decode("ascii")
                }
            }
        ),
        encoding="utf-8",
    )

    store = AuditCheckpointStore.from_files(ledger_dir, cp_priv_path, trusted_keys, cp_pw)
    engine = make_engine(database_url)
    try:
        factory = make_session_factory(engine, info={"audit_checkpoint_store": store})
        with factory() as db:
            db.add(User(id=str(uuid.uuid4()), username="sched_u1", email="sched-u1@example.test", account_status="active", active=True))
            ev = append_event(
                db,
                request_id="sched-pg-1",
                session_id="sched-sess-1",
                tool_name="read_file",
                decision="allow",
                arguments={"k": "v"},
                outcome={"ok": True},
            )
            store.create_checkpoint(db, sequence=ev.sequence, head_hash=ev.event_hash)
            db.commit()
    finally:
        engine.dispose()

    staging = LocalEncryptedStagingStore(tmp_path / "staging")
    offhost = LocalSimulatedOffHostStore(tmp_path / "offhost")
    mon = BackupMonitoringStore(staging.root_dir)
    pg_kp = generate_test_backup_keypair()
    ledger_kp = generate_test_backup_keypair()

    scheduler = BackupScheduler(staging_root=staging.root_dir, enabled=True, monitoring_store=mon)
    scheduler.register_job(
        ScheduleRule(name="pg-coord-daily", job_type="coordinated_backup", cadence="daily", hour=1, minute=0),
        make_coordinated_backup_runner(
            staging_store=staging,
            database_url_provider=lambda: database_url,
            ledger_dir=ledger_dir,
            trusted_keys_file=trusted_keys,
            postgres_encryption_public_key=pg_kp.public_key,
            ledger_encryption_public_key=ledger_kp.public_key,
            target_mode="disposable",
            offhost_target=offhost,
        ),
    )
    scheduler.register_job(
        ScheduleRule(name="inv-check", job_type="inventory_verify", cadence="interval", interval_seconds=60),
        make_inventory_verify_runner(
            staging_store=staging,
            postgres_private_key=pg_kp.private_key,
            ledger_private_key=ledger_kp.private_key,
        ),
    )

    outcomes = scheduler.run_pending(now=datetime(2026, 12, 19, 2, 0, tzinfo=timezone.utc))
    assert [o["status"] for o in outcomes] == ["succeeded", "succeeded"]

    ret = execute_backup_retention(
        staging_store=staging,
        policy=GfsRetentionPolicy(daily_keep_days=30, weekly_keep_weeks=12, monthly_keep_months=12, ledger_keep_days=365, min_keep_sets=1),
        dry_run=True,
        postgres_private_key=pg_kp.private_key,
        ledger_private_key=ledger_kp.private_key,
        offhost_target=offhost,
        monitoring_store=mon,
    )
    assert ret.retained_count >= 2
    assert ret.worm_protected_count == 2
    report = evaluate_backup_health(mon.load_state())
    assert report["ready"] is True
    assert report["last_successful_backup"]["coordination_id"] is not None
