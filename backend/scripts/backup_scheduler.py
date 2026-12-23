"""CLI for Permission Monitor backup scheduling, GFS retention automation, and operational monitoring."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import sys
import threading

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT / "app") not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT / "app"))

from permission_monitor.storage.backup import (  # noqa: E402
    BackupError,
    load_private_key_pem,
    load_public_key_pem,
    resolve_database_url_from_env,
    write_operation_status_file,
)
from permission_monitor.storage.backup_monitoring import (  # noqa: E402
    BackupMonitoringStore,
    evaluate_backup_health,
    sanitize_monitoring_text,
)
from permission_monitor.storage.backup_orchestrator import LocalEncryptedStagingStore  # noqa: E402
from permission_monitor.storage.backup_retention import (  # noqa: E402
    GfsRetentionPolicy,
    execute_backup_retention,
)
from permission_monitor.storage.backup_scheduler import (  # noqa: E402
    BackupScheduler,
    load_schedule_rules_from_json,
    make_coordinated_backup_runner,
    make_inventory_verify_runner,
    make_postgres_backup_runner,
    make_wal_verify_runner,
)


def _is_truthy(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    ret = subparsers.add_parser("retention", help="Evaluate or execute GFS backup retention safely")
    ret.add_argument("--staging-root", required=True, type=Path)
    ret.add_argument("--daily-keep-days", type=int, default=30)
    ret.add_argument("--weekly-keep-weeks", type=int, default=12)
    ret.add_argument("--monthly-keep-months", type=int, default=12)
    ret.add_argument("--ledger-keep-days", type=int, default=365)
    ret.add_argument("--min-keep-sets", type=int, default=1)
    ret.add_argument("--basebackup-dir", type=Path, default=None)
    ret.add_argument("--wal-archive-dir", type=Path, default=None)
    ret.add_argument("--segment-size", type=int, default=None)
    ret.add_argument("--pg-private-key-file", type=Path, default=None)
    ret.add_argument("--ledger-private-key-file", type=Path, default=None)
    ret.add_argument("--pitr-private-key-file", type=Path, default=None)
    ret.add_argument(
        "--execute",
        action="store_true",
        default=False,
        help="Disable default dry-run mode (requires --confirm-expire to delete expired local artifacts)",
    )
    ret.add_argument(
        "--confirm-expire",
        action="store_true",
        default=False,
        help="Explicit approval required when --execute is set",
    )
    ret.add_argument("--status-json-out", type=Path, default=None)

    st = subparsers.add_parser("status", help="Emit scrubbed operational backup health and readiness JSON")
    st.add_argument("--staging-root", required=True, type=Path)
    st.add_argument("--max-backup-age-hours", type=float, default=26.0)
    st.add_argument("--max-wal-age-minutes", type=float, default=15.0)
    st.add_argument("--max-drill-age-days", type=float, default=14.0)
    st.add_argument("--status-json-out", type=Path, default=None)

    sch = subparsers.add_parser("schedule-run", help="Run configured backup schedule jobs (disabled by default)")
    sch.add_argument("--staging-root", required=True, type=Path)
    sch.add_argument("--schedule-config", required=True, type=Path)
    sch.add_argument("--enable-scheduler", action="store_true", default=False)
    sch.add_argument("--once", action="store_true", default=False)
    sch.add_argument("--poll-seconds", type=float, default=30.0)
    sch.add_argument("--target-mode", choices=("disposable", "container"), default=os.getenv("P072_BACKUP_TARGET", "disposable"))
    sch.add_argument("--container-host", default=None)
    sch.add_argument("--container-port", type=int, default=None)
    sch.add_argument("--ssl-mode", default=None)
    sch.add_argument("--ssl-root-cert-file", type=Path, default=None)
    sch.add_argument("--ledger-dir", type=Path, default=None)
    sch.add_argument("--trusted-keys-file", type=Path, default=None)
    sch.add_argument("--pg-public-key-file", type=Path, default=None)
    sch.add_argument("--ledger-public-key-file", type=Path, default=None)
    sch.add_argument("--wal-archive-dir", type=Path, default=None)
    sch.add_argument("--status-json-out", type=Path, default=None)

    args = parser.parse_args()
    status_out: Path | None = getattr(args, "status_json_out", None)
    pg_pw = os.getenv("P072_PG_BACKUP_PRIVATE_KEY_PASSWORD") or os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")
    ledger_pw = os.getenv("P072_LEDGER_BACKUP_PRIVATE_KEY_PASSWORD") or os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")

    try:
        staging = LocalEncryptedStagingStore(args.staging_root)
        monitoring = BackupMonitoringStore(staging.root_dir)

        if args.command == "retention":
            pg_priv = load_private_key_pem(args.pg_private_key_file, password=pg_pw) if args.pg_private_key_file else None
            lg_priv = (
                load_private_key_pem(args.ledger_private_key_file, password=ledger_pw)
                if args.ledger_private_key_file
                else None
            )
            pitr_priv = load_private_key_pem(args.pitr_private_key_file, password=pg_pw) if args.pitr_private_key_file else None
            res = execute_backup_retention(
                staging_store=staging,
                policy=GfsRetentionPolicy(
                    daily_keep_days=args.daily_keep_days,
                    weekly_keep_weeks=args.weekly_keep_weeks,
                    monthly_keep_months=args.monthly_keep_months,
                    ledger_keep_days=args.ledger_keep_days,
                    min_keep_sets=args.min_keep_sets,
                ),
                dry_run=not args.execute,
                approve_destructive=bool(args.confirm_expire),
                postgres_private_key=pg_priv,
                ledger_private_key=lg_priv,
                pitr_private_key=pitr_priv,
                basebackup_dir=args.basebackup_dir,
                wal_archive_dir=args.wal_archive_dir,
                expected_wal_segment_size=args.segment_size,
                monitoring_store=monitoring,
            )
            payload = res.to_dict()
            if status_out is not None:
                write_operation_status_file(status_out, payload)
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0

        if args.command == "status":
            state = monitoring.load_state()
            report = evaluate_backup_health(
                state,
                max_backup_age_hours=args.max_backup_age_hours,
                max_wal_age_minutes=args.max_wal_age_minutes,
                max_drill_age_days=args.max_drill_age_days,
            )
            if status_out is not None:
                write_operation_status_file(status_out, report)
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0 if report["ready"] else 1

        # schedule-run (disabled by default)
        explicit_enabled = bool(args.enable_scheduler or _is_truthy(os.getenv("P072_BACKUP_SCHEDULER_ENABLED")))
        if not explicit_enabled:
            disabled_doc = {
                "operation": "backup_scheduler",
                "status": "disabled",
                "enabled": False,
                "message": "Backup scheduler is disabled by default; pass --enable-scheduler or set P072_BACKUP_SCHEDULER_ENABLED=true",
                "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            if status_out is not None:
                write_operation_status_file(status_out, disabled_doc)
            print(json.dumps(disabled_doc, indent=2, sort_keys=True))
            return 0

        rules = load_schedule_rules_from_json(args.schedule_config)
        scheduler = BackupScheduler(
            staging_root=staging.root_dir,
            enabled=True,
            monitoring_store=monitoring,
        )

        db_url_provider = lambda: resolve_database_url_from_env(  # noqa: E731
            "P072_BACKUP_DATABASE_URL", "P072_BACKUP_DATABASE_URL_FILE"
        )
        pg_pub = load_public_key_pem(args.pg_public_key_file) if args.pg_public_key_file else None
        lg_pub = load_public_key_pem(args.ledger_public_key_file) if args.ledger_public_key_file else None

        for rule in rules:
            if rule.job_type == "postgres_backup":
                if pg_pub is None:
                    raise BackupError("--pg-public-key-file is required for postgres_backup schedule")
                runner = make_postgres_backup_runner(
                    staging_store=staging,
                    database_url_provider=db_url_provider,
                    encryption_public_key=pg_pub,
                    target_mode=args.target_mode,
                    container_host=args.container_host,
                    container_port=args.container_port,
                    ssl_mode=args.ssl_mode,
                    ssl_root_cert_file=args.ssl_root_cert_file,
                )
            elif rule.job_type == "coordinated_backup":
                if pg_pub is None or lg_pub is None or args.ledger_dir is None or args.trusted_keys_file is None:
                    raise BackupError(
                        "coordinated_backup schedule requires --ledger-dir, --trusted-keys-file, --pg-public-key-file, and --ledger-public-key-file"
                    )
                runner = make_coordinated_backup_runner(
                    staging_store=staging,
                    database_url_provider=db_url_provider,
                    ledger_dir=args.ledger_dir,
                    trusted_keys_file=args.trusted_keys_file,
                    postgres_encryption_public_key=pg_pub,
                    ledger_encryption_public_key=lg_pub,
                    target_mode=args.target_mode,
                    container_host=args.container_host,
                    container_port=args.container_port,
                    ssl_mode=args.ssl_mode,
                    ssl_root_cert_file=args.ssl_root_cert_file,
                )
            elif rule.job_type == "wal_verify":
                if args.wal_archive_dir is None:
                    raise BackupError("--wal-archive-dir is required for wal_verify schedule")
                runner = make_wal_verify_runner(wal_archive_dir=args.wal_archive_dir)
            elif rule.job_type == "inventory_verify":
                runner = make_inventory_verify_runner(staging_store=staging)
            else:
                raise BackupError(f"Unsupported CLI scheduled job_type without drill callback: {rule.job_type}")
            scheduler.register_job(rule, runner)

        if args.once:
            outcomes = scheduler.run_pending()
            health = evaluate_backup_health(monitoring.load_state())
            out = {"outcomes": outcomes, "health": health}
            if status_out is not None:
                write_operation_status_file(status_out, health)
            print(json.dumps(out, indent=2, sort_keys=True))
            return 0

        stop_wait = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_a: stop_wait.set())
        signal.signal(signal.SIGINT, lambda *_a: stop_wait.set())
        scheduler.start(poll_interval_seconds=args.poll_seconds)
        try:
            while not stop_wait.wait(timeout=1.0):
                pass
        finally:
            scheduler.stop(timeout_seconds=15.0)
        return 0
    except BackupError as exc:
        safe_msg = sanitize_monitoring_text(str(exc)) or type(exc).__name__
        if status_out is not None:
            write_operation_status_file(
                status_out,
                {
                    "operation": f"scheduler_{args.command}",
                    "status": "failed",
                    "error_type": type(exc).__name__,
                    "error_message": safe_msg,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                },
            )
        print(f"BACKUP_SCHEDULER_ERROR: {safe_msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
