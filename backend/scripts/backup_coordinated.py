"""CLI for coordinated PostgreSQL + audit checkpoint ledger backup, verification, reporting, and recovery."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT / "app") not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT / "app"))

from permission_monitor.storage.backup import (  # noqa: E402
    BackupError,
    _scrub_secret_text,
    load_private_key_pem,
    load_public_key_pem,
    resolve_database_url_from_env,
    write_operation_status_file,
)
from permission_monitor.storage.backup_orchestrator import (  # noqa: E402
    LocalEncryptedStagingStore,
    RetentionPolicy,
    build_integrity_report,
    restore_coordinated_backup,
    run_coordinated_backup,
    verify_coordinated_backup,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Permission Monitor unified coordinated backup, verification, reporting, and DR CLI"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    bak = subparsers.add_parser("backup", help="Create and verify a coordinated PostgreSQL + ledger backup")
    bak.add_argument("--staging-root", required=True, type=Path, help="Local staging root directory")
    bak.add_argument("--ledger-dir", required=True, type=Path, help="External checkpoint ledger directory")
    bak.add_argument("--trusted-keys-file", required=True, type=Path, help="Path to trusted_keys.json")
    bak.add_argument("--pg-public-key-file", required=True, type=Path, help="X25519 public key PEM for PG backup")
    bak.add_argument(
        "--ledger-public-key-file", required=True, type=Path, help="X25519 public key PEM for ledger backup"
    )
    bak.add_argument(
        "--target-mode",
        choices=("disposable", "approved-local", "container"),
        default=os.getenv("P072_BACKUP_TARGET", "disposable"),
        help="PostgreSQL backup target mode (defaults to disposable)",
    )
    bak.add_argument("--container-host", default=None, help="Explicit private container PostgreSQL host")
    bak.add_argument("--container-port", type=int, default=None, help="Explicit container PostgreSQL port")
    bak.add_argument("--ssl-mode", default=None, help="Container TLS sslmode (verify-full)")
    bak.add_argument("--ssl-root-cert-file", type=Path, default=None, help="Absolute CA certificate PEM path")
    bak.add_argument("--status-json-out", type=Path, default=None, help="Optional JSON status/failure output path")
    bak.add_argument("--max-attempts", type=int, default=1, help="Max retry attempts per stage")
    bak.add_argument("--reuse-pg-manifest", type=Path, default=None, help="Optional verified PG manifest for retry")
    bak.add_argument("--pg-dump-path", type=Path, default=None, help="Optional explicit pg_dump binary path")

    ver = subparsers.add_parser("verify", help="Verify coordination manifest, PostgreSQL pair, and ledger pair")
    ver.add_argument("--staging-root", required=True, type=Path, help="Local staging root directory")
    ver.add_argument("--coordination-manifest", required=True, type=Path, help="Path to *.coord.json")
    ver.add_argument("--pg-private-key-file", type=Path, default=None, help="Optional X25519 private key PEM for PG")
    ver.add_argument(
        "--ledger-private-key-file", type=Path, default=None, help="Optional X25519 private key PEM for ledger"
    )
    ver.add_argument("--status-json-out", type=Path, default=None, help="Optional JSON status/failure output path")

    rep = subparsers.add_parser("report", help="Generate integrity and retention evaluation JSON report")
    rep.add_argument("--staging-root", required=True, type=Path, help="Local staging root directory")
    rep.add_argument("--pg-private-key-file", type=Path, default=None, help="Optional X25519 private key PEM for PG")
    rep.add_argument(
        "--ledger-private-key-file", type=Path, default=None, help="Optional X25519 private key PEM for ledger"
    )
    rep.add_argument("--daily-keep-days", type=int, default=30, help="Daily DB backup retention window in days")
    rep.add_argument("--ledger-keep-days", type=int, default=365, help="Ledger retention window in days")
    rep.add_argument("--min-keep-sets", type=int, default=1, help="Minimum verified coordinated backups to keep")

    rst = subparsers.add_parser("restore", help="Execute coordinated disposable PostgreSQL + ledger recovery")
    rst.add_argument("--staging-root", required=True, type=Path, help="Local staging root directory")
    rst.add_argument("--coordination-manifest", required=True, type=Path, help="Path to *.coord.json")
    rst.add_argument("--pg-private-key-file", required=True, type=Path, help="X25519 private key PEM for PG")
    rst.add_argument(
        "--ledger-private-key-file", required=True, type=Path, help="X25519 private key PEM for ledger"
    )
    rst.add_argument("--ledger-restore-dir", required=True, type=Path, help="New empty restore directory for ledger")
    rst.add_argument(
        "--checkpoint-signing-key-file",
        required=True,
        type=Path,
        help="Encrypted Ed25519 checkpoint signing key PEM for AuditCheckpointStore",
    )
    rst.add_argument("--target-mode", choices=("disposable", "container"), default=os.getenv("P072_RESTORE_TARGET", "disposable"))
    rst.add_argument("--container-host", default=None, help="Explicit private container PostgreSQL host")
    rst.add_argument("--container-port", type=int, default=None, help="Explicit container PostgreSQL port")
    rst.add_argument("--ssl-mode", default=None, help="Container TLS sslmode (verify-full)")
    rst.add_argument("--ssl-root-cert-file", type=Path, default=None, help="Absolute CA certificate PEM path")
    rst.add_argument(
        "--allow-non-disposable-restore",
        action="store_true",
        default=False,
        help="Explicitly authorize empty non-disposable container recovery target",
    )
    rst.add_argument("--status-json-out", type=Path, default=None, help="Optional JSON status/failure output path")
    rst.add_argument("--pg-restore-path", type=Path, default=None, help="Optional explicit pg_restore binary path")
    rst.add_argument("--alembic-ini", type=Path, default=None, help="Optional explicit alembic.ini path")

    args = parser.parse_args()
    pg_pw = os.getenv("P072_PG_BACKUP_PRIVATE_KEY_PASSWORD") or os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")
    ledger_pw = os.getenv("P072_LEDGER_BACKUP_PRIVATE_KEY_PASSWORD") or os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")
    status_path = getattr(args, "status_json_out", None)
    target_mode = getattr(args, "target_mode", None)
    ssl_mode = getattr(args, "ssl_mode", None) or (
        os.getenv("P072_RESTORE_SSL_MODE") if args.command == "restore" else os.getenv("P072_BACKUP_SSL_MODE")
    )

    try:
        staging = LocalEncryptedStagingStore(args.staging_root)

        if args.command == "backup":
            db_url = resolve_database_url_from_env(
                "P072_BACKUP_DATABASE_URL", "P072_BACKUP_DATABASE_URL_FILE"
            )
            pg_pub = load_public_key_pem(args.pg_public_key_file)
            ledger_pub = load_public_key_pem(args.ledger_public_key_file)
            res = run_coordinated_backup(
                database_url=db_url,
                ledger_dir=args.ledger_dir,
                trusted_keys_file=args.trusted_keys_file,
                staging_store=staging,
                postgres_encryption_public_key=pg_pub,
                ledger_encryption_public_key=ledger_pub,
                target_mode=args.target_mode,
                container_host=args.container_host,
                container_port=args.container_port,
                ssl_mode=args.ssl_mode,
                ssl_root_cert_file=args.ssl_root_cert_file,
                pg_dump_path=args.pg_dump_path,
                max_attempts=args.max_attempts,
                reuse_verified_postgres_manifest=args.reuse_pg_manifest,
            )
            if status_path is not None:
                write_operation_status_file(
                    status_path,
                    {
                        "operation": "coordinated_backup",
                        "status": "succeeded",
                        "target_mode": target_mode,
                        "ssl_mode": ssl_mode,
                        "coordination_id": res.coordination_id,
                        "postgres_backup_id": res.postgres_backup_id,
                        "ledger_backup_id": res.ledger_backup_id,
                        "manifest_path": str(res.coordination_manifest_path),
                        "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    },
                )
            print(
                f"COORD_BACKUP_OK id={res.coordination_id} "
                f"pg={res.postgres_backup_id} ledger={res.ledger_backup_id} "
                f"manifest={res.coordination_manifest_path}"
            )
            return 0

        if args.command == "verify":
            pg_priv = load_private_key_pem(args.pg_private_key_file, password=pg_pw) if args.pg_private_key_file else None
            ledger_priv = (
                load_private_key_pem(args.ledger_private_key_file, password=ledger_pw)
                if args.ledger_private_key_file
                else None
            )
            ver = verify_coordinated_backup(
                coordination_manifest_path=args.coordination_manifest,
                postgres_dir=staging.postgres_dir(),
                ledger_dir=staging.ledger_dir(),
                postgres_private_key=pg_priv,
                ledger_private_key=ledger_priv,
            )
            if status_path is not None:
                write_operation_status_file(
                    status_path,
                    {
                        "operation": "coordinated_verify",
                        "status": "succeeded",
                        "coordination_id": ver.coordination_id,
                        "postgres_backup_id": ver.postgres_backup_id,
                        "ledger_backup_id": ver.ledger_backup_id,
                        "decrypted_verified": ver.decrypted_verified,
                        "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    },
                )
            print(
                f"COORD_VERIFY_OK id={ver.coordination_id} "
                f"decrypted={ver.decrypted_verified} pg={ver.postgres_backup_id} ledger={ver.ledger_backup_id}"
            )
            return 0

        if args.command == "report":
            pg_priv = load_private_key_pem(args.pg_private_key_file, password=pg_pw) if args.pg_private_key_file else None
            ledger_priv = (
                load_private_key_pem(args.ledger_private_key_file, password=ledger_pw)
                if args.ledger_private_key_file
                else None
            )
            report = build_integrity_report(
                staging_store=staging,
                postgres_private_key=pg_priv,
                ledger_private_key=ledger_priv,
                retention_policy=RetentionPolicy(
                    daily_keep_days=args.daily_keep_days,
                    ledger_keep_days=args.ledger_keep_days,
                    min_keep_sets=args.min_keep_sets,
                ),
            )
            print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
            return 0 if report.failed_count == 0 else 1

        restore_url = resolve_database_url_from_env(
            "P072_RESTORE_DATABASE_URL", "P072_RESTORE_DATABASE_URL_FILE"
        )
        cp_pw = os.getenv("P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD", "")
        if not cp_pw:
            raise BackupError("P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD must be set for coordinated restore")
        pg_priv = load_private_key_pem(args.pg_private_key_file, password=pg_pw)
        ledger_priv = load_private_key_pem(args.ledger_private_key_file, password=ledger_pw)
        rec = restore_coordinated_backup(
            coordination_manifest_path=args.coordination_manifest,
            postgres_dir=staging.postgres_dir(),
            ledger_dir=staging.ledger_dir(),
            postgres_private_key=pg_priv,
            ledger_private_key=ledger_priv,
            database_url=restore_url,
            ledger_restore_dir=args.ledger_restore_dir,
            checkpoint_signing_key_file=args.checkpoint_signing_key_file,
            checkpoint_signing_password=cp_pw,
            target_mode=args.target_mode,
            container_host=args.container_host,
            container_port=args.container_port,
            ssl_mode=args.ssl_mode,
            ssl_root_cert_file=args.ssl_root_cert_file,
            allow_non_disposable_restore=(True if args.allow_non_disposable_restore else None),
            pg_restore_path=args.pg_restore_path,
            alembic_ini_path=args.alembic_ini,
        )
        if status_path is not None:
            write_operation_status_file(
                status_path,
                {
                    "operation": "coordinated_restore",
                    "status": "succeeded",
                    "target_mode": target_mode,
                    "ssl_mode": ssl_mode,
                    "coordination_id": rec.coordination_id,
                    "postgres_backup_id": rec.postgres_backup_id,
                    "ledger_backup_id": rec.ledger_backup_id,
                    "alembic_checked": rec.alembic_checked,
                    "audit_chain_verified": rec.audit_chain_verified,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                },
            )
        print(
            f"COORD_RESTORE_OK id={rec.coordination_id} "
            f"pg={rec.postgres_backup_id} ledger={rec.ledger_backup_id} "
            f"alembic_checked={rec.alembic_checked} audit_chain_verified={rec.audit_chain_verified}"
        )
        return 0
    except BackupError as exc:
        scrubbed = _scrub_secret_text(str(exc))
        if status_path is not None:
            write_operation_status_file(
                status_path,
                {
                    "operation": f"coordinated_{args.command}",
                    "status": "failed",
                    "target_mode": target_mode,
                    "ssl_mode": ssl_mode,
                    "error_type": type(exc).__name__,
                    "error_message": scrubbed,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                },
            )
        print(f"COORD_BACKUP_ERROR: {scrubbed}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
