"""CLI for encrypted PostgreSQL logical backups and integrity verification."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import sys

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND / "app"))

from permission_monitor.storage.backup import (  # noqa: E402
    BackupError,
    _scrub_secret_text,
    audit_backup_directory,
    backup_postgresql,
    load_private_key_pem,
    load_public_key_pem,
    resolve_database_url_from_env,
    verify_backup,
    write_operation_status_file,
)


def _add_container_tls_args(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument("--container-host", default=None, help="Explicit private container PostgreSQL host")
    cmd.add_argument("--container-port", type=int, default=None, help="Explicit container PostgreSQL port")
    cmd.add_argument("--ssl-mode", default=None, help="Container TLS sslmode (verify-full)")
    cmd.add_argument("--ssl-root-cert-file", type=Path, default=None, help="Absolute CA certificate PEM path")
    cmd.add_argument("--status-json-out", type=Path, default=None, help="Optional JSON status/failure output path")


def _emit_status(
    status_path: Path | None,
    *,
    operation: str,
    status: str,
    target_mode: str | None = None,
    ssl_mode: str | None = None,
    backup_id: str | None = None,
    error_type: str | None = None,
    error_message: str | None = None,
) -> None:
    if status_path is None:
        return
    write_operation_status_file(
        status_path,
        {
            "operation": operation,
            "status": status,
            "target_mode": target_mode,
            "ssl_mode": ssl_mode,
            "backup_id": backup_id,
            "error_type": error_type,
            "error_message": error_message,
            "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    backup_cmd = subparsers.add_parser("backup", help="Create an encrypted pg_dump -Fc backup")
    backup_cmd.add_argument("--output-dir", required=True, type=Path, help="Output directory for backup & manifest")
    backup_cmd.add_argument("--public-key-file", required=True, type=Path, help="X25519 public key PEM file")
    backup_cmd.add_argument(
        "--target-mode",
        choices=("disposable", "approved-local", "container"),
        default=os.getenv("P072_BACKUP_TARGET", "disposable"),
        help="Backup target policy (defaults to disposable)",
    )
    backup_cmd.add_argument("--pg-dump-path", type=Path, default=None, help="Optional explicit pg_dump path")
    _add_container_tls_args(backup_cmd)

    verify_cmd = subparsers.add_parser("verify", help="Verify backup manifest, checksum, and optional decryption")
    verify_cmd.add_argument("--manifest", required=True, type=Path, help="Path to *.manifest.json")
    verify_cmd.add_argument("--private-key-file", type=Path, default=None, help="Optional X25519 private key PEM")
    verify_cmd.add_argument("--decrypted-out", type=Path, default=None, help="Optional verified dump output path")
    verify_cmd.add_argument("--status-json-out", type=Path, default=None, help="Optional JSON status/failure output path")

    audit_cmd = subparsers.add_parser("audit-dir", help="Audit an entire backup directory for completeness")
    audit_cmd.add_argument("--backup-dir", required=True, type=Path, help="Directory holding backup artifacts")
    audit_cmd.add_argument("--private-key-file", type=Path, default=None, help="Optional X25519 private key PEM")
    audit_cmd.add_argument("--status-json-out", type=Path, default=None, help="Optional JSON status/failure output path")

    restore_cmd = subparsers.add_parser(
        "restore",
        help="Verify, decrypt, and restore an encrypted backup into an authorized empty PostgreSQL database",
    )
    restore_cmd.add_argument("--manifest", required=True, type=Path, help="Path to backup .manifest.json")
    restore_cmd.add_argument("--private-key-file", required=True, type=Path, help="Path to X25519 private key PEM")
    restore_cmd.add_argument(
        "--target-mode",
        choices=("disposable", "container"),
        default=os.getenv("P072_RESTORE_TARGET", "disposable"),
        help="Restore destination safety mode (defaults to disposable)",
    )
    restore_cmd.add_argument(
        "--allow-non-disposable-restore",
        action="store_true",
        default=False,
        help="Explicitly authorize empty non-disposable container recovery target",
    )
    restore_cmd.add_argument("--pg-restore-path", type=Path, default=None, help="Explicit pg_restore binary path")
    restore_cmd.add_argument("--alembic-ini", type=Path, default=None, help="Optional explicit alembic.ini path")
    _add_container_tls_args(restore_cmd)

    args = parser.parse_args()
    status_path = getattr(args, "status_json_out", None)
    target_mode = getattr(args, "target_mode", None)
    ssl_mode = getattr(args, "ssl_mode", None) or (
        os.getenv("P072_RESTORE_SSL_MODE") if args.command == "restore" else os.getenv("P072_BACKUP_SSL_MODE")
    )
    try:
        if args.command == "backup":
            database_url = resolve_database_url_from_env(
                "P072_BACKUP_DATABASE_URL", "P072_BACKUP_DATABASE_URL_FILE"
            )
            public_key = load_public_key_pem(args.public_key_file)
            result = backup_postgresql(
                database_url=database_url,
                output_dir=args.output_dir,
                encryption_public_key=public_key,
                target_mode=args.target_mode,
                container_host=args.container_host,
                container_port=args.container_port,
                ssl_mode=args.ssl_mode,
                ssl_root_cert_file=args.ssl_root_cert_file,
                pg_dump_path=args.pg_dump_path,
            )
            _emit_status(
                status_path,
                operation="backup",
                status="succeeded",
                target_mode=target_mode,
                ssl_mode=ssl_mode,
                backup_id=result.backup_id,
            )
            print(f"BACKUP_OK id={result.backup_id} manifest={result.manifest_path}")
            return 0

        if args.command == "audit-dir":
            private_key = None
            if args.private_key_file is not None:
                key_password = os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")
                private_key = load_private_key_pem(args.private_key_file, password=key_password)
            results = audit_backup_directory(args.backup_dir, private_key=private_key)
            _emit_status(status_path, operation="audit-dir", status="succeeded")
            print(f"AUDIT_DIR_OK count={len(results)}")
            return 0

        if args.command == "restore":
            from permission_monitor.storage.backup import restore_postgresql

            restore_url = resolve_database_url_from_env(
                "P072_RESTORE_DATABASE_URL", "P072_RESTORE_DATABASE_URL_FILE"
            )
            key_password = os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")
            private_key = load_private_key_pem(args.private_key_file, password=key_password)
            restored = restore_postgresql(
                manifest_path=args.manifest,
                database_url=restore_url,
                private_key=private_key,
                target_mode=args.target_mode,
                container_host=args.container_host,
                container_port=args.container_port,
                ssl_mode=args.ssl_mode,
                ssl_root_cert_file=args.ssl_root_cert_file,
                allow_non_disposable_restore=(True if args.allow_non_disposable_restore else None),
                pg_restore_path=args.pg_restore_path,
                alembic_ini_path=args.alembic_ini,
            )
            _emit_status(
                status_path,
                operation="restore",
                status="succeeded",
                target_mode=target_mode,
                ssl_mode=ssl_mode,
                backup_id=restored.backup_id,
            )
            print(
                f"RESTORE_OK id={restored.backup_id} "
                f"db={restored.database['name']} "
                f"alembic_checked={restored.alembic_checked} "
                f"tables={len(restored.table_row_counts)}"
            )
            return 0

        private_key = None
        if args.private_key_file is not None:
            key_password = os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")
            private_key = load_private_key_pem(args.private_key_file, password=key_password)
        verified = verify_backup(
            args.manifest,
            private_key=private_key,
            decrypted_output_path=args.decrypted_out,
        )
        _emit_status(status_path, operation="verify", status="succeeded", backup_id=verified.backup_id)
        print(
            f"VERIFY_OK id={verified.backup_id} decrypted={verified.decrypted_verified} "
            f"ciphertext_sha256={verified.ciphertext_sha256}"
        )
        return 0
    except BackupError as exc:
        scrubbed = _scrub_secret_text(str(exc))
        _emit_status(
            status_path,
            operation=args.command,
            status="failed",
            target_mode=target_mode,
            ssl_mode=ssl_mode,
            error_type=type(exc).__name__,
            error_message=scrubbed,
        )
        print(f"BACKUP_ERROR: {scrubbed}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
