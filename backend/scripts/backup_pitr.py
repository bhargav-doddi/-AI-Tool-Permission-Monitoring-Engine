"""CLI for PostgreSQL physical basebackup, WAL archive verification, and isolated PITR recovery."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

BACKEND = Path(__file__).resolve().parents[1]
if str(BACKEND / "app") not in sys.path:
    sys.path.insert(0, str(BACKEND / "app"))

from permission_monitor.audit.checkpoints import (  # noqa: E402
    AuditCheckpointError,
    AuditCheckpointStore,
)
from permission_monitor.storage.backup import (  # noqa: E402
    BackupError,
    _scrub_secret_text,
    load_private_key_pem,
    load_public_key_pem,
    resolve_database_url_from_env,
    write_operation_status_file,
)
from permission_monitor.storage.pitr import (  # noqa: E402
    DEFAULT_WAL_SEGMENT_SIZE_BYTES,
    create_basebackup,
    prepare_pitr_recovery,
    verify_basebackup,
    verify_pitr_promoted_database,
    verify_wal_archive,
)


def _emit_status(status_path: Path | None, payload: dict[str, object]) -> None:
    if status_path is None:
        return
    write_operation_status_file(
        status_path,
        {
            **payload,
            "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    bb = subparsers.add_parser("basebackup", help="Create a pg_basebackup snapshot over verify-full TLS")
    bb.add_argument("--output-dir", required=True, type=Path, help="Output directory for basebackups")
    bb.add_argument("--public-key-file", type=Path, default=None, help="Optional X25519 public key PEM to encrypt basebackup")
    bb.add_argument(
        "--target-mode",
        choices=("disposable", "container"),
        default=os.getenv("P072_PITR_TARGET", os.getenv("P072_BACKUP_TARGET", "disposable")),
    )
    bb.add_argument("--container-host", default=None)
    bb.add_argument("--container-port", type=int, default=None)
    bb.add_argument("--ssl-mode", default=None)
    bb.add_argument("--ssl-root-cert-file", type=Path, default=None)
    bb.add_argument("--wal-method", choices=("none", "fetch"), default="none")
    bb.add_argument("--pg-basebackup-path", type=Path, default=None)
    bb.add_argument("--status-json-out", type=Path, default=None)

    vbb = subparsers.add_parser("verify-basebackup", help="Verify PITR basebackup manifest and artifact")
    vbb.add_argument("--manifest", required=True, type=Path)
    vbb.add_argument("--private-key-file", type=Path, default=None)
    vbb.add_argument("--status-json-out", type=Path, default=None)

    vw = subparsers.add_parser("verify-wal", help="Verify WAL archive inventory, SHA-256 sidecars, and continuity")
    vw.add_argument("--wal-archive-dir", required=True, type=Path)
    vw.add_argument("--no-require-checksums", action="store_true", default=False)
    vw.add_argument("--min-start-segment", default=None)
    vw.add_argument("--min-end-segment", default=None)
    vw.add_argument("--segment-size", type=int, default=DEFAULT_WAL_SEGMENT_SIZE_BYTES)
    vw.add_argument("--status-json-out", type=Path, default=None)

    prep = subparsers.add_parser("prepare-recovery", help="Stage isolated PGDATA with PITR target & recovery.signal")
    prep.add_argument("--basebackup-manifest", required=True, type=Path)
    prep.add_argument("--wal-archive-dir", required=True, type=Path)
    prep.add_argument("--recovery-data-dir", required=True, type=Path)
    prep.add_argument("--recovery-target-time", default=None)
    prep.add_argument("--recovery-target-lsn", default=None)
    prep.add_argument("--recovery-target-timeline", default=None)
    prep.add_argument("--private-key-file", type=Path, default=None)
    prep.add_argument("--container-wal-archive-mount", type=str, default=None)
    prep.add_argument("--no-require-checksums", action="store_true", default=False)
    prep.add_argument("--segment-size", type=int, default=DEFAULT_WAL_SEGMENT_SIZE_BYTES)
    prep.add_argument("--status-json-out", type=Path, default=None)

    vrec = subparsers.add_parser("verify-recovered", help="Verify promoted disposable PITR PostgreSQL cluster")
    vrec.add_argument("--target-mode", choices=("disposable", "container"), default="container")
    vrec.add_argument("--container-host", default=None)
    vrec.add_argument("--container-port", type=int, default=None)
    vrec.add_argument("--ssl-mode", default=None)
    vrec.add_argument("--ssl-root-cert-file", type=Path, default=None)
    vrec.add_argument("--allow-non-disposable-restore", action="store_true", default=False)
    vrec.add_argument("--ledger-dir", type=Path, default=None, help="Optional restored external checkpoint ledger dir")
    vrec.add_argument(
        "--checkpoint-signing-key-file",
        type=Path,
        default=None,
        help="Encrypted Ed25519 checkpoint signing key PEM for AuditCheckpointStore",
    )
    vrec.add_argument(
        "--checkpoint-trusted-keys-file",
        type=Path,
        default=None,
        help="Path to trusted checkpoint public keys JSON",
    )
    vrec.add_argument("--alembic-ini", type=Path, default=None)
    vrec.add_argument("--status-json-out", type=Path, default=None)

    args = parser.parse_args()
    status_path = getattr(args, "status_json_out", None)
    key_pw = os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")

    try:
        if args.command == "basebackup":
            db_url = resolve_database_url_from_env(
                "P072_PITR_DATABASE_URL", "P072_PITR_DATABASE_URL_FILE"
            )
            pub = load_public_key_pem(args.public_key_file) if args.public_key_file else None
            res = create_basebackup(
                database_url=db_url,
                output_dir=args.output_dir,
                target_mode=args.target_mode,
                container_host=args.container_host,
                container_port=args.container_port,
                ssl_mode=args.ssl_mode,
                ssl_root_cert_file=args.ssl_root_cert_file,
                encryption_public_key=pub,
                pg_basebackup_path=args.pg_basebackup_path,
                wal_method=args.wal_method,
            )
            _emit_status(
                status_path,
                {
                    "operation": "pitr_basebackup",
                    "status": "succeeded",
                    "target_mode": args.target_mode,
                    "basebackup_id": res.basebackup_id,
                    "encrypted": res.encrypted,
                    "manifest_path": str(res.manifest_path),
                },
            )
            print(f"BASEBACKUP_OK id={res.basebackup_id} encrypted={res.encrypted} manifest={res.manifest_path}")
            return 0

        if args.command == "verify-basebackup":
            priv = load_private_key_pem(args.private_key_file, password=key_pw) if args.private_key_file else None
            doc, _path = verify_basebackup(args.manifest, private_key=priv)
            _emit_status(
                status_path,
                {
                    "operation": "pitr_verify_basebackup",
                    "status": "succeeded",
                    "basebackup_id": doc["basebackup_id"],
                },
            )
            print(f"BASEBACKUP_VERIFY_OK id={doc['basebackup_id']}")
            return 0

        if args.command == "verify-wal":
            inv = verify_wal_archive(
                args.wal_archive_dir,
                require_checksums=not args.no_require_checksums,
                expected_segment_size=args.segment_size if args.segment_size > 0 else None,
                min_start_segment=args.min_start_segment,
                min_end_segment=args.min_end_segment,
            )
            payload = {
                "operation": "pitr_verify_wal",
                "status": "succeeded",
                "archive_dir": str(inv.archive_dir),
                "segment_count": inv.segment_count,
                "backup_history_count": inv.backup_history_count,
                "timeline_history_count": inv.timeline_history_count,
                "total_bytes": inv.total_bytes,
                "earliest_segment": inv.earliest_segment,
                "latest_segment": inv.latest_segment,
                "contiguous": inv.contiguous,
            }
            _emit_status(status_path, payload)
            print(json.dumps(payload, sort_keys=True))
            return 0

        if args.command == "prepare-recovery":
            priv = load_private_key_pem(args.private_key_file, password=key_pw) if args.private_key_file else None
            prep_res = prepare_pitr_recovery(
                basebackup_manifest_path=args.basebackup_manifest,
                wal_archive_dir=args.wal_archive_dir,
                recovery_data_dir=args.recovery_data_dir,
                recovery_target_time=args.recovery_target_time,
                recovery_target_lsn=args.recovery_target_lsn,
                recovery_target_timeline=args.recovery_target_timeline,
                private_key=priv,
                container_wal_archive_mount=args.container_wal_archive_mount,
                require_wal_checksums=not args.no_require_checksums,
                expected_wal_segment_size=args.segment_size if args.segment_size > 0 else None,
            )
            _emit_status(
                status_path,
                {
                    "operation": "pitr_prepare_recovery",
                    "status": "succeeded",
                    "basebackup_id": prep_res.basebackup_id,
                    "recovery_target_type": prep_res.recovery_target_type,
                    "recovery_target_value": prep_res.recovery_target_value,
                    "recovery_target_timeline": prep_res.recovery_target_timeline,
                    "consistency_lsn": prep_res.consistency_lsn,
                    "wal_segments_verified": prep_res.wal_segments_verified,
                },
            )
            print(
                f"PITR_PREPARE_OK basebackup={prep_res.basebackup_id} "
                f"target={prep_res.recovery_target_type}:{prep_res.recovery_target_value} "
                f"timeline={prep_res.recovery_target_timeline} "
                f"wal_segments={prep_res.wal_segments_verified}"
            )
            return 0

        cp_flags = (args.ledger_dir, args.checkpoint_signing_key_file, args.checkpoint_trusted_keys_file)
        cp_store: AuditCheckpointStore | None = None
        if any(item is not None for item in cp_flags):
            if not all(item is not None for item in cp_flags):
                raise BackupError(
                    "Audit checkpoint verification requires --ledger-dir, "
                    "--checkpoint-signing-key-file, and --checkpoint-trusted-keys-file together"
                )
            cp_pw = resolve_database_url_from_env(
                "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD",
                "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD_FILE",
            )
            cp_store = AuditCheckpointStore.from_files(
                args.ledger_dir,
                args.checkpoint_signing_key_file,
                args.checkpoint_trusted_keys_file,
                cp_pw,
            )

        restore_url = resolve_database_url_from_env(
            "P072_RESTORE_DATABASE_URL", "P072_RESTORE_DATABASE_URL_FILE"
        )
        rev, checked, counts, audit_ok, _audit_msg, lsn = verify_pitr_promoted_database(
            database_url=restore_url,
            target_mode=args.target_mode,
            container_host=args.container_host,
            container_port=args.container_port,
            ssl_mode=args.ssl_mode,
            ssl_root_cert_file=args.ssl_root_cert_file,
            allow_non_disposable_restore=(True if args.allow_non_disposable_restore else None),
            alembic_ini_path=args.alembic_ini,
            checkpoint_store=cp_store,
        )
        _emit_status(
            status_path,
            {
                "operation": "pitr_verify_recovered",
                "status": "succeeded",
                "alembic_revision": rev,
                "alembic_checked": checked,
                "audit_chain_verified": audit_ok,
                "promoted_lsn": lsn,
                "tables": len(counts),
            },
        )
        print(
            f"PITR_VERIFY_OK alembic_checked={checked} "
            f"audit_chain_verified={audit_ok} lsn={lsn} tables={len(counts)}"
        )
        return 0
    except (BackupError, AuditCheckpointError) as exc:
        scrubbed = _scrub_secret_text(str(exc))
        _emit_status(
            status_path,
            {
                "operation": f"pitr_{args.command}",
                "status": "failed",
                "error_type": type(exc).__name__,
                "error_message": scrubbed,
            },
        )
        print(f"PITR_ERROR: {scrubbed}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
