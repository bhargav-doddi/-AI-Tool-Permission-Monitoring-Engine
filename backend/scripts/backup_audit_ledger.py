"""CLI for independent encrypted audit checkpoint ledger backup, verification, and restore."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT / "app") not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT / "app"))

from permission_monitor.audit.ledger_backup import (  # noqa: E402
    backup_audit_ledger,
    restore_audit_ledger,
    verify_ledger_backup,
)
from permission_monitor.storage.backup import (  # noqa: E402
    BackupError,
    load_private_key_pem,
    load_public_key_pem,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Permission Monitor independent audit checkpoint ledger backup/restore tool"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    backup_cmd = subparsers.add_parser("backup", help="Create an encrypted ledger + keyring backup")
    backup_cmd.add_argument("--ledger-dir", required=True, type=Path, help="External checkpoint ledger directory")
    backup_cmd.add_argument("--trusted-keys-file", required=True, type=Path, help="Path to trusted_keys.json")
    backup_cmd.add_argument("--output-dir", required=True, type=Path, help="Encrypted backup output directory")
    backup_cmd.add_argument("--public-key-file", required=True, type=Path, help="X25519 public key PEM path")

    verify_cmd = subparsers.add_parser("verify", help="Verify an encrypted ledger backup")
    verify_cmd.add_argument("--manifest", required=True, type=Path, help="Path to ledger .manifest.json")
    verify_cmd.add_argument("--private-key-file", type=Path, default=None, help="Optional X25519 private key PEM")

    restore_cmd = subparsers.add_parser("restore", help="Verify and restore ledger backup into a new directory")
    restore_cmd.add_argument("--manifest", required=True, type=Path, help="Path to ledger .manifest.json")
    restore_cmd.add_argument("--restore-dir", required=True, type=Path, help="New empty destination directory")
    restore_cmd.add_argument("--private-key-file", required=True, type=Path, help="Path to X25519 private key PEM")

    args = parser.parse_args()
    try:
        if args.command == "backup":
            public_key = load_public_key_pem(args.public_key_file)
            result = backup_audit_ledger(
                ledger_dir=args.ledger_dir,
                trusted_keys_file=args.trusted_keys_file,
                output_dir=args.output_dir,
                encryption_public_key=public_key,
            )
            print(
                f"LEDGER_BACKUP_OK id={result.backup_id} "
                f"checkpoints={result.checkpoint_count} manifest={result.manifest_path}"
            )
            return 0

        key_password = os.getenv("P072_BACKUP_PRIVATE_KEY_PASSWORD")
        if args.command == "verify":
            private_key = (
                load_private_key_pem(args.private_key_file, password=key_password)
                if args.private_key_file is not None
                else None
            )
            verified = verify_ledger_backup(args.manifest, private_key=private_key)
            print(
                f"LEDGER_VERIFY_OK id={verified.backup_id} "
                f"decrypted={verified.decrypted_verified} checkpoints={verified.checkpoint_count}"
            )
            return 0

        private_key = load_private_key_pem(args.private_key_file, password=key_password)
        restored = restore_audit_ledger(
            manifest_path=args.manifest,
            restore_dir=args.restore_dir,
            private_key=private_key,
        )
        print(
            f"LEDGER_RESTORE_OK id={restored.backup_id} "
            f"checkpoints={restored.checkpoint_count} ledger_dir={restored.ledger_dir}"
        )
        return 0
    except BackupError as exc:
        print(f"LEDGER_BACKUP_ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
