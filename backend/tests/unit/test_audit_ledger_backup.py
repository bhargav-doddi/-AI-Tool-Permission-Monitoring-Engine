import base64
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from permission_monitor.audit.chain import GENESIS, append_event, verify_chain
from permission_monitor.audit.checkpoints import AuditCheckpointStore, _key_id
from permission_monitor.audit.ledger_backup import (
    LEDGER_BACKUP_FORMAT,
    LedgerBackupError,
    backup_audit_ledger,
    restore_audit_ledger,
    verify_ledger_backup,
)
from permission_monitor.storage.backup import (
    encrypt_file_authenticated,
    generate_test_backup_keypair,
    key_fingerprint,
    save_private_key_pem,
    save_public_key_pem,
)
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import AuditEvent, AuditEventArchive

BACKEND = Path(__file__).resolve().parents[2]


def _write_encrypted_signing_key(path: Path, key: Ed25519PrivateKey, password: str) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode("utf-8")),
        )
    )


def _write_trusted_keys_json(path: Path, keys: list[Ed25519PrivateKey]) -> dict[str, str]:
    entries: dict[str, str] = {}
    for key in keys:
        pub = key.public_key()
        kid = _key_id(pub)
        pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        entries[kid] = base64.b64encode(pem).decode("ascii")
    path.write_text(json.dumps({"keys": entries}, sort_keys=True, indent=2), encoding="utf-8")
    return entries


def _build_rotated_ledger_fixture(tmp_path: Path):
    """Build a disposable SQLite DB + external ledger with 2 checkpoints across rotated Ed25519 keys."""
    db_path = tmp_path / "disposable-audit.sqlite3"
    engine = make_engine(f"sqlite:///{db_path.as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)

    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    keyring_path = tmp_path / "trusted_keys.json"

    key_a = Ed25519PrivateKey.generate()
    key_b = Ed25519PrivateKey.generate()
    key_a_path = tmp_path / "cp_key_a.pem"
    key_b_path = tmp_path / "cp_key_b.pem"
    pw_a = "Signing-Key-A-Pw-1"
    pw_b = "Signing-Key-B-Pw-2"
    _write_encrypted_signing_key(key_a_path, key_a, pw_a)
    _write_encrypted_signing_key(key_b_path, key_b, pw_b)

    # Start with Key A and create checkpoint #1
    _write_trusted_keys_json(keyring_path, [key_a])
    store_a = AuditCheckpointStore.from_files(ledger_dir, key_a_path, keyring_path, pw_a)
    factory_a = make_session_factory(engine, info={"audit_checkpoint_store": store_a})

    with factory_a() as db:
        ev1 = append_event(
            db,
            request_id="ledger-bak-req-1",
            session_id="ledger-bak-sess-1",
            tool_name="read_file",
            decision="allow",
            arguments={"p": "a.txt"},
            outcome={"ok": True},
        )
        cp1 = store_a.create_checkpoint(db, sequence=ev1.sequence, head_hash=ev1.event_hash)
        db.commit()

    # Rotate to Key B while preserving historical Key A in trusted_keys.json
    _write_trusted_keys_json(keyring_path, [key_a, key_b])
    store_b = AuditCheckpointStore.from_files(ledger_dir, key_b_path, keyring_path, pw_b)
    factory_b = make_session_factory(engine, info={"audit_checkpoint_store": store_b})
    with factory_b() as db:
        ev2 = append_event(
            db,
            request_id="ledger-bak-req-2",
            session_id="ledger-bak-sess-1",
            tool_name="run_command",
            decision="deny",
            arguments={"cmd": "blocked"},
            outcome={"ok": False},
        )
        cp2 = store_b.create_checkpoint(db, sequence=ev2.sequence, head_hash=ev2.event_hash)
        db.commit()
        assert verify_chain(db, store_b) == (True, "ok")

    return {
        "engine": engine,
        "factory": factory_b,
        "ledger_dir": ledger_dir,
        "keyring_path": keyring_path,
        "key_a": key_a,
        "key_b": key_b,
        "key_b_path": key_b_path,
        "pw_b": pw_b,
        "cp1": cp1,
        "cp2": cp2,
    }


def _repackage_custom_tar_backup(
    out_dir: Path,
    *,
    backup_id: str,
    members: list[tuple[tarfile.TarInfo, bytes]],
    inventory: list[dict[str, object]],
    checkpoint_count: int,
    min_sequence: int | None,
    max_sequence: int | None,
    trusted_key_ids: list[str],
    public_key,
) -> Path:
    """Create a properly encrypted tar + manifest containing synthetic/tampered archive internals."""
    tar_path = out_dir / f"{backup_id}.tar"
    enc_path = out_dir / f"{backup_id}.tar.enc"
    mf_path = out_dir / f"{backup_id}.manifest.json"
    with tarfile.open(tar_path, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for info, data in members:
            tar.addfile(info, io.BytesIO(data) if info.isfile() else None)

    c_sha, p_sha, c_sz, p_sz = encrypt_file_authenticated(
        tar_path,
        enc_path,
        public_key=public_key,
        backup_id=backup_id,
        archive_format=LEDGER_BACKUP_FORMAT,
    )
    tar_path.unlink()
    mf_path.write_text(
        json.dumps({
            "version": 1,
            "backup_id": backup_id,
            "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "format": LEDGER_BACKUP_FORMAT,
            "encryption": {
                "algorithm": "X25519-HKDF-SHA256-AES-256-GCM",
                "key_fingerprint": key_fingerprint(public_key),
                "chunk_size": 1048576,
            },
            "artifact_filename": f"{backup_id}.tar.enc",
            "ciphertext_size_bytes": c_sz,
            "ciphertext_sha256": c_sha,
            "plaintext_size_bytes": p_sz,
            "plaintext_sha256": p_sha,
            "checkpoint_count": checkpoint_count,
            "min_sequence": min_sequence,
            "max_sequence": max_sequence,
            "trusted_key_ids": trusted_key_ids,
            "files": inventory,
        }),
        encoding="utf-8",
    )
    return mf_path


def test_valid_ledger_backup_restore_rotated_keys_and_verify_chain(tmp_path):
    fx = _build_rotated_ledger_fixture(tmp_path)
    try:
        keypair = generate_test_backup_keypair()
        backup_dir = tmp_path / "ledger-backups"

        backup_res = backup_audit_ledger(
            ledger_dir=fx["ledger_dir"],
            trusted_keys_file=fx["keyring_path"],
            output_dir=backup_dir,
            encryption_public_key=keypair.public_key,
        )
        assert backup_res.checkpoint_count == 2
        assert len(backup_res.trusted_key_ids) == 2

        # Metadata-only verify works without private key
        meta_only = verify_ledger_backup(backup_res.manifest_path)
        assert meta_only.decrypted_verified is False
        assert meta_only.checkpoint_count == 2

        # Full restore into a new non-existent destination directory
        restore_dir = tmp_path / "restored-bundle"
        restore_res = restore_audit_ledger(
            manifest_path=backup_res.manifest_path,
            restore_dir=restore_dir,
            private_key=keypair.private_key,
        )
        assert restore_res.checkpoint_count == 2
        assert restore_res.min_sequence == 1
        assert restore_res.max_sequence == 2
        assert [p.name for p in restore_res.checkpoint_files] == [
            "checkpoint-00000000000000000001.json",
            "checkpoint-00000000000000000002.json",
        ]

        # Canonical byte-for-byte preservation check
        for cp_path in restore_res.checkpoint_files:
            assert cp_path.read_bytes() == (fx["ledger_dir"] / cp_path.name).read_bytes()
        assert restore_res.trusted_keys_path.read_bytes() == fx["keyring_path"].read_bytes()

        # Reconstruct AuditCheckpointStore from restored files and validate against disposable DB
        restored_store = AuditCheckpointStore.from_files(
            restore_res.ledger_dir,
            fx["key_b_path"],
            restore_res.trusted_keys_path,
            fx["pw_b"],
        )
        records = restored_store.validate_external_ledger()
        assert [r.key_id for r in records] == [fx["cp1"].key_id, fx["cp2"].key_id]
        assert records[1].previous_checkpoint_digest == records[0].checkpoint_digest

        with fx["factory"]() as db:
            assert verify_chain(db, restored_store) == (True, "ok")
    finally:
        fx["engine"].dispose()


def test_ledger_backup_cli_roundtrip(tmp_path):
    fx = _build_rotated_ledger_fixture(tmp_path)
    try:
        keypair = generate_test_backup_keypair()
        pub_path = tmp_path / "cli-pub.pem"
        priv_path = tmp_path / "cli-priv.pem"
        pw = "Ledger-CLI-Pw-123"
        save_public_key_pem(keypair.public_key, pub_path)
        save_private_key_pem(keypair.private_key, priv_path, password=pw)

        import os

        out_dir = tmp_path / "cli-backups"
        env = {**os.environ, "P072_BACKUP_PRIVATE_KEY_PASSWORD": pw}

        bak = subprocess.run(
            [
                sys.executable,
                str(BACKEND / "scripts" / "backup_audit_ledger.py"),
                "backup",
                "--ledger-dir", str(fx["ledger_dir"]),
                "--trusted-keys-file", str(fx["keyring_path"]),
                "--output-dir", str(out_dir),
                "--public-key-file", str(pub_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert bak.returncode == 0, bak.stderr
        assert "LEDGER_BACKUP_OK" in bak.stdout

        manifest_path = next(out_dir.glob("*.manifest.json"))
        ver = subprocess.run(
            [
                sys.executable,
                str(BACKEND / "scripts" / "backup_audit_ledger.py"),
                "verify",
                "--manifest", str(manifest_path),
                "--private-key-file", str(priv_path),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert ver.returncode == 0, ver.stderr
        assert "LEDGER_VERIFY_OK" in ver.stdout
        assert pw not in ver.stdout

        cli_restore_dir = tmp_path / "cli-restored"
        rst = subprocess.run(
            [
                sys.executable,
                str(BACKEND / "scripts" / "backup_audit_ledger.py"),
                "restore",
                "--manifest", str(manifest_path),
                "--restore-dir", str(cli_restore_dir),
                "--private-key-file", str(priv_path),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert rst.returncode == 0, rst.stderr
        assert "LEDGER_RESTORE_OK" in rst.stdout
        assert (cli_restore_dir / "trusted_keys.json").is_file()
        assert (cli_restore_dir / "ledger" / "checkpoint-00000000000000000001.json").is_file()
    finally:
        fx["engine"].dispose()


def test_ledger_backup_and_verify_reject_tampering_wrong_key_invalid_sig_and_broken_chain(tmp_path):
    fx = _build_rotated_ledger_fixture(tmp_path)
    try:
        keypair = generate_test_backup_keypair()
        wrong_keypair = generate_test_backup_keypair()
        backup_dir = tmp_path / "backups"
        res = backup_audit_ledger(
            ledger_dir=fx["ledger_dir"],
            trusted_keys_file=fx["keyring_path"],
            output_dir=backup_dir,
            encryption_public_key=keypair.public_key,
        )

        # 1. Wrong X25519 decryption key
        with pytest.raises(LedgerBackupError, match="fingerprint"):
            restore_audit_ledger(
                manifest_path=res.manifest_path,
                restore_dir=tmp_path / "bad-key-restore",
                private_key=wrong_keypair.private_key,
            )
        assert not (tmp_path / "bad-key-restore").exists()

        # 2. Tampered ciphertext fails before restore target is touched
        tampered_dir = tmp_path / "tampered-cipher"
        tampered_dir.mkdir()
        res2 = backup_audit_ledger(
            ledger_dir=fx["ledger_dir"],
            trusted_keys_file=fx["keyring_path"],
            output_dir=tampered_dir,
            encryption_public_key=keypair.public_key,
        )
        raw_enc = bytearray(res2.artifact_path.read_bytes())
        raw_enc[-18] ^= 0xFF
        res2.artifact_path.write_bytes(bytes(raw_enc))
        with pytest.raises(LedgerBackupError, match="SHA-256"):
            restore_audit_ledger(
                manifest_path=res2.manifest_path,
                restore_dir=tmp_path / "bad-cipher-restore",
                private_key=keypair.private_key,
            )

        # 3. Modified checkpoint payload/signature inside ledger dir fails backup
        cp2_path = fx["ledger_dir"] / "checkpoint-00000000000000000002.json"
        cp2_orig = cp2_path.read_bytes()
        cp2_doc = json.loads(cp2_orig.decode("utf-8"))

        # Invalid Ed25519 signature (same length valid base64, flipped byte)
        sig_bytes = bytearray(base64.b64decode(cp2_doc["signature"]))
        sig_bytes[0] ^= 0xFF
        cp2_bad_sig = dict(cp2_doc, signature=base64.b64encode(bytes(sig_bytes)).decode("ascii"))
        cp2_path.write_text(
            json.dumps(cp2_bad_sig, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
            encoding="ascii",
        )
        with pytest.raises(LedgerBackupError, match="signature"):
            backup_audit_ledger(
                ledger_dir=fx["ledger_dir"],
                trusted_keys_file=fx["keyring_path"],
                output_dir=tmp_path / "sig-fail",
                encryption_public_key=keypair.public_key,
            )

        # Invalid digest chain link
        cp2_bad_link = dict(cp2_doc)
        cp2_bad_link["payload"] = dict(cp2_doc["payload"], previous_checkpoint_digest="0" * 64)
        cp2_path.write_text(
            json.dumps(cp2_bad_link, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
            encoding="ascii",
        )
        with pytest.raises(LedgerBackupError, match="digest chain linkage"):
            backup_audit_ledger(
                ledger_dir=fx["ledger_dir"],
                trusted_keys_file=fx["keyring_path"],
                output_dir=tmp_path / "link-fail",
                encryption_public_key=keypair.public_key,
            )
        cp2_path.write_bytes(cp2_orig)

        # 4. Modified trusted keyring (dropping historical Key A) fails verification
        keyring_orig = fx["keyring_path"].read_bytes()
        _write_trusted_keys_json(fx["keyring_path"], [fx["key_b"]])
        with pytest.raises(LedgerBackupError, match="missing from trusted keyring"):
            backup_audit_ledger(
                ledger_dir=fx["ledger_dir"],
                trusted_keys_file=fx["keyring_path"],
                output_dir=tmp_path / "keyring-fail",
                encryption_public_key=keypair.public_key,
            )
        fx["keyring_path"].write_bytes(keyring_orig)

        # 5. Missing checkpoint #1 leaves gap before #2 -> fails closed
        cp1_path = fx["ledger_dir"] / "checkpoint-00000000000000000001.json"
        cp1_orig = cp1_path.read_bytes()
        cp1_path.unlink()
        with pytest.raises(LedgerBackupError, match="digest chain linkage"):
            backup_audit_ledger(
                ledger_dir=fx["ledger_dir"],
                trusted_keys_file=fx["keyring_path"],
                output_dir=tmp_path / "missing-cp-fail",
                encryption_public_key=keypair.public_key,
            )
        cp1_path.write_bytes(cp1_orig)

        # 6. Unexpected stray file inside ledger directory -> fails backup
        stray = fx["ledger_dir"] / "stray-notes.txt"
        stray.write_text("stray", encoding="ascii")
        with pytest.raises(LedgerBackupError, match="Unexpected entry"):
            backup_audit_ledger(
                ledger_dir=fx["ledger_dir"],
                trusted_keys_file=fx["keyring_path"],
                output_dir=tmp_path / "stray-fail",
                encryption_public_key=keypair.public_key,
            )
        stray.unlink()
    finally:
        fx["engine"].dispose()


def test_ledger_restore_rejects_archive_traversal_symlinks_duplicates_missing_and_unexpected(tmp_path):
    fx = _build_rotated_ledger_fixture(tmp_path)
    try:
        keypair = generate_test_backup_keypair()
        trusted_bytes = fx["keyring_path"].read_bytes()
        cp1_name = "checkpoint-00000000000000000001.json"
        cp1_bytes = (fx["ledger_dir"] / cp1_name).read_bytes()
        trusted_ids = sorted(json.loads(trusted_bytes.decode("utf-8"))["keys"].keys())

        def _reg(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
            info = tarfile.TarInfo(name=name)
            info.type = tarfile.REGTYPE
            info.size = len(data)
            info.mode = 0o600
            return info, data

        base_inv = [
            {
                "archive_path": "trusted_keys.json",
                "kind": "trusted_keys",
                "original_filename": "trusted_keys.json",
                "size_bytes": len(trusted_bytes),
                "sha256": hashlib.sha256(trusted_bytes).hexdigest(),
            },
            {
                "archive_path": f"ledger/{cp1_name}",
                "kind": "checkpoint",
                "original_filename": cp1_name,
                "size_bytes": len(cp1_bytes),
                "sha256": hashlib.sha256(cp1_bytes).hexdigest(),
            },
        ]

        # 1. Path traversal TarInfo inside encrypted tar
        evil_dir = tmp_path / "evil-traversal"
        evil_dir.mkdir()
        mf_trav = _repackage_custom_tar_backup(
            evil_dir,
            backup_id="audit-ledger-trav-1",
            members=[
                _reg("trusted_keys.json", trusted_bytes),
                _reg(f"ledger/{cp1_name}", cp1_bytes),
                _reg("../escape.txt", b"pwn"),
            ],
            inventory=base_inv,
            checkpoint_count=1,
            min_sequence=1,
            max_sequence=1,
            trusted_key_ids=trusted_ids,
            public_key=keypair.public_key,
        )
        with pytest.raises(LedgerBackupError, match="traversal|Path traversal"):
            restore_audit_ledger(
                manifest_path=mf_trav,
                restore_dir=tmp_path / "r-trav",
                private_key=keypair.private_key,
            )

        # 2. Symlink TarInfo inside encrypted tar
        sym_dir = tmp_path / "evil-symlink"
        sym_dir.mkdir()
        sym_info = tarfile.TarInfo(name="ledger/checkpoint-00000000000000000002.json")
        sym_info.type = tarfile.SYMTYPE
        sym_info.linkname = "/etc/passwd"
        mf_sym = _repackage_custom_tar_backup(
            sym_dir,
            backup_id="audit-ledger-sym-1",
            members=[
                _reg("trusted_keys.json", trusted_bytes),
                _reg(f"ledger/{cp1_name}", cp1_bytes),
                (sym_info, b""),
            ],
            inventory=base_inv,
            checkpoint_count=1,
            min_sequence=1,
            max_sequence=1,
            trusted_key_ids=trusted_ids,
            public_key=keypair.public_key,
        )
        with pytest.raises(LedgerBackupError, match="non-regular"):
            restore_audit_ledger(
                manifest_path=mf_sym,
                restore_dir=tmp_path / "r-sym",
                private_key=keypair.private_key,
            )

        # 3. Duplicate member inside encrypted tar
        dup_dir = tmp_path / "evil-dup"
        dup_dir.mkdir()
        mf_dup = _repackage_custom_tar_backup(
            dup_dir,
            backup_id="audit-ledger-dup-1",
            members=[
                _reg("trusted_keys.json", trusted_bytes),
                _reg(f"ledger/{cp1_name}", cp1_bytes),
                _reg(f"ledger/{cp1_name}", cp1_bytes),
            ],
            inventory=base_inv,
            checkpoint_count=1,
            min_sequence=1,
            max_sequence=1,
            trusted_key_ids=trusted_ids,
            public_key=keypair.public_key,
        )
        with pytest.raises(LedgerBackupError, match="Duplicate"):
            restore_audit_ledger(
                manifest_path=mf_dup,
                restore_dir=tmp_path / "r-dup",
                private_key=keypair.private_key,
            )

        # 4. Missing expected member (manifest expects cp1, tar omits cp1)
        miss_dir = tmp_path / "evil-missing"
        miss_dir.mkdir()
        mf_miss = _repackage_custom_tar_backup(
            miss_dir,
            backup_id="audit-ledger-miss-1",
            members=[_reg("trusted_keys.json", trusted_bytes)],
            inventory=base_inv,
            checkpoint_count=1,
            min_sequence=1,
            max_sequence=1,
            trusted_key_ids=trusted_ids,
            public_key=keypair.public_key,
        )
        with pytest.raises(LedgerBackupError, match="Missing expected archive member"):
            restore_audit_ledger(
                manifest_path=mf_miss,
                restore_dir=tmp_path / "r-miss",
                private_key=keypair.private_key,
            )

        # 5. Unexpected extra valid-looking member not listed in manifest
        extra_dir = tmp_path / "evil-extra"
        extra_dir.mkdir()
        cp2_name = "checkpoint-00000000000000000002.json"
        cp2_bytes = (fx["ledger_dir"] / cp2_name).read_bytes()
        mf_extra = _repackage_custom_tar_backup(
            extra_dir,
            backup_id="audit-ledger-extra-1",
            members=[
                _reg("trusted_keys.json", trusted_bytes),
                _reg(f"ledger/{cp1_name}", cp1_bytes),
                _reg(f"ledger/{cp2_name}", cp2_bytes),
            ],
            inventory=base_inv,
            checkpoint_count=1,
            min_sequence=1,
            max_sequence=1,
            trusted_key_ids=trusted_ids,
            public_key=keypair.public_key,
        )
        with pytest.raises(LedgerBackupError, match="Unexpected archive member"):
            restore_audit_ledger(
                manifest_path=mf_extra,
                restore_dir=tmp_path / "r-extra",
                private_key=keypair.private_key,
            )

        # 6. Modified keyring JSON inside archive that disagrees with manifest checksum
        mod_inv_dir = tmp_path / "evil-mod-member"
        mod_inv_dir.mkdir()
        altered_keys = _write_trusted_keys_json(tmp_path / "alt_keys.json", [fx["key_a"]])
        altered_bytes = (tmp_path / "alt_keys.json").read_bytes()
        assert altered_keys != trusted_ids
        mf_mod = _repackage_custom_tar_backup(
            mod_inv_dir,
            backup_id="audit-ledger-mod-1",
            members=[
                _reg("trusted_keys.json", altered_bytes),
                _reg(f"ledger/{cp1_name}", cp1_bytes),
            ],
            inventory=base_inv,
            checkpoint_count=1,
            min_sequence=1,
            max_sequence=1,
            trusted_key_ids=trusted_ids,
            public_key=keypair.public_key,
        )
        with pytest.raises(LedgerBackupError, match="checksum/size mismatch"):
            restore_audit_ledger(
                manifest_path=mf_mod,
                restore_dir=tmp_path / "r-mod",
                private_key=keypair.private_key,
            )
    finally:
        fx["engine"].dispose()


def test_ledger_existing_restore_dir_symlink_paths_and_interrupted_cleanup(tmp_path, monkeypatch):
    fx = _build_rotated_ledger_fixture(tmp_path)
    try:
        keypair = generate_test_backup_keypair()
        backup_dir = tmp_path / "backups"
        res = backup_audit_ledger(
            ledger_dir=fx["ledger_dir"],
            trusted_keys_file=fx["keyring_path"],
            output_dir=backup_dir,
            encryption_public_key=keypair.public_key,
        )

        # 1. Existing non-empty restore directory must never be overwritten
        existing_restore = tmp_path / "existing-ledger-bundle"
        (existing_restore / "ledger").mkdir(parents=True)
        sentinel = existing_restore / "trusted_keys.json"
        sentinel.write_text("KEEP_ME", encoding="utf-8")
        with pytest.raises(LedgerBackupError, match="Refusing to overwrite existing"):
            restore_audit_ledger(
                manifest_path=res.manifest_path,
                restore_dir=existing_restore,
                private_key=keypair.private_key,
            )
        assert sentinel.read_text(encoding="utf-8") == "KEEP_ME"

        # Empty existing directory is also rejected to guarantee fresh atomic target creation
        empty_existing = tmp_path / "empty-existing"
        empty_existing.mkdir()
        with pytest.raises(LedgerBackupError, match="Refusing to overwrite existing"):
            restore_audit_ledger(
                manifest_path=res.manifest_path,
                restore_dir=empty_existing,
                private_key=keypair.private_key,
            )

        # 2. Symlink source/target guards reject symbolic links cleanly
        sym_ledger = tmp_path / "sym-ledger"
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda self: self == sym_ledger or self == (tmp_path / "sym-target"),
        )
        sym_ledger.mkdir()
        with pytest.raises(LedgerBackupError, match="symbolic link"):
            backup_audit_ledger(
                ledger_dir=sym_ledger,
                trusted_keys_file=fx["keyring_path"],
                output_dir=tmp_path / "sym-out",
                encryption_public_key=keypair.public_key,
            )
        with pytest.raises(LedgerBackupError, match="symbolic link"):
            restore_audit_ledger(
                manifest_path=res.manifest_path,
                restore_dir=tmp_path / "sym-target",
                private_key=keypair.private_key,
            )
        monkeypatch.undo()

        # 3. Interrupted restore cleans temporary stage directory and leaves no partial destination
        interrupted_parent = tmp_path / "interrupted-parent"
        interrupted_parent.mkdir()
        interrupted_target = interrupted_parent / "restored-incomplete"

        def _interrupt_commit(*_args, **_kwargs):
            raise KeyboardInterrupt("Simulated ledger restore interrupt")

        monkeypatch.setattr(
            "permission_monitor.audit.ledger_backup._commit_restored_directory",
            _interrupt_commit,
        )
        with pytest.raises(KeyboardInterrupt):
            restore_audit_ledger(
                manifest_path=res.manifest_path,
                restore_dir=interrupted_target,
                private_key=keypair.private_key,
            )
        assert not interrupted_target.exists()
        assert list(interrupted_parent.iterdir()) == []
    finally:
        fx["engine"].dispose()
