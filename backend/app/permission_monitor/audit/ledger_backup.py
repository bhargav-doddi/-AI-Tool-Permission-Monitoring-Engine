"""Independent authenticated encrypted backup and recovery for the external audit checkpoint ledger."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric import x25519

from ..storage.backup import (
    BACKUP_ENCRYPTION_ALGORITHM,
    DEFAULT_CHUNK_SIZE,
    BackupError,
    BackupVerificationError,
    _atomic_write_json,
    _is_strict_int,
    decrypt_file_authenticated,
    encrypt_file_authenticated,
    key_fingerprint,
)
from .checkpoints import (
    _CHECKPOINT_NAME,
    _ZERO_DIGEST,
    AuditCheckpointError,
    SignedAuditCheckpoint,
    _canonical_json,
    _checkpoint_digest,
    _key_id,
)

LEDGER_BACKUP_FORMAT = "audit_ledger_tar_v1"
LEDGER_MANIFEST_VERSION = 1
_BACKUP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,80}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CHECKPOINT_ARCHIVE_PREFIX = "ledger/"
_TRUSTED_KEYS_ARCHIVE_PATH = "trusted_keys.json"
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_LEDGER_MANIFEST_KEYS = frozenset({
    "version",
    "backup_id",
    "created_at_utc",
    "format",
    "encryption",
    "artifact_filename",
    "ciphertext_size_bytes",
    "ciphertext_sha256",
    "plaintext_size_bytes",
    "plaintext_sha256",
    "checkpoint_count",
    "min_sequence",
    "max_sequence",
    "trusted_key_ids",
    "files",
})
_ENCRYPTION_KEYS = frozenset({"algorithm", "key_fingerprint", "chunk_size"})
_FILE_INVENTORY_KEYS = frozenset({
    "archive_path",
    "kind",
    "original_filename",
    "size_bytes",
    "sha256",
})


class LedgerBackupError(BackupError):
    """Raised when audit checkpoint ledger backup, verification, or restore fails."""


@dataclass(frozen=True)
class LedgerBackupResult:
    backup_id: str
    artifact_path: Path
    manifest_path: Path
    ciphertext_sha256: str
    plaintext_sha256: str
    ciphertext_size_bytes: int
    plaintext_size_bytes: int
    key_fingerprint: str
    checkpoint_count: int
    trusted_key_ids: tuple[str, ...]


@dataclass(frozen=True)
class LedgerVerificationResult:
    backup_id: str
    ciphertext_sha256: str
    plaintext_sha256: str | None
    decrypted_verified: bool
    checkpoint_count: int
    min_sequence: int | None
    max_sequence: int | None
    trusted_key_ids: tuple[str, ...]
    file_count: int


@dataclass(frozen=True)
class LedgerRestoreResult:
    backup_id: str
    restore_dir: Path
    ledger_dir: Path
    trusted_keys_path: Path
    checkpoint_files: tuple[Path, ...]
    checkpoint_count: int
    min_sequence: int | None
    max_sequence: int | None
    trusted_key_ids: tuple[str, ...]


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _parse_trusted_keyring_bytes(raw_bytes: bytes) -> dict[str, Ed25519PublicKey]:
    try:
        document = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LedgerBackupError("Trusted keyring JSON is malformed") from exc

    if not isinstance(document, dict) or set(document) != {"keys"}:
        raise LedgerBackupError("Trusted keyring JSON has an invalid shape")
    entries = document["keys"]
    if not isinstance(entries, dict) or not entries:
        raise LedgerBackupError("Trusted keyring must contain at least one public key")

    trusted: dict[str, Ed25519PublicKey] = {}
    for key_id, encoded_key in entries.items():
        if not isinstance(key_id, str) or not isinstance(encoded_key, str):
            raise LedgerBackupError("Trusted keyring entry types are invalid")
        try:
            pem = base64.b64decode(encoded_key, validate=True)
            pub = serialization.load_pem_public_key(pem)
        except (ValueError, TypeError) as exc:
            raise LedgerBackupError("Trusted keyring public key could not be loaded") from exc
        if not isinstance(pub, Ed25519PublicKey) or _key_id(pub) != key_id:
            raise LedgerBackupError("Trusted keyring public-key fingerprint is invalid")
        trusted[key_id] = pub
    return trusted


def _verify_checkpoint_records(
    checkpoint_blobs: dict[str, bytes],
    trusted_keys: dict[str, Ed25519PublicKey],
) -> list[SignedAuditCheckpoint]:
    """Verify canonical encoding, signatures, digests, sequences, and chain links."""
    parsed_items: list[tuple[int, str, bytes]] = []
    for filename, raw_bytes in checkpoint_blobs.items():
        match = _CHECKPOINT_NAME.fullmatch(filename)
        if match is None:
            raise LedgerBackupError(f"Unexpected checkpoint filename: {filename!r}")
        parsed_items.append((int(match.group(1)), filename, raw_bytes))
    parsed_items.sort(key=lambda item: item[0])

    records: list[SignedAuditCheckpoint] = []
    previous_digest = _ZERO_DIGEST
    previous_sequence = 0

    for filename_seq, _filename, raw_bytes in parsed_items:
        try:
            encoded_record = raw_bytes.decode("utf-8")
            document = json.loads(encoded_record)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LedgerBackupError("Checkpoint record JSON is malformed") from exc

        if encoded_record != _canonical_json(document):
            raise LedgerBackupError("Checkpoint record is not canonical JSON")
        if not isinstance(document, dict) or set(document) != {"payload", "signature", "digest"}:
            raise LedgerBackupError("Checkpoint record has an invalid shape")

        payload = document["payload"]
        signature = document["signature"]
        digest = document["digest"]
        if not isinstance(payload, dict) or set(payload) != {
            "version",
            "sequence",
            "head_hash",
            "previous_checkpoint_digest",
            "key_id",
            "issued_at",
        }:
            raise LedgerBackupError("Checkpoint payload has an invalid shape")

        sequence = payload["sequence"]
        if not _is_strict_int(sequence) or sequence <= previous_sequence or sequence != filename_seq:
            raise LedgerBackupError("Checkpoint sequence is replayed, out of order, or mismatched")
        if (
            not _is_strict_int(payload["version"])
            or payload["version"] != 1
            or payload["previous_checkpoint_digest"] != previous_digest
        ):
            raise LedgerBackupError("Checkpoint digest chain linkage is invalid")

        head_hash = payload["head_hash"]
        key_id = payload["key_id"]
        issued_at = payload["issued_at"]
        if not isinstance(head_hash, str) or not _SHA256_HEX_RE.fullmatch(head_hash):
            raise LedgerBackupError("Checkpoint head hash is invalid")
        if not isinstance(key_id, str) or not isinstance(issued_at, str):
            raise LedgerBackupError("Checkpoint key metadata is invalid")
        try:
            issued = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise LedgerBackupError("Checkpoint timestamp is invalid") from exc
        if issued.tzinfo is None or issued.utcoffset() != timezone.utc.utcoffset(issued):
            raise LedgerBackupError("Checkpoint timestamp must be UTC")
        if not isinstance(signature, str) or not isinstance(digest, str):
            raise LedgerBackupError("Checkpoint signature or digest field is invalid")

        public_key = trusted_keys.get(key_id)
        if public_key is None:
            raise LedgerBackupError("Checkpoint signing key is missing from trusted keyring")
        try:
            signature_bytes = base64.b64decode(signature, validate=True)
            public_key.verify(signature_bytes, _canonical_json(payload).encode("ascii"))
        except Exception as exc:
            raise LedgerBackupError("Checkpoint Ed25519 signature verification failed") from exc

        expected_digest = _checkpoint_digest(payload, signature)
        if digest != expected_digest:
            raise LedgerBackupError("Checkpoint digest does not match its signed payload")

        records.append(SignedAuditCheckpoint(
            sequence=sequence,
            head_hash=head_hash,
            previous_checkpoint_digest=previous_digest,
            key_id=key_id,
            issued_at=issued_at,
            payload_json=_canonical_json(payload),
            signature=signature,
            checkpoint_digest=digest,
        ))
        previous_sequence = sequence
        previous_digest = digest

    return records


def _validate_archive_member_name(name: str) -> None:
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or name.startswith("/")
        or _WINDOWS_DRIVE_RE.match(name)
    ):
        raise LedgerBackupError(f"Unsafe archive member path rejected: {name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise LedgerBackupError(f"Path traversal in archive member rejected: {name!r}")
    posix = PurePosixPath(name)
    if posix.as_posix() != name:
        raise LedgerBackupError(f"Non-canonical archive member path rejected: {name!r}")
    if name == _TRUSTED_KEYS_ARCHIVE_PATH:
        return
    if len(parts) == 2 and parts[0] == "ledger" and _CHECKPOINT_NAME.fullmatch(parts[1]):
        return
    raise LedgerBackupError(f"Unexpected archive member rejected: {name!r}")


def _write_normalized_tar_member(tar: tarfile.TarFile, archive_path: str, payload: bytes) -> None:
    info = tarfile.TarInfo(name=archive_path)
    info.type = tarfile.REGTYPE
    info.size = len(payload)
    info.mode = 0o600
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    tar.addfile(info, io.BytesIO(payload))


def backup_audit_ledger(
    *,
    ledger_dir: Path,
    trusted_keys_file: Path,
    output_dir: Path,
    encryption_public_key: x25519.X25519PublicKey,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> LedgerBackupResult:
    """Create an encrypted, verified backup of checkpoint-*.json files and trusted_keys.json."""
    if ledger_dir.is_symlink():
        raise LedgerBackupError("Checkpoint ledger directory must not be a symbolic link")
    if not ledger_dir.is_dir():
        raise LedgerBackupError("Checkpoint ledger directory does not exist")
    resolved_ledger = ledger_dir.resolve(strict=True)
    if resolved_ledger.is_symlink() or not resolved_ledger.is_dir():
        raise LedgerBackupError("Checkpoint ledger directory must be an existing real directory")

    if trusted_keys_file.is_symlink():
        raise LedgerBackupError("Trusted keyring file must not be a symbolic link")
    if not trusted_keys_file.is_file():
        raise LedgerBackupError("Trusted keyring file does not exist")
    resolved_keyring = trusted_keys_file.resolve(strict=True)
    if resolved_keyring.is_symlink() or not resolved_keyring.is_file():
        raise LedgerBackupError("Trusted keyring path must be a real file")

    trusted_bytes = resolved_keyring.read_bytes()
    trusted_keys = _parse_trusted_keyring_bytes(trusted_bytes)

    checkpoint_blobs: dict[str, bytes] = {}
    for entry in sorted(resolved_ledger.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            raise LedgerBackupError(f"Symbolic links are forbidden in checkpoint ledger: {entry.name!r}")
        if entry.name == ".p072-checkpoints.lock":
            if not entry.is_file():
                raise LedgerBackupError("Checkpoint lock entry must be a regular file")
            continue
        if not entry.is_file() or _CHECKPOINT_NAME.fullmatch(entry.name) is None:
            raise LedgerBackupError(f"Unexpected entry in checkpoint ledger: {entry.name!r}")
        checkpoint_blobs[entry.name] = entry.read_bytes()

    verified_records = _verify_checkpoint_records(checkpoint_blobs, trusted_keys)

    resolved_output = output_dir.resolve()
    resolved_output.mkdir(parents=True, exist_ok=True)
    if resolved_output.is_symlink():
        raise LedgerBackupError("Backup output directory must not be a symbolic link")

    now = datetime.now(timezone.utc)
    backup_id = f"audit-ledger-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    artifact_name = f"{backup_id}.tar.enc"
    manifest_name = f"{backup_id}.manifest.json"
    final_artifact = resolved_output / artifact_name
    final_manifest = resolved_output / manifest_name

    temp_root = Path(tempfile.mkdtemp(prefix=".p072-ledger-bak-tmp-", dir=str(resolved_output)))
    committed_artifact = False
    committed_manifest = False
    try:
        tar_path = temp_root / f"{backup_id}.tar"
        tmp_encrypted = temp_root / artifact_name
        tmp_manifest = temp_root / manifest_name

        inventory: list[dict[str, object]] = []
        with tarfile.open(tar_path, mode="w", format=tarfile.PAX_FORMAT) as tar:
            _write_normalized_tar_member(tar, _TRUSTED_KEYS_ARCHIVE_PATH, trusted_bytes)
            inventory.append({
                "archive_path": _TRUSTED_KEYS_ARCHIVE_PATH,
                "kind": "trusted_keys",
                "original_filename": resolved_keyring.name,
                "size_bytes": len(trusted_bytes),
                "sha256": hashlib.sha256(trusted_bytes).hexdigest(),
            })
            for cp_name in sorted(checkpoint_blobs):
                cp_bytes = checkpoint_blobs[cp_name]
                archive_path = f"{_CHECKPOINT_ARCHIVE_PREFIX}{cp_name}"
                _write_normalized_tar_member(tar, archive_path, cp_bytes)
                inventory.append({
                    "archive_path": archive_path,
                    "kind": "checkpoint",
                    "original_filename": cp_name,
                    "size_bytes": len(cp_bytes),
                    "sha256": hashlib.sha256(cp_bytes).hexdigest(),
                })

        cipher_sha, plain_sha, cipher_size, plain_size = encrypt_file_authenticated(
            tar_path,
            tmp_encrypted,
            public_key=encryption_public_key,
            backup_id=backup_id,
            chunk_size=chunk_size,
            archive_format=LEDGER_BACKUP_FORMAT,
        )
        tar_path.unlink(missing_ok=True)

        pub_fingerprint = key_fingerprint(encryption_public_key)
        trusted_key_ids = sorted(trusted_keys.keys())
        min_seq = verified_records[0].sequence if verified_records else None
        max_seq = verified_records[-1].sequence if verified_records else None

        manifest: dict[str, object] = {
            "version": LEDGER_MANIFEST_VERSION,
            "backup_id": backup_id,
            "created_at_utc": now.isoformat().replace("+00:00", "Z"),
            "format": LEDGER_BACKUP_FORMAT,
            "encryption": {
                "algorithm": BACKUP_ENCRYPTION_ALGORITHM,
                "key_fingerprint": pub_fingerprint,
                "chunk_size": chunk_size,
            },
            "artifact_filename": artifact_name,
            "ciphertext_size_bytes": cipher_size,
            "ciphertext_sha256": cipher_sha,
            "plaintext_size_bytes": plain_size,
            "plaintext_sha256": plain_sha,
            "checkpoint_count": len(verified_records),
            "min_sequence": min_seq,
            "max_sequence": max_seq,
            "trusted_key_ids": trusted_key_ids,
            "files": inventory,
        }

        os.replace(tmp_encrypted, final_artifact)
        committed_artifact = True
        _atomic_write_json(tmp_manifest, final_manifest, manifest)
        committed_manifest = True

        return LedgerBackupResult(
            backup_id=backup_id,
            artifact_path=final_artifact,
            manifest_path=final_manifest,
            ciphertext_sha256=cipher_sha,
            plaintext_sha256=plain_sha,
            ciphertext_size_bytes=cipher_size,
            plaintext_size_bytes=plain_size,
            key_fingerprint=pub_fingerprint,
            checkpoint_count=len(verified_records),
            trusted_key_ids=tuple(trusted_key_ids),
        )
    except BaseException:
        if committed_artifact and not committed_manifest:
            final_artifact.unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def _validate_ledger_manifest(
    manifest: object, manifest_path: Path
) -> tuple[dict[str, object], Path, dict[str, dict[str, object]]]:
    if not isinstance(manifest, dict) or set(manifest) != _LEDGER_MANIFEST_KEYS:
        raise LedgerBackupError("Ledger backup manifest contains missing or unexpected fields")
    if not _is_strict_int(manifest["version"]) or manifest["version"] != LEDGER_MANIFEST_VERSION:
        raise LedgerBackupError("Unsupported ledger backup manifest version")
    if manifest["format"] != LEDGER_BACKUP_FORMAT:
        raise LedgerBackupError("Unsupported ledger backup format")

    backup_id = manifest["backup_id"]
    if not isinstance(backup_id, str) or not _BACKUP_ID_RE.fullmatch(backup_id):
        raise LedgerBackupError("Ledger backup manifest backup_id is invalid")
    if manifest_path.name != f"{backup_id}.manifest.json":
        raise LedgerBackupError("Ledger manifest filename does not match backup_id")

    created_at = manifest["created_at_utc"]
    if not isinstance(created_at, str) or not created_at.endswith("Z"):
        raise LedgerBackupError("Ledger manifest timestamp must be UTC")
    try:
        parsed_created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LedgerBackupError("Ledger manifest timestamp is invalid") from exc
    if parsed_created.tzinfo is None or parsed_created.utcoffset() != timezone.utc.utcoffset(parsed_created):
        raise LedgerBackupError("Ledger manifest timestamp must be timezone-aware UTC")

    artifact_name = manifest["artifact_filename"]
    if (
        not isinstance(artifact_name, str)
        or "/" in artifact_name
        or "\\" in artifact_name
        or artifact_name != f"{backup_id}.tar.enc"
    ):
        raise LedgerBackupError("Ledger manifest artifact_filename is invalid")

    encryption = manifest["encryption"]
    if not isinstance(encryption, dict) or set(encryption) != _ENCRYPTION_KEYS:
        raise LedgerBackupError("Ledger manifest encryption metadata is invalid")
    if (
        encryption["algorithm"] != BACKUP_ENCRYPTION_ALGORITHM
        or not isinstance(encryption["key_fingerprint"], str)
        or not _SHA256_HEX_RE.fullmatch(encryption["key_fingerprint"])
        or not _is_strict_int(encryption["chunk_size"])
        or encryption["chunk_size"] < 1024
    ):
        raise LedgerBackupError("Ledger manifest encryption metadata values are invalid")

    for size_key in ("ciphertext_size_bytes", "plaintext_size_bytes"):
        if not _is_strict_int(manifest[size_key]) or manifest[size_key] <= 0:
            raise LedgerBackupError(f"Ledger manifest {size_key} is invalid")
    for sha_key in ("ciphertext_sha256", "plaintext_sha256"):
        if not isinstance(manifest[sha_key], str) or not _SHA256_HEX_RE.fullmatch(manifest[sha_key]):
            raise LedgerBackupError(f"Ledger manifest {sha_key} is invalid")

    cp_count = manifest["checkpoint_count"]
    if not _is_strict_int(cp_count) or cp_count < 0:
        raise LedgerBackupError("Ledger manifest checkpoint_count is invalid")

    trusted_ids = manifest["trusted_key_ids"]
    if (
        not isinstance(trusted_ids, list)
        or not trusted_ids
        or any(not isinstance(kid, str) or not _SHA256_HEX_RE.fullmatch(kid) for kid in trusted_ids)
        or len(set(trusted_ids)) != len(trusted_ids)
    ):
        raise LedgerBackupError("Ledger manifest trusted_key_ids is invalid")

    files = manifest["files"]
    if not isinstance(files, list) or len(files) != cp_count + 1:
        raise LedgerBackupError("Ledger manifest file inventory count is inconsistent")

    inventory_by_path: dict[str, dict[str, object]] = {}
    seen_filenames: set[str] = set()
    has_trusted_keys = False
    checkpoint_seqs: list[int] = []

    for item in files:
        if not isinstance(item, dict) or set(item) != _FILE_INVENTORY_KEYS:
            raise LedgerBackupError("Ledger manifest file entry has invalid fields")
        arc_path = item["archive_path"]
        kind = item["kind"]
        orig_name = item["original_filename"]
        sz = item["size_bytes"]
        sha = item["sha256"]
        if (
            not isinstance(arc_path, str)
            or not isinstance(kind, str)
            or not isinstance(orig_name, str)
            or not _is_strict_int(sz)
            or sz <= 0
            or not isinstance(sha, str)
            or not _SHA256_HEX_RE.fullmatch(sha)
        ):
            raise LedgerBackupError("Ledger manifest file entry values are invalid")

        _validate_archive_member_name(arc_path)
        if arc_path in inventory_by_path:
            raise LedgerBackupError(f"Duplicate archive_path in manifest: {arc_path!r}")
        if "/" in orig_name or "\\" in orig_name or orig_name in seen_filenames:
            raise LedgerBackupError(f"Invalid or duplicate original_filename in manifest: {orig_name!r}")

        if kind == "trusted_keys":
            if arc_path != _TRUSTED_KEYS_ARCHIVE_PATH:
                raise LedgerBackupError("Trusted keys archive path mismatch in manifest")
            has_trusted_keys = True
        elif kind == "checkpoint":
            expected_name = arc_path[len(_CHECKPOINT_ARCHIVE_PREFIX):]
            if not arc_path.startswith(_CHECKPOINT_ARCHIVE_PREFIX) or orig_name != expected_name:
                raise LedgerBackupError("Checkpoint archive entry mismatch in manifest")
            checkpoint_seqs.append(int(_CHECKPOINT_NAME.fullmatch(orig_name).group(1)))  # type: ignore[union-attr]
        else:
            raise LedgerBackupError(f"Unsupported inventory kind in manifest: {kind!r}")

        inventory_by_path[arc_path] = item
        seen_filenames.add(orig_name)

    if not has_trusted_keys or len(checkpoint_seqs) != cp_count:
        raise LedgerBackupError("Ledger manifest inventory is incomplete")

    expected_min = min(checkpoint_seqs) if checkpoint_seqs else None
    expected_max = max(checkpoint_seqs) if checkpoint_seqs else None
    if manifest["min_sequence"] != expected_min or manifest["max_sequence"] != expected_max:
        raise LedgerBackupError("Ledger manifest sequence bounds do not match inventory")

    artifact_path = manifest_path.parent / artifact_name
    if artifact_path.is_symlink():
        raise LedgerBackupError("Encrypted ledger backup artifact must not be a symbolic link")
    if not artifact_path.is_file():
        raise LedgerBackupError("Encrypted ledger backup artifact is missing")

    return manifest, artifact_path, inventory_by_path


def _extract_and_verify_ledger_archive(
    *,
    manifest_path: Path,
    private_key: x25519.X25519PrivateKey | None = None,
) -> tuple[LedgerVerificationResult, bytes | None, dict[str, bytes] | None]:
    if manifest_path.is_symlink():
        raise LedgerBackupError("Ledger manifest path must not be a symbolic link")
    if not manifest_path.is_file():
        raise LedgerBackupError("Ledger manifest file was not found")

    try:
        raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LedgerBackupError("Ledger backup manifest is malformed") from exc

    manifest, artifact_path, inventory = _validate_ledger_manifest(raw_manifest, manifest_path)
    actual_cipher_sha, actual_cipher_size = _sha256_file(artifact_path)
    if actual_cipher_size != manifest["ciphertext_size_bytes"] or actual_cipher_sha != manifest["ciphertext_sha256"]:
        raise LedgerBackupError("Ledger ciphertext size or SHA-256 does not match manifest")

    trusted_key_ids = tuple(manifest["trusted_key_ids"])  # type: ignore[arg-type]
    if private_key is None:
        return (
            LedgerVerificationResult(
                backup_id=str(manifest["backup_id"]),
                ciphertext_sha256=actual_cipher_sha,
                plaintext_sha256=None,
                decrypted_verified=False,
                checkpoint_count=int(manifest["checkpoint_count"]),  # type: ignore[arg-type]
                min_sequence=manifest["min_sequence"],  # type: ignore[arg-type]
                max_sequence=manifest["max_sequence"],  # type: ignore[arg-type]
                trusted_key_ids=trusted_key_ids,
                file_count=len(inventory),
            ),
            None,
            None,
        )

    expected_fp = manifest["encryption"]["key_fingerprint"]  # type: ignore[index]
    if key_fingerprint(private_key.public_key()) != expected_fp:
        raise LedgerBackupError("Backup decryption key fingerprint does not match ledger manifest")

    temp_root = Path(tempfile.mkdtemp(prefix=".p072-ledger-verify-tmp-"))
    try:
        tar_path = temp_root / "decrypted.tar"
        try:
            plain_sha, plain_size, _magic = decrypt_file_authenticated(
                artifact_path,
                private_key=private_key,
                expected_backup_id=str(manifest["backup_id"]),
                destination_path=tar_path,
                expected_format=LEDGER_BACKUP_FORMAT,
            )
        except BackupVerificationError as exc:
            raise LedgerBackupError(str(exc)) from exc

        if plain_size != manifest["plaintext_size_bytes"] or plain_sha != manifest["plaintext_sha256"]:
            raise LedgerBackupError("Decrypted ledger archive size or SHA-256 does not match manifest")

        seen_members: dict[str, bytes] = {}
        try:
            with tarfile.open(tar_path, mode="r:") as tar:
                for member in tar.getmembers():
                    if (
                        not member.isfile()
                        or member.issym()
                        or member.islnk()
                        or member.isdir()
                        or member.isdev()
                        or member.isfifo()
                    ):
                        raise LedgerBackupError(f"Disallowed non-regular archive member: {member.name!r}")
                    _validate_archive_member_name(member.name)
                    if member.name in seen_members:
                        raise LedgerBackupError(f"Duplicate archive member: {member.name!r}")
                    if member.name not in inventory:
                        raise LedgerBackupError(f"Unexpected archive member not in manifest: {member.name!r}")
                    extracted = tar.extractfile(member)
                    if extracted is None:
                        raise LedgerBackupError(f"Could not extract archive member: {member.name!r}")
                    payload = extracted.read()
                    expected_entry = inventory[member.name]
                    if (
                        len(payload) != expected_entry["size_bytes"]
                        or hashlib.sha256(payload).hexdigest() != expected_entry["sha256"]
                    ):
                        raise LedgerBackupError(f"Archive member checksum/size mismatch: {member.name!r}")
                    seen_members[member.name] = payload
        except LedgerBackupError:
            raise
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise LedgerBackupError("Decrypted ledger tar archive is corrupted") from exc
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)

    missing_members = set(inventory) - set(seen_members)
    if missing_members:
        raise LedgerBackupError(f"Missing expected archive member(s): {', '.join(sorted(missing_members))}")

    trusted_bytes = seen_members[_TRUSTED_KEYS_ARCHIVE_PATH]
    trusted_keys = _parse_trusted_keyring_bytes(trusted_bytes)
    if sorted(trusted_keys.keys()) != sorted(trusted_key_ids):
        raise LedgerBackupError("Trusted keyring contents do not match manifest trusted_key_ids")

    checkpoint_blobs = {
        path[len(_CHECKPOINT_ARCHIVE_PREFIX):]: payload
        for path, payload in seen_members.items()
        if path.startswith(_CHECKPOINT_ARCHIVE_PREFIX)
    }
    verified_records = _verify_checkpoint_records(checkpoint_blobs, trusted_keys)
    if len(verified_records) != int(manifest["checkpoint_count"]):  # type: ignore[arg-type]
        raise LedgerBackupError("Verified checkpoint count does not match manifest")

    result = LedgerVerificationResult(
        backup_id=str(manifest["backup_id"]),
        ciphertext_sha256=actual_cipher_sha,
        plaintext_sha256=plain_sha,
        decrypted_verified=True,
        checkpoint_count=len(verified_records),
        min_sequence=manifest["min_sequence"],  # type: ignore[arg-type]
        max_sequence=manifest["max_sequence"],  # type: ignore[arg-type]
        trusted_key_ids=trusted_key_ids,
        file_count=len(seen_members),
    )
    return result, trusted_bytes, checkpoint_blobs


def verify_ledger_backup(
    manifest_path: Path,
    *,
    private_key: x25519.X25519PrivateKey | None = None,
) -> LedgerVerificationResult:
    """Verify an encrypted audit ledger backup manifest, ciphertext, archive members, signatures, and chain."""
    result, _trusted, _checkpoints = _extract_and_verify_ledger_archive(
        manifest_path=manifest_path,
        private_key=private_key,
    )
    return result


def _write_exclusive_bytes(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _commit_restored_directory(stage_dir: Path, restore_dir: Path) -> None:
    if restore_dir.is_symlink():
        raise LedgerBackupError("Restore directory must not be a symbolic link")
    if restore_dir.exists():
        raise LedgerBackupError("Refusing to overwrite existing restore directory or ledger")
    os.rename(stage_dir, restore_dir)


def restore_audit_ledger(
    *,
    manifest_path: Path,
    restore_dir: Path,
    private_key: x25519.X25519PrivateKey,
) -> LedgerRestoreResult:
    """Verify and atomically restore an encrypted checkpoint ledger + trusted keyring into a new directory."""
    if private_key is None:
        raise LedgerBackupError("X25519 private key is required to restore audit ledger backup")
    if restore_dir.is_symlink():
        raise LedgerBackupError("Restore directory must not be a symbolic link")
    if restore_dir.exists():
        raise LedgerBackupError("Refusing to overwrite existing restore directory or ledger")

    parent_dir = restore_dir.parent
    if parent_dir.is_symlink():
        raise LedgerBackupError("Restore parent directory must not be a symbolic link")
    parent_dir.mkdir(parents=True, exist_ok=True)

    verified, trusted_bytes, checkpoint_blobs = _extract_and_verify_ledger_archive(
        manifest_path=manifest_path,
        private_key=private_key,
    )
    assert trusted_bytes is not None and checkpoint_blobs is not None

    stage_dir = Path(tempfile.mkdtemp(prefix=".p072-ledger-restore-tmp-", dir=str(parent_dir)))
    try:
        staged_ledger_dir = stage_dir / "ledger"
        staged_ledger_dir.mkdir(mode=0o700, exist_ok=False)
        staged_trusted_path = stage_dir / _TRUSTED_KEYS_ARCHIVE_PATH
        _write_exclusive_bytes(staged_trusted_path, trusted_bytes)

        for cp_name in sorted(checkpoint_blobs):
            _write_exclusive_bytes(staged_ledger_dir / cp_name, checkpoint_blobs[cp_name])

        _commit_restored_directory(stage_dir, restore_dir)
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)

    restored_ledger_dir = restore_dir / "ledger"
    restored_trusted_path = restore_dir / _TRUSTED_KEYS_ARCHIVE_PATH
    restored_checkpoints = tuple(sorted(restored_ledger_dir.glob("checkpoint-*.json")))

    return LedgerRestoreResult(
        backup_id=verified.backup_id,
        restore_dir=restore_dir,
        ledger_dir=restored_ledger_dir,
        trusted_keys_path=restored_trusted_path,
        checkpoint_files=restored_checkpoints,
        checkpoint_count=verified.checkpoint_count,
        min_sequence=verified.min_sequence,
        max_sequence=verified.max_sequence,
        trusted_key_ids=verified.trusted_key_ids,
    )
