"""Ed25519-signed audit checkpoints mirrored in an external append-only ledger."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from ..storage.models import AuditChainState, AuditCheckpoint, AuditEvent, AuditEventArchive

_ZERO_DIGEST = "0" * 64
_CHECKPOINT_NAME = re.compile(r"checkpoint-(\d{20})\.json\Z")
_PROCESS_LEDGER_LOCKS: dict[str, threading.Lock] = {}
_PROCESS_LEDGER_LOCKS_GUARD = threading.Lock()


class AuditCheckpointError(RuntimeError):
    """Checkpoint signature, ledger, or database mirror is not trustworthy."""


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _key_id(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def _checkpoint_digest(payload: Mapping[str, object], signature: str) -> str:
    return hashlib.sha256(_canonical_json(
        {"payload": payload, "signature": signature}
    ).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class SignedAuditCheckpoint:
    sequence: int
    head_hash: str
    previous_checkpoint_digest: str
    key_id: str
    issued_at: str
    payload_json: str
    signature: str
    checkpoint_digest: str


@contextmanager
def _ledger_lock(directory: Path) -> Generator[None, None, None]:
    lock_path = directory / ".p072-checkpoints.lock"
    if lock_path.is_symlink():
        raise AuditCheckpointError("Checkpoint ledger lock must not be a symbolic link")
    lock_key = os.path.normcase(str(directory.resolve()))
    with _PROCESS_LEDGER_LOCKS_GUARD:
        process_lock = _PROCESS_LEDGER_LOCKS.get(lock_key)
        if process_lock is None:
            process_lock = threading.Lock()
            _PROCESS_LEDGER_LOCKS[lock_key] = process_lock
    with process_lock:
        try:
            with lock_path.open("a+b") as lock_file:
                lock_file.seek(0, os.SEEK_END)
                if lock_file.tell() == 0:
                    lock_file.write(b"\0")
                    lock_file.flush()
                lock_file.seek(0)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
                    try:
                        yield
                    finally:
                        lock_file.seek(0)
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                    try:
                        yield
                    finally:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        except OSError as exc:
            raise AuditCheckpointError("Checkpoint ledger lock is unavailable") from exc


class AuditCheckpointStore:
    """Signs checkpoints and reconciles the external ledger with its DB mirror."""

    def __init__(
        self,
        directory: Path,
        signing_key: Ed25519PrivateKey,
        trusted_keys: Mapping[str, Ed25519PublicKey],
    ) -> None:
        if directory.is_symlink():
            raise AuditCheckpointError("Checkpoint ledger path must not be a symbolic link")
        self.directory = directory.resolve(strict=True)
        if not self.directory.is_dir() or self.directory.is_symlink():
            raise AuditCheckpointError("Checkpoint ledger path must be an existing real directory")
        self._signing_key = signing_key
        self._trusted_keys = dict(trusted_keys)
        active_key_id = _key_id(signing_key.public_key())
        trusted_active = self._trusted_keys.get(active_key_id)
        if trusted_active is None or trusted_active != signing_key.public_key():
            raise AuditCheckpointError("Active checkpoint signing key is not trusted")
        self._active_key_id = active_key_id

    @classmethod
    def from_files(
        cls,
        directory: Path,
        private_key_file: Path,
        trusted_keys_file: Path,
        private_key_password: str,
    ) -> "AuditCheckpointStore":
        if not private_key_password:
            raise AuditCheckpointError("Checkpoint signing key unlock password is required")
        try:
            if os.name != "nt":
                key_mode = stat.S_IMODE(private_key_file.stat().st_mode)
                if key_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_IROTH):
                    raise AuditCheckpointError("Checkpoint signing private key permissions are too broad")
            private_bytes = private_key_file.read_bytes()
            private_key = serialization.load_pem_private_key(
                private_bytes, password=private_key_password.encode("utf-8"))
            if not isinstance(private_key, Ed25519PrivateKey):
                raise AuditCheckpointError("Checkpoint signing key must be Ed25519")
            document = json.loads(trusted_keys_file.read_text(encoding="utf-8"))
            if not isinstance(document, dict) or set(document) != {"keys"}:
                raise AuditCheckpointError("Trusted checkpoint key file has an invalid shape")
            entries = document["keys"]
            if not isinstance(entries, dict) or not entries:
                raise AuditCheckpointError("Trusted checkpoint key set must not be empty")
            trusted: dict[str, Ed25519PublicKey] = {}
            for key_id, encoded_key in entries.items():
                if not isinstance(key_id, str) or not isinstance(encoded_key, str):
                    raise AuditCheckpointError("Trusted checkpoint key entry is invalid")
                pem = base64.b64decode(encoded_key, validate=True)
                key = serialization.load_pem_public_key(pem)
                if not isinstance(key, Ed25519PublicKey) or _key_id(key) != key_id:
                    raise AuditCheckpointError("Trusted checkpoint key fingerprint is invalid")
                trusted[key_id] = key
            return cls(directory, private_key, trusted)
        except AuditCheckpointError:
            raise
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise AuditCheckpointError("Checkpoint signing configuration is invalid") from exc

    def _read_ledger(self) -> list[SignedAuditCheckpoint]:
        records: list[SignedAuditCheckpoint] = []
        previous_digest = _ZERO_DIGEST
        previous_sequence = 0
        try:
            paths = sorted(self.directory.iterdir(), key=lambda item: item.name)
            for path in paths:
                if path.name == ".p072-checkpoints.lock":
                    continue
                match = _CHECKPOINT_NAME.fullmatch(path.name)
                if match is None or path.is_symlink() or not path.is_file():
                    raise AuditCheckpointError("Checkpoint ledger contains an unexpected entry")
                encoded_record = path.read_text(encoding="utf-8")
                document = json.loads(encoded_record)
                if encoded_record != _canonical_json(document):
                    raise AuditCheckpointError("Checkpoint ledger record is not canonical")
                if not isinstance(document, dict) or set(document) != {"payload", "signature", "digest"}:
                    raise AuditCheckpointError("Checkpoint ledger record has an invalid shape")
                payload = document["payload"]
                signature = document["signature"]
                digest = document["digest"]
                if not isinstance(payload, dict) or set(payload) != {
                    "version", "sequence", "head_hash", "previous_checkpoint_digest",
                    "key_id", "issued_at",
                }:
                    raise AuditCheckpointError("Checkpoint payload has an invalid shape")
                sequence = payload["sequence"]
                if isinstance(sequence, bool) or not isinstance(sequence, int):
                    raise AuditCheckpointError("Checkpoint sequence is invalid")
                if sequence <= previous_sequence or sequence != int(match.group(1)):
                    raise AuditCheckpointError("Checkpoint sequence is replayed or out of order")
                if (
                    isinstance(payload["version"], bool)
                    or not isinstance(payload["version"], int)
                    or payload["version"] != 1
                    or payload["previous_checkpoint_digest"] != previous_digest
                ):
                    raise AuditCheckpointError("Checkpoint chain linkage is invalid")
                head_hash = payload["head_hash"]
                key_id = payload["key_id"]
                issued_at = payload["issued_at"]
                if not isinstance(head_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", head_hash):
                    raise AuditCheckpointError("Checkpoint head hash is invalid")
                if not isinstance(key_id, str) or not isinstance(issued_at, str):
                    raise AuditCheckpointError("Checkpoint metadata is invalid")
                issued = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
                if issued.tzinfo is None or issued.utcoffset() != timezone.utc.utcoffset(issued):
                    raise AuditCheckpointError("Checkpoint timestamp must be UTC")
                if not isinstance(signature, str) or not isinstance(digest, str):
                    raise AuditCheckpointError("Checkpoint signature or digest is invalid")
                public_key = self._trusted_keys.get(key_id)
                if public_key is None:
                    raise AuditCheckpointError("Checkpoint signing key is not trusted")
                signature_bytes = base64.b64decode(signature, validate=True)
                public_key.verify(signature_bytes, _canonical_json(payload).encode("ascii"))
                expected_digest = _checkpoint_digest(payload, signature)
                if digest != expected_digest:
                    raise AuditCheckpointError("Checkpoint digest does not match its signed record")
                payload_json = _canonical_json(payload)
                records.append(SignedAuditCheckpoint(
                    sequence=sequence,
                    head_hash=head_hash,
                    previous_checkpoint_digest=payload["previous_checkpoint_digest"],
                    key_id=key_id,
                    issued_at=issued_at,
                    payload_json=payload_json,
                    signature=signature,
                    checkpoint_digest=digest,
                ))
                previous_sequence = sequence
                previous_digest = digest
        except AuditCheckpointError:
            raise
        except Exception as exc:
            raise AuditCheckpointError("Checkpoint ledger could not be verified") from exc
        return records

    def verify_writable(self) -> None:
        """Verify the external ledger directory permits exclusive file creation and locking."""
        with _ledger_lock(self.directory):
            if os.name != "nt":
                dir_mode = stat.S_IMODE(self.directory.stat().st_mode)
                if dir_mode & stat.S_IWOTH:
                    raise AuditCheckpointError("Checkpoint ledger directory must not be world-writable")
            probe = self.directory / f".p072-write-probe-{os.getpid()}-{threading.get_ident()}"
            try:
                with probe.open("xb") as handle:
                    handle.write(b"0")
                    handle.flush()
            except OSError as exc:
                raise AuditCheckpointError("Checkpoint ledger directory is not writable") from exc
            finally:
                probe.unlink(missing_ok=True)

    def validate_external_ledger(self) -> list[SignedAuditCheckpoint]:
        with _ledger_lock(self.directory):
            return self._read_ledger()

    def verify_mirror(self, db: DBSession) -> list[SignedAuditCheckpoint]:
        with _ledger_lock(self.directory):
            records = self._read_ledger()
        rows = db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.sequence)).all()
        if len(rows) != len(records):
            raise AuditCheckpointError("External checkpoint ledger and database mirror differ")
        for row, record in zip(rows, records):
            if not self._row_matches_record(row, record):
                raise AuditCheckpointError("External checkpoint ledger and database mirror differ")
        return records

    @staticmethod
    def _row_matches_record(row: AuditCheckpoint, record: SignedAuditCheckpoint) -> bool:
        expected_issued_at = datetime.fromisoformat(
            record.issued_at.replace("Z", "+00:00")
        ).astimezone(timezone.utc)
        actual_issued_at = row.issued_at
        if actual_issued_at.tzinfo is None:
            actual_issued_at = actual_issued_at.replace(tzinfo=timezone.utc)
        else:
            actual_issued_at = actual_issued_at.astimezone(timezone.utc)
        return (
            row.sequence == record.sequence
            and row.head_hash == record.head_hash
            and row.previous_checkpoint_digest == record.previous_checkpoint_digest
            and row.key_id == record.key_id
            and actual_issued_at == expected_issued_at
            and row.payload_json == record.payload_json
            and row.signature == record.signature
            and row.checkpoint_digest == record.checkpoint_digest
        )

    def reconcile_external_suffix(self, db: DBSession) -> list[SignedAuditCheckpoint]:
        with _ledger_lock(self.directory):
            records = self._read_ledger()
        rows = db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.sequence)).all()
        if len(rows) > len(records):
            raise AuditCheckpointError("Database contains checkpoints missing from the external ledger")
        for row, record in zip(rows, records):
            if not self._row_matches_record(row, record):
                raise AuditCheckpointError("External checkpoint ledger and database mirror differ")
        for record in records[len(rows):]:
            event_hash = self._event_hash_at(db, record.sequence)
            if event_hash != record.head_hash:
                raise AuditCheckpointError("Unmirrored checkpoint has no matching retained audit event")
            issued_at = datetime.fromisoformat(record.issued_at.replace("Z", "+00:00"))
            db.add(AuditCheckpoint(
                sequence=record.sequence,
                head_hash=record.head_hash,
                previous_checkpoint_digest=record.previous_checkpoint_digest,
                key_id=record.key_id,
                issued_at=issued_at,
                payload_json=record.payload_json,
                signature=record.signature,
                checkpoint_digest=record.checkpoint_digest,
            ))
        db.flush()
        return records

    @staticmethod
    def _event_hash_at(db: DBSession, sequence: int) -> str | None:
        live = db.scalar(select(AuditEvent.event_hash).where(AuditEvent.sequence == sequence))
        archived = db.scalar(
            select(AuditEventArchive.event_hash).where(AuditEventArchive.sequence == sequence)
        )
        if live is not None and archived is not None:
            raise AuditCheckpointError("Audit sequence appears in both live and archived storage")
        return live if live is not None else archived

    def create_checkpoint(
        self,
        db: DBSession,
        *,
        sequence: int,
        head_hash: str,
        issued_at: datetime | None = None,
    ) -> SignedAuditCheckpoint:
        if sequence < 1 or not re.fullmatch(r"[0-9a-f]{64}", head_hash):
            raise AuditCheckpointError("Checkpoint boundary is invalid")
        current_sequence = db.execute(
            select(AuditChainState.next_sequence)
            .where(AuditChainState.id == 1)
            .with_for_update()
        ).scalar_one_or_none()
        if current_sequence is None or sequence >= current_sequence:
            raise AuditCheckpointError("Checkpoint boundary is ahead of the persisted audit head")
        event_hash = self._event_hash_at(db, sequence)
        if event_hash != head_hash:
            raise AuditCheckpointError("Checkpoint boundary does not match an audit event")
        with _ledger_lock(self.directory):
            records = self._read_ledger()
            existing = next((record for record in records if record.sequence == sequence), None)
            if existing is not None:
                if existing.head_hash != head_hash:
                    raise AuditCheckpointError("Checkpoint sequence conflicts with prior history")
                rows = db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.sequence)).all()
                if len(rows) != len(records):
                    raise AuditCheckpointError("External checkpoint requires mirror reconciliation")
                for row, record in zip(rows, records):
                    if not self._row_matches_record(row, record):
                        raise AuditCheckpointError("External checkpoint ledger and database mirror differ")
                return existing
            if records and sequence < records[-1].sequence:
                raise AuditCheckpointError("Checkpoint sequence would replay prior history")
            previous_digest = records[-1].checkpoint_digest if records else _ZERO_DIGEST
            issued = issued_at or datetime.now(timezone.utc)
            if issued.tzinfo is None or issued.utcoffset() != timezone.utc.utcoffset(issued):
                raise AuditCheckpointError("Checkpoint timestamp must be timezone-aware UTC")
            issued_text = issued.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            payload = {
                "version": 1,
                "sequence": sequence,
                "head_hash": head_hash,
                "previous_checkpoint_digest": previous_digest,
                "key_id": self._active_key_id,
                "issued_at": issued_text,
            }
            signature = base64.b64encode(
                self._signing_key.sign(_canonical_json(payload).encode("ascii"))
            ).decode("ascii")
            digest = _checkpoint_digest(payload, signature)
            document = _canonical_json({"payload": payload, "signature": signature, "digest": digest})
            path = self.directory / f"checkpoint-{sequence:020d}.json"
            try:
                with path.open("xb") as target:
                    target.write(document.encode("ascii"))
                    target.flush()
                    os.fsync(target.fileno())
                if os.name != "nt":
                    directory_fd = os.open(self.directory, os.O_RDONLY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
            except FileExistsError as exc:
                raise AuditCheckpointError("Checkpoint ledger sequence already exists") from exc
            except OSError as exc:
                raise AuditCheckpointError("Checkpoint ledger write failed") from exc
        record = SignedAuditCheckpoint(
            sequence=sequence,
            head_hash=head_hash,
            previous_checkpoint_digest=previous_digest,
            key_id=self._active_key_id,
            issued_at=issued_text,
            payload_json=_canonical_json(payload),
            signature=signature,
            checkpoint_digest=digest,
        )
        db.add(AuditCheckpoint(
            sequence=record.sequence,
            head_hash=record.head_hash,
            previous_checkpoint_digest=record.previous_checkpoint_digest,
            key_id=record.key_id,
            issued_at=datetime.fromisoformat(record.issued_at.replace("Z", "+00:00")),
            payload_json=record.payload_json,
            signature=record.signature,
            checkpoint_digest=record.checkpoint_digest,
        ))
        db.flush()
        return record
