"""Provider-neutral coordinated backup orchestration, storage abstraction, and DR verification."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Protocol, Sequence
import uuid

from cryptography.hazmat.primitives.asymmetric import x25519

from ..audit.checkpoints import AuditCheckpointStore
from ..audit.ledger_backup import (
    LedgerBackupError,
    LedgerBackupResult,
    LedgerRestoreResult,
    LedgerVerificationResult,
    backup_audit_ledger,
    restore_audit_ledger,
    verify_ledger_backup,
)
from .backup import (
    DEFAULT_CHUNK_SIZE,
    BackupError,
    BackupResult,
    BackupRestoreError,
    BackupVerificationError,
    RestoreResult,
    VerificationResult,
    _atomic_write_json,
    _is_strict_int,
    backup_postgresql,
    key_fingerprint,
    restore_postgresql,
    verify_backup,
)

COORDINATION_MANIFEST_VERSION = 1
COORDINATION_FORMAT = "p072_coordinated_backup_v1"
_COORDINATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,80}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_COORDINATION_MANIFEST_KEYS = frozenset({
    "version",
    "coordination_id",
    "created_at_utc",
    "format",
    "attempt_count",
    "postgres",
    "ledger",
    "pair_digest_sha256",
})
_COORD_PG_KEYS = frozenset({
    "backup_id",
    "manifest_filename",
    "artifact_filename",
    "manifest_sha256",
    "ciphertext_sha256",
    "plaintext_sha256",
    "ciphertext_size_bytes",
    "plaintext_size_bytes",
    "key_fingerprint",
    "database",
})
_COORD_LEDGER_KEYS = frozenset({
    "backup_id",
    "manifest_filename",
    "artifact_filename",
    "manifest_sha256",
    "ciphertext_sha256",
    "plaintext_sha256",
    "ciphertext_size_bytes",
    "plaintext_size_bytes",
    "key_fingerprint",
    "checkpoint_count",
    "min_sequence",
    "max_sequence",
    "trusted_key_ids",
})


class CoordinatedBackupError(BackupError):
    """Raised when coordinated backup, verification, staging, or recovery fails."""


@dataclass(frozen=True)
class CoordinatedAttemptStatus:
    coordination_id: str
    attempts_made: int
    postgres_succeeded: bool
    postgres_backup_id: str | None
    postgres_manifest_path: Path | None
    postgres_error: str | None
    ledger_succeeded: bool
    ledger_backup_id: str | None
    ledger_manifest_path: Path | None
    ledger_error: str | None
    overall_verified: bool


class CoordinatedPartialFailureError(CoordinatedBackupError):
    """Raised on partial or failed coordinated backup while preserving structured status."""

    def __init__(self, message: str, status: CoordinatedAttemptStatus) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class RemoteBackupObject:
    remote_key: str
    size_bytes: int
    sha256: str
    immutable: bool
    stored_at_utc: str


class BackupStagingStore(Protocol):
    """Interface for custody-isolated encrypted local backup staging."""

    def postgres_dir(self) -> Path: ...
    def ledger_dir(self) -> Path: ...
    def coordination_dir(self) -> Path: ...


class OffHostBackupTarget(Protocol):
    """Provider-neutral interface for off-host encrypted artifact and WORM ledger replication."""

    def upload_artifact(
        self,
        local_path: Path,
        remote_key: str,
        *,
        expected_sha256: str,
        immutable: bool = False,
    ) -> RemoteBackupObject: ...

    def download_artifact(
        self,
        remote_key: str,
        destination_path: Path,
        *,
        expected_sha256: str,
    ) -> Path: ...

    def list_objects(self, prefix: str = "") -> list[RemoteBackupObject]: ...
    def get_metadata(self, remote_key: str) -> RemoteBackupObject: ...


class LocalEncryptedStagingStore:
    """Isolated local staging layout keeping DB backups, ledger backups, and manifests separated."""

    def __init__(self, root_dir: Path) -> None:
        if root_dir.is_symlink():
            raise CoordinatedBackupError("Staging root directory must not be a symbolic link")
        self.root_dir = root_dir.resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        if self.root_dir.is_symlink():
            raise CoordinatedBackupError("Resolved staging root directory must not be a symbolic link")
        for sub in ("postgres", "ledger", "coordination"):
            sub_dir = self.root_dir / sub
            if sub_dir.is_symlink():
                raise CoordinatedBackupError(f"Staging subdirectory must not be a symbolic link: {sub}")
            sub_dir.mkdir(parents=True, exist_ok=True)

    def postgres_dir(self) -> Path:
        return self.root_dir / "postgres"

    def ledger_dir(self) -> Path:
        return self.root_dir / "ledger"

    def coordination_dir(self) -> Path:
        return self.root_dir / "coordination"


def _validate_remote_key(remote_key: str) -> str:
    if (
        not remote_key
        or "\x00" in remote_key
        or "\\" in remote_key
        or remote_key.startswith("/")
        or ":" in remote_key
    ):
        raise CoordinatedBackupError(f"Unsafe off-host object key: {remote_key!r}")
    parts = remote_key.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CoordinatedBackupError(f"Invalid path segment in off-host object key: {remote_key!r}")
    return remote_key


def _file_sha256_and_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


class LocalSimulatedOffHostStore:
    """Local custody-separated off-host & WORM test implementation (no network/cloud calls)."""

    def __init__(self, root_dir: Path, *, worm_ledger_dir: Path | None = None) -> None:
        if root_dir.is_symlink():
            raise CoordinatedBackupError("Off-host simulation directory must not be a symbolic link")
        self.root_dir = root_dir.resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        worm = worm_ledger_dir if worm_ledger_dir is not None else (self.root_dir / "_worm_ledger")
        if worm.is_symlink():
            raise CoordinatedBackupError("Simulated WORM directory must not be a symbolic link")
        self.worm_ledger_dir = worm.resolve()
        self.worm_ledger_dir.mkdir(parents=True, exist_ok=True)
        self._meta_dir = self.root_dir / "_metadata"
        self._meta_dir.mkdir(parents=True, exist_ok=True)

    def _target_for(self, key: str, *, immutable: bool) -> Path:
        base = self.worm_ledger_dir if immutable else self.root_dir
        target = (base / key).resolve()
        if not target.is_relative_to(base):
            raise CoordinatedBackupError("Off-host object path escapes target root")
        return target

    def _meta_path_for(self, key: str) -> Path:
        digest_key = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self._meta_dir / f"{digest_key}.meta.json"

    def upload_artifact(
        self,
        local_path: Path,
        remote_key: str,
        *,
        expected_sha256: str,
        immutable: bool = False,
    ) -> RemoteBackupObject:
        clean_key = _validate_remote_key(remote_key)
        if local_path.is_symlink() or not local_path.is_file():
            raise CoordinatedBackupError("Local upload artifact must be an existing regular file")
        actual_sha, actual_size = _file_sha256_and_size(local_path)
        if not hmac.compare_digest(actual_sha, expected_sha256):
            raise CoordinatedBackupError(f"Upload SHA-256 mismatch for {clean_key!r}")

        target = self._target_for(clean_key, immutable=immutable)
        if immutable and target.exists():
            raise CoordinatedBackupError(f"Refusing WORM overwrite for immutable object {clean_key!r}")
        if target.exists():
            meta_existing = self._read_meta(clean_key)
            if meta_existing is not None and meta_existing.immutable:
                raise CoordinatedBackupError(f"Refusing overwrite of immutable object {clean_key!r}")

        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".p072-offhost-up-", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as dst, local_path.open("rb") as src:
                shutil.copyfileobj(src, dst, length=65536)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp_path, target)
        finally:
            tmp_path.unlink(missing_ok=True)

        now_str = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        obj = RemoteBackupObject(
            remote_key=clean_key,
            size_bytes=actual_size,
            sha256=actual_sha,
            immutable=immutable,
            stored_at_utc=now_str,
        )
        meta_tmp_fd, meta_tmp_name = tempfile.mkstemp(prefix=".p072-meta-", dir=str(self._meta_dir))
        os.close(meta_tmp_fd)
        _atomic_write_json(
            Path(meta_tmp_name),
            self._meta_path_for(clean_key),
            {
                "remote_key": obj.remote_key,
                "size_bytes": obj.size_bytes,
                "sha256": obj.sha256,
                "immutable": obj.immutable,
                "stored_at_utc": obj.stored_at_utc,
            },
        )
        return obj

    def _read_meta(self, remote_key: str) -> RemoteBackupObject | None:
        meta_path = self._meta_path_for(remote_key)
        if not meta_path.is_file():
            return None
        doc = json.loads(meta_path.read_text(encoding="utf-8"))
        return RemoteBackupObject(
            remote_key=str(doc["remote_key"]),
            size_bytes=int(doc["size_bytes"]),
            sha256=str(doc["sha256"]),
            immutable=bool(doc["immutable"]),
            stored_at_utc=str(doc["stored_at_utc"]),
        )

    def get_metadata(self, remote_key: str) -> RemoteBackupObject:
        clean_key = _validate_remote_key(remote_key)
        meta = self._read_meta(clean_key)
        if meta is None:
            raise CoordinatedBackupError(f"Off-host object metadata not found: {clean_key!r}")
        return meta

    def list_objects(self, prefix: str = "") -> list[RemoteBackupObject]:
        results: list[RemoteBackupObject] = []
        for meta_file in sorted(self._meta_dir.glob("*.meta.json")):
            doc = json.loads(meta_file.read_text(encoding="utf-8"))
            key = str(doc["remote_key"])
            if not key.startswith(prefix):
                continue
            results.append(RemoteBackupObject(
                remote_key=key,
                size_bytes=int(doc["size_bytes"]),
                sha256=str(doc["sha256"]),
                immutable=bool(doc["immutable"]),
                stored_at_utc=str(doc["stored_at_utc"]),
            ))
        results.sort(key=lambda item: item.remote_key)
        return results

    def download_artifact(
        self,
        remote_key: str,
        destination_path: Path,
        *,
        expected_sha256: str,
    ) -> Path:
        clean_key = _validate_remote_key(remote_key)
        meta = self.get_metadata(clean_key)
        source_path = self._target_for(clean_key, immutable=meta.immutable)
        if source_path.is_symlink() or not source_path.is_file():
            raise CoordinatedBackupError(f"Off-host object payload missing: {clean_key!r}")
        if destination_path.is_symlink() or destination_path.exists():
            raise CoordinatedBackupError("Refusing to overwrite existing download destination")

        actual_sha, actual_size = _file_sha256_and_size(source_path)
        if actual_size != meta.size_bytes or not hmac.compare_digest(actual_sha, expected_sha256):
            raise CoordinatedBackupError(f"Off-host download checksum mismatch for {clean_key!r}")

        destination_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".p072-offhost-dl-", dir=str(destination_path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as dst, source_path.open("rb") as src:
                shutil.copyfileobj(src, dst, length=65536)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp_path, destination_path)
        finally:
            tmp_path.unlink(missing_ok=True)
        return destination_path


@dataclass(frozen=True)
class CoordinatedBackupResult:
    coordination_id: str
    coordination_manifest_path: Path
    postgres_backup_id: str
    postgres_manifest_path: Path
    postgres_artifact_path: Path
    ledger_backup_id: str
    ledger_manifest_path: Path
    ledger_artifact_path: Path
    pair_digest_sha256: str
    attempt_count: int
    overall_verified: bool
    uploaded_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class CoordinatedVerificationResult:
    coordination_id: str
    created_at_utc: str
    overall_verified: bool
    decrypted_verified: bool
    postgres_backup_id: str
    ledger_backup_id: str
    pair_digest_sha256: str
    postgres_result: VerificationResult
    ledger_result: LedgerVerificationResult


@dataclass(frozen=True)
class CoordinatedRecoveryResult:
    coordination_id: str
    postgres_backup_id: str
    ledger_backup_id: str
    ledger_restore: LedgerRestoreResult
    database_restore: RestoreResult
    coordination_verified: bool
    alembic_checked: bool
    audit_chain_verified: bool | None


@dataclass(frozen=True)
class BackupInventoryEntry:
    coordination_id: str
    created_at_utc: str
    coordination_manifest_path: Path
    postgres_backup_id: str
    ledger_backup_id: str
    verified: bool
    error: str | None = None


@dataclass(frozen=True)
class RetentionPolicy:
    daily_keep_days: int = 30
    ledger_keep_days: int = 365
    min_keep_sets: int = 1


@dataclass(frozen=True)
class RetentionDecision:
    coordination_id: str
    action: str  # "retain" | "eligible_for_archive_expiry" | "hold_unverified"
    reason: str
    ledger_retained: bool


@dataclass(frozen=True)
class RetentionEvaluationResult:
    evaluated_at_utc: str
    decisions: tuple[RetentionDecision, ...]


@dataclass(frozen=True)
class IntegrityReport:
    generated_at_utc: str
    total_coordinated_manifests: int
    verified_count: int
    failed_count: int
    entries: tuple[BackupInventoryEntry, ...]
    retention: RetentionEvaluationResult | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "generated_at_utc": self.generated_at_utc,
            "total_coordinated_manifests": self.total_coordinated_manifests,
            "verified_count": self.verified_count,
            "failed_count": self.failed_count,
            "entries": [
                {
                    "coordination_id": item.coordination_id,
                    "created_at_utc": item.created_at_utc,
                    "coordination_manifest_path": str(item.coordination_manifest_path),
                    "postgres_backup_id": item.postgres_backup_id,
                    "ledger_backup_id": item.ledger_backup_id,
                    "verified": item.verified,
                    "error": item.error,
                }
                for item in self.entries
            ],
            "retention": (
                {
                    "evaluated_at_utc": self.retention.evaluated_at_utc,
                    "decisions": [
                        {
                            "coordination_id": d.coordination_id,
                            "action": d.action,
                            "reason": d.reason,
                            "ledger_retained": d.ledger_retained,
                        }
                        for d in self.retention.decisions
                    ],
                }
                if self.retention is not None
                else None
            ),
        }


def _compute_pair_digest(
    *,
    coordination_id: str,
    postgres_backup_id: str,
    postgres_ciphertext_sha256: str,
    ledger_backup_id: str,
    ledger_ciphertext_sha256: str,
) -> str:
    canonical = json.dumps(
        {
            "coordination_id": coordination_id,
            "ledger_backup_id": ledger_backup_id,
            "ledger_ciphertext_sha256": ledger_ciphertext_sha256,
            "postgres_backup_id": postgres_backup_id,
            "postgres_ciphertext_sha256": postgres_ciphertext_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def _cleanup_paths(paths: Sequence[Path]) -> None:
    for path in paths:
        try:
            if path.is_file() or path.is_symlink():
                path.unlink(missing_ok=True)
        except OSError:
            pass


def run_coordinated_backup(
    *,
    database_url: str,
    ledger_dir: Path,
    trusted_keys_file: Path,
    staging_store: BackupStagingStore,
    postgres_encryption_public_key: x25519.X25519PublicKey,
    ledger_encryption_public_key: x25519.X25519PublicKey,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    pg_dump_path: Path | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_attempts: int = 1,
    reuse_verified_postgres_manifest: Path | None = None,
    postgres_private_key: x25519.X25519PrivateKey | None = None,
    ledger_private_key: x25519.X25519PrivateKey | None = None,
    offhost_target: OffHostBackupTarget | None = None,
) -> CoordinatedBackupResult:
    """Create and independently verify a coordinated PostgreSQL + audit ledger backup pair."""
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")

    pg_fp = key_fingerprint(postgres_encryption_public_key)
    ledger_fp = key_fingerprint(ledger_encryption_public_key)
    if hmac.compare_digest(pg_fp, ledger_fp):
        raise CoordinatedBackupError(
            "PostgreSQL and audit ledger backups must use independent encryption keys"
        )

    pg_out_dir = staging_store.postgres_dir()
    ledger_out_dir = staging_store.ledger_dir()
    coord_out_dir = staging_store.coordination_dir()

    now = datetime.now(timezone.utc)
    coordination_id = f"coord-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    coord_manifest_path = coord_out_dir / f"{coordination_id}.coord.json"

    pg_result: BackupResult | None = None
    pg_manifest_path: Path | None = None
    pg_artifact_path: Path | None = None
    pg_manifest_doc: dict[str, object] | None = None

    if reuse_verified_postgres_manifest is not None:
        reused_ver = verify_backup(reuse_verified_postgres_manifest, private_key=postgres_private_key)
        pg_manifest_path = reuse_verified_postgres_manifest.resolve()
        pg_manifest_doc = json.loads(pg_manifest_path.read_text(encoding="utf-8"))
        pg_artifact_path = pg_manifest_path.parent / str(pg_manifest_doc["artifact_filename"])
        pg_result = BackupResult(
            backup_id=reused_ver.backup_id,
            artifact_path=pg_artifact_path,
            manifest_path=pg_manifest_path,
            ciphertext_sha256=reused_ver.ciphertext_sha256,
            plaintext_sha256=str(pg_manifest_doc["plaintext_sha256"]),
            ciphertext_size_bytes=int(pg_manifest_doc["ciphertext_size_bytes"]),
            plaintext_size_bytes=int(pg_manifest_doc["plaintext_size_bytes"]),
            key_fingerprint=str(pg_manifest_doc["encryption"]["key_fingerprint"]),
        )

    created_on_run: list[Path] = []
    ledger_result: LedgerBackupResult | None = None
    last_pg_err: str | None = None
    last_ledger_err: str | None = None
    attempts_made = 0

    try:
        for attempt in range(1, max_attempts + 1):
            attempts_made = attempt
            if pg_result is None:
                try:
                    pg_kwargs: dict[str, object] = {
                        "database_url": database_url,
                        "output_dir": pg_out_dir,
                        "encryption_public_key": postgres_encryption_public_key,
                        "target_mode": target_mode,
                        "pg_dump_path": pg_dump_path,
                        "chunk_size": chunk_size,
                    }
                    if container_host is not None:
                        pg_kwargs["container_host"] = container_host
                    if container_port is not None:
                        pg_kwargs["container_port"] = container_port
                    if ssl_mode is not None:
                        pg_kwargs["ssl_mode"] = ssl_mode
                    if ssl_root_cert_file is not None:
                        pg_kwargs["ssl_root_cert_file"] = ssl_root_cert_file
                    pg_result = backup_postgresql(**pg_kwargs)
                    pg_manifest_path = pg_result.manifest_path
                    pg_artifact_path = pg_result.artifact_path
                    created_on_run.extend([pg_result.manifest_path, pg_result.artifact_path])
                    last_pg_err = None
                except BackupError as exc:
                    last_pg_err = str(exc)
                    if attempt < max_attempts:
                        continue
                    status = CoordinatedAttemptStatus(
                        coordination_id=coordination_id,
                        attempts_made=attempts_made,
                        postgres_succeeded=False,
                        postgres_backup_id=None,
                        postgres_manifest_path=None,
                        postgres_error=last_pg_err,
                        ledger_succeeded=False,
                        ledger_backup_id=None,
                        ledger_manifest_path=None,
                        ledger_error="not started because PostgreSQL backup failed",
                        overall_verified=False,
                    )
                    raise CoordinatedPartialFailureError(
                        f"Coordinated backup failed at PostgreSQL stage: {last_pg_err}", status
                    ) from exc

            try:
                ledger_result = backup_audit_ledger(
                    ledger_dir=ledger_dir,
                    trusted_keys_file=trusted_keys_file,
                    output_dir=ledger_out_dir,
                    encryption_public_key=ledger_encryption_public_key,
                    chunk_size=chunk_size,
                )
                created_on_run.extend([ledger_result.manifest_path, ledger_result.artifact_path])
                last_ledger_err = None
                break
            except BackupError as exc:
                last_ledger_err = str(exc)
                if attempt < max_attempts:
                    continue
                status = CoordinatedAttemptStatus(
                    coordination_id=coordination_id,
                    attempts_made=attempts_made,
                    postgres_succeeded=True,
                    postgres_backup_id=pg_result.backup_id,
                    postgres_manifest_path=pg_manifest_path,
                    postgres_error=None,
                    ledger_succeeded=False,
                    ledger_backup_id=None,
                    ledger_manifest_path=None,
                    ledger_error=last_ledger_err,
                    overall_verified=False,
                )
                raise CoordinatedPartialFailureError(
                    f"Coordinated backup failed at audit ledger stage after PostgreSQL succeeded: {last_ledger_err}",
                    status,
                ) from exc

        assert pg_result is not None and ledger_result is not None
        assert pg_manifest_path is not None and pg_artifact_path is not None

        if pg_manifest_doc is None:
            pg_manifest_doc = json.loads(pg_manifest_path.read_text(encoding="utf-8"))
        ledger_manifest_doc = json.loads(ledger_result.manifest_path.read_text(encoding="utf-8"))

        pg_manifest_sha, _ = _file_sha256_and_size(pg_manifest_path)
        ledger_manifest_sha, _ = _file_sha256_and_size(ledger_result.manifest_path)
        pair_digest = _compute_pair_digest(
            coordination_id=coordination_id,
            postgres_backup_id=pg_result.backup_id,
            postgres_ciphertext_sha256=pg_result.ciphertext_sha256,
            ledger_backup_id=ledger_result.backup_id,
            ledger_ciphertext_sha256=ledger_result.ciphertext_sha256,
        )

        coord_payload: dict[str, object] = {
            "version": COORDINATION_MANIFEST_VERSION,
            "coordination_id": coordination_id,
            "created_at_utc": now.isoformat().replace("+00:00", "Z"),
            "format": COORDINATION_FORMAT,
            "attempt_count": attempts_made,
            "postgres": {
                "backup_id": pg_result.backup_id,
                "manifest_filename": pg_manifest_path.name,
                "artifact_filename": pg_artifact_path.name,
                "manifest_sha256": pg_manifest_sha,
                "ciphertext_sha256": pg_result.ciphertext_sha256,
                "plaintext_sha256": pg_result.plaintext_sha256,
                "ciphertext_size_bytes": pg_result.ciphertext_size_bytes,
                "plaintext_size_bytes": pg_result.plaintext_size_bytes,
                "key_fingerprint": pg_result.key_fingerprint,
                "database": pg_manifest_doc["database"],
            },
            "ledger": {
                "backup_id": ledger_result.backup_id,
                "manifest_filename": ledger_result.manifest_path.name,
                "artifact_filename": ledger_result.artifact_path.name,
                "manifest_sha256": ledger_manifest_sha,
                "ciphertext_sha256": ledger_result.ciphertext_sha256,
                "plaintext_sha256": ledger_result.plaintext_sha256,
                "ciphertext_size_bytes": ledger_result.ciphertext_size_bytes,
                "plaintext_size_bytes": ledger_result.plaintext_size_bytes,
                "key_fingerprint": ledger_result.key_fingerprint,
                "checkpoint_count": ledger_result.checkpoint_count,
                "min_sequence": ledger_manifest_doc["min_sequence"],
                "max_sequence": ledger_manifest_doc["max_sequence"],
                "trusted_key_ids": list(ledger_result.trusted_key_ids),
            },
            "pair_digest_sha256": pair_digest,
        }

        temp_dir = Path(tempfile.mkdtemp(prefix=".p072-coord-tmp-", dir=str(coord_out_dir)))
        try:
            _atomic_write_json(temp_dir / coord_manifest_path.name, coord_manifest_path, coord_payload)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        created_on_run.append(coord_manifest_path)

        verification = verify_coordinated_backup(
            coordination_manifest_path=coord_manifest_path,
            postgres_dir=pg_out_dir,
            ledger_dir=ledger_out_dir,
            postgres_private_key=postgres_private_key,
            ledger_private_key=ledger_private_key,
        )
        if not verification.overall_verified:
            raise CoordinatedBackupError("Coordinated post-backup verification failed")

        uploaded_keys: list[str] = []
        if offhost_target is not None:
            uploads = [
                (pg_artifact_path, f"postgres/{pg_artifact_path.name}", pg_result.ciphertext_sha256, False),
                (pg_manifest_path, f"postgres/{pg_manifest_path.name}", pg_manifest_sha, False),
                (ledger_result.artifact_path, f"ledger/{ledger_result.artifact_path.name}", ledger_result.ciphertext_sha256, True),
                (ledger_result.manifest_path, f"ledger/{ledger_result.manifest_path.name}", ledger_manifest_sha, True),
                (
                    coord_manifest_path,
                    f"coordination/{coord_manifest_path.name}",
                    _file_sha256_and_size(coord_manifest_path)[0],
                    False,
                ),
            ]
            for local_f, r_key, r_sha, is_worm in uploads:
                uploaded = offhost_target.upload_artifact(local_f, r_key, expected_sha256=r_sha, immutable=is_worm)
                uploaded_keys.append(uploaded.remote_key)

        return CoordinatedBackupResult(
            coordination_id=coordination_id,
            coordination_manifest_path=coord_manifest_path,
            postgres_backup_id=pg_result.backup_id,
            postgres_manifest_path=pg_manifest_path,
            postgres_artifact_path=pg_artifact_path,
            ledger_backup_id=ledger_result.backup_id,
            ledger_manifest_path=ledger_result.manifest_path,
            ledger_artifact_path=ledger_result.artifact_path,
            pair_digest_sha256=pair_digest,
            attempt_count=attempts_made,
            overall_verified=True,
            uploaded_keys=tuple(uploaded_keys),
        )
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt):
            _cleanup_paths(created_on_run)
        raise


def verify_coordinated_backup(
    *,
    coordination_manifest_path: Path,
    postgres_dir: Path,
    ledger_dir: Path,
    postgres_private_key: x25519.X25519PrivateKey | None = None,
    ledger_private_key: x25519.X25519PrivateKey | None = None,
) -> CoordinatedVerificationResult:
    """Independently verify coordination manifest, PostgreSQL pair, and ledger backup pair."""
    if coordination_manifest_path.is_symlink():
        raise CoordinatedBackupError("Coordination manifest must not be a symbolic link")
    if not coordination_manifest_path.is_file():
        raise CoordinatedBackupError("Coordination manifest file was not found")

    try:
        doc = json.loads(coordination_manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CoordinatedBackupError("Coordination manifest could not be parsed") from exc

    if not isinstance(doc, dict) or set(doc) != _COORDINATION_MANIFEST_KEYS:
        raise CoordinatedBackupError("Coordination manifest contains missing or unexpected fields")
    if not _is_strict_int(doc["version"]) or doc["version"] != COORDINATION_MANIFEST_VERSION:
        raise CoordinatedBackupError("Unsupported coordination manifest version")
    if doc["format"] != COORDINATION_FORMAT:
        raise CoordinatedBackupError("Unsupported coordination manifest format")

    coord_id = doc["coordination_id"]
    if not isinstance(coord_id, str) or not _COORDINATION_ID_RE.fullmatch(coord_id):
        raise CoordinatedBackupError("Coordination manifest coordination_id is invalid")
    if coordination_manifest_path.name != f"{coord_id}.coord.json":
        raise CoordinatedBackupError("Coordination manifest filename does not match coordination_id")
    if not _is_strict_int(doc["attempt_count"]) or doc["attempt_count"] < 1:
        raise CoordinatedBackupError("Coordination manifest attempt_count is invalid")

    created_at = doc["created_at_utc"]
    if not isinstance(created_at, str) or not created_at.endswith("Z"):
        raise CoordinatedBackupError("Coordination manifest timestamp must be UTC")

    pg_meta = doc["postgres"]
    ledger_meta = doc["ledger"]
    if not isinstance(pg_meta, dict) or set(pg_meta) != _COORD_PG_KEYS:
        raise CoordinatedBackupError("Coordination manifest postgres section is invalid")
    if not isinstance(ledger_meta, dict) or set(ledger_meta) != _COORD_LEDGER_KEYS:
        raise CoordinatedBackupError("Coordination manifest ledger section is invalid")

    if hmac.compare_digest(str(pg_meta["key_fingerprint"]), str(ledger_meta["key_fingerprint"])):
        raise CoordinatedBackupError("Coordination manifest reports non-independent encryption keys")

    expected_pair = _compute_pair_digest(
        coordination_id=coord_id,
        postgres_backup_id=str(pg_meta["backup_id"]),
        postgres_ciphertext_sha256=str(pg_meta["ciphertext_sha256"]),
        ledger_backup_id=str(ledger_meta["backup_id"]),
        ledger_ciphertext_sha256=str(ledger_meta["ciphertext_sha256"]),
    )
    if not isinstance(doc["pair_digest_sha256"], str) or not hmac.compare_digest(
        doc["pair_digest_sha256"], expected_pair
    ):
        raise CoordinatedBackupError("Coordination manifest pair_digest_sha256 verification failed")

    for section_name, meta_section in (("postgres", pg_meta), ("ledger", ledger_meta)):
        for fn_key in ("manifest_filename", "artifact_filename"):
            fname = str(meta_section[fn_key])
            if "/" in fname or "\\" in fname or Path(fname).name != fname:
                raise CoordinatedBackupError(f"Unsafe {section_name} {fn_key} in coordination manifest")

    pg_manifest_path = postgres_dir / str(pg_meta["manifest_filename"])
    ledger_manifest_path = ledger_dir / str(ledger_meta["manifest_filename"])

    if not pg_manifest_path.is_file():
        raise CoordinatedBackupError(f"Missing PostgreSQL backup manifest: {pg_manifest_path.name}")
    if not ledger_manifest_path.is_file():
        raise CoordinatedBackupError(f"Missing audit ledger backup manifest: {ledger_manifest_path.name}")

    actual_pg_mf_sha, _ = _file_sha256_and_size(pg_manifest_path)
    if not hmac.compare_digest(actual_pg_mf_sha, str(pg_meta["manifest_sha256"])):
        raise CoordinatedBackupError("PostgreSQL manifest SHA-256 does not match coordination manifest")

    actual_ledger_mf_sha, _ = _file_sha256_and_size(ledger_manifest_path)
    if not hmac.compare_digest(actual_ledger_mf_sha, str(ledger_meta["manifest_sha256"])):
        raise CoordinatedBackupError("Ledger manifest SHA-256 does not match coordination manifest")

    pg_ver = verify_backup(pg_manifest_path, private_key=postgres_private_key)
    ledger_ver = verify_ledger_backup(ledger_manifest_path, private_key=ledger_private_key)

    if pg_ver.backup_id != pg_meta["backup_id"]:
        raise CoordinatedBackupError("PostgreSQL backup_id mismatch against coordination manifest")
    if ledger_ver.backup_id != ledger_meta["backup_id"]:
        raise CoordinatedBackupError("Ledger backup_id mismatch against coordination manifest")
    if not hmac.compare_digest(pg_ver.ciphertext_sha256, str(pg_meta["ciphertext_sha256"])):
        raise CoordinatedBackupError("PostgreSQL ciphertext SHA-256 mismatch against coordination manifest")
    if not hmac.compare_digest(ledger_ver.ciphertext_sha256, str(ledger_meta["ciphertext_sha256"])):
        raise CoordinatedBackupError("Ledger ciphertext SHA-256 mismatch against coordination manifest")

    both_decrypted = bool(pg_ver.decrypted_verified and ledger_ver.decrypted_verified)
    return CoordinatedVerificationResult(
        coordination_id=coord_id,
        created_at_utc=created_at,
        overall_verified=True,
        decrypted_verified=both_decrypted,
        postgres_backup_id=pg_ver.backup_id,
        ledger_backup_id=ledger_ver.backup_id,
        pair_digest_sha256=expected_pair,
        postgres_result=pg_ver,
        ledger_result=ledger_ver,
    )


def restore_coordinated_backup(
    *,
    coordination_manifest_path: Path,
    postgres_dir: Path,
    ledger_dir: Path,
    postgres_private_key: x25519.X25519PrivateKey,
    ledger_private_key: x25519.X25519PrivateKey,
    database_url: str,
    ledger_restore_dir: Path,
    checkpoint_signing_key_file: Path,
    checkpoint_signing_password: str,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    allow_non_disposable_restore: bool | str | None = None,
    pg_restore_path: Path | None = None,
    alembic_ini_path: Path | None = None,
) -> CoordinatedRecoveryResult:
    """Verify coordination pair, restore audit ledger, restore disposable PG, and validate verify_chain."""
    verified = verify_coordinated_backup(
        coordination_manifest_path=coordination_manifest_path,
        postgres_dir=postgres_dir,
        ledger_dir=ledger_dir,
        postgres_private_key=postgres_private_key,
        ledger_private_key=ledger_private_key,
    )
    if not verified.decrypted_verified:
        raise CoordinatedBackupError("Full authenticated decryption verification is required before recovery")

    coord_doc = json.loads(coordination_manifest_path.read_text(encoding="utf-8"))
    pg_manifest_path = postgres_dir / str(coord_doc["postgres"]["manifest_filename"])
    ledger_manifest_path = ledger_dir / str(coord_doc["ledger"]["manifest_filename"])

    ledger_restore = restore_audit_ledger(
        manifest_path=ledger_manifest_path,
        restore_dir=ledger_restore_dir,
        private_key=ledger_private_key,
    )
    restored_store = AuditCheckpointStore.from_files(
        ledger_restore.ledger_dir,
        checkpoint_signing_key_file,
        ledger_restore.trusted_keys_path,
        checkpoint_signing_password,
    )
    restored_store.validate_external_ledger()

    restore_kwargs: dict[str, object] = {
        "manifest_path": pg_manifest_path,
        "database_url": database_url,
        "private_key": postgres_private_key,
        "target_mode": target_mode,
        "pg_restore_path": pg_restore_path,
        "verify_after_restore": True,
        "alembic_ini_path": alembic_ini_path,
        "checkpoint_store": restored_store,
    }
    if container_host is not None:
        restore_kwargs["container_host"] = container_host
    if container_port is not None:
        restore_kwargs["container_port"] = container_port
    if ssl_mode is not None:
        restore_kwargs["ssl_mode"] = ssl_mode
    if ssl_root_cert_file is not None:
        restore_kwargs["ssl_root_cert_file"] = ssl_root_cert_file
    if allow_non_disposable_restore is not None:
        restore_kwargs["allow_non_disposable_restore"] = allow_non_disposable_restore
    db_restore = restore_postgresql(**restore_kwargs)
    return CoordinatedRecoveryResult(
        coordination_id=verified.coordination_id,
        postgres_backup_id=verified.postgres_backup_id,
        ledger_backup_id=verified.ledger_backup_id,
        ledger_restore=ledger_restore,
        database_restore=db_restore,
        coordination_verified=True,
        alembic_checked=db_restore.alembic_checked,
        audit_chain_verified=db_restore.audit_chain_verified,
    )


def evaluate_retention_policy(
    entries: Sequence[BackupInventoryEntry],
    *,
    policy: RetentionPolicy | None = None,
    now: datetime | None = None,
) -> RetentionEvaluationResult:
    """Evaluate non-destructive retention eligibility across coordinated backups."""
    active_policy = policy or RetentionPolicy()
    current = now or datetime.now(timezone.utc)
    sorted_entries = sorted(entries, key=lambda item: item.created_at_utc, reverse=True)

    verified_seen = 0
    decisions: list[RetentionDecision] = []
    for entry in sorted_entries:
        if not entry.verified:
            decisions.append(RetentionDecision(
                coordination_id=entry.coordination_id,
                action="hold_unverified",
                reason="Retain pending incident investigation because verification failed",
                ledger_retained=True,
            ))
            continue

        verified_seen += 1
        created_dt = datetime.fromisoformat(entry.created_at_utc.replace("Z", "+00:00"))
        age = current - created_dt
        ledger_retained = age < timedelta(days=active_policy.ledger_keep_days)

        if verified_seen <= active_policy.min_keep_sets:
            decisions.append(RetentionDecision(
                coordination_id=entry.coordination_id,
                action="retain",
                reason=f"Within mandatory minimum retained backup count ({active_policy.min_keep_sets})",
                ledger_retained=True,
            ))
        elif age < timedelta(days=active_policy.daily_keep_days):
            decisions.append(RetentionDecision(
                coordination_id=entry.coordination_id,
                action="retain",
                reason=f"Within daily retention window ({active_policy.daily_keep_days} days)",
                ledger_retained=ledger_retained,
            ))
        else:
            decisions.append(RetentionDecision(
                coordination_id=entry.coordination_id,
                action="eligible_for_archive_expiry",
                reason=f"Older than daily retention window ({active_policy.daily_keep_days} days)",
                ledger_retained=ledger_retained,
            ))

    return RetentionEvaluationResult(
        evaluated_at_utc=current.isoformat().replace("+00:00", "Z"),
        decisions=tuple(decisions),
    )


def build_integrity_report(
    *,
    staging_store: BackupStagingStore,
    postgres_private_key: x25519.X25519PrivateKey | None = None,
    ledger_private_key: x25519.X25519PrivateKey | None = None,
    retention_policy: RetentionPolicy | None = None,
    now: datetime | None = None,
) -> IntegrityReport:
    """Scan coordination manifests, verify each pair, and evaluate retention posture."""
    entries: list[BackupInventoryEntry] = []
    coord_dir = staging_store.coordination_dir()
    for mf_path in sorted(coord_dir.glob("*.coord.json")):
        raw_id = mf_path.name[: -len(".coord.json")]
        created_at = ""
        pg_id = ""
        ledger_id = ""
        try:
            doc = json.loads(mf_path.read_text(encoding="utf-8"))
            created_at = str(doc.get("created_at_utc", ""))
            pg_id = str(doc.get("postgres", {}).get("backup_id", ""))
            ledger_id = str(doc.get("ledger", {}).get("backup_id", ""))
            ver = verify_coordinated_backup(
                coordination_manifest_path=mf_path,
                postgres_dir=staging_store.postgres_dir(),
                ledger_dir=staging_store.ledger_dir(),
                postgres_private_key=postgres_private_key,
                ledger_private_key=ledger_private_key,
            )
            entries.append(BackupInventoryEntry(
                coordination_id=ver.coordination_id,
                created_at_utc=ver.created_at_utc,
                coordination_manifest_path=mf_path,
                postgres_backup_id=ver.postgres_backup_id,
                ledger_backup_id=ver.ledger_backup_id,
                verified=ver.overall_verified,
                error=None,
            ))
        except Exception as exc:
            entries.append(BackupInventoryEntry(
                coordination_id=raw_id,
                created_at_utc=created_at or "1970-01-01T00:00:00Z",
                coordination_manifest_path=mf_path,
                postgres_backup_id=pg_id,
                ledger_backup_id=ledger_id,
                verified=False,
                error=str(exc),
            ))

    verified_count = sum(1 for e in entries if e.verified)
    failed_count = len(entries) - verified_count
    retention = (
        evaluate_retention_policy(entries, policy=retention_policy, now=now)
        if retention_policy is not None
        else None
    )
    report_time = (now or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z")
    return IntegrityReport(
        generated_at_utc=report_time,
        total_coordinated_manifests=len(entries),
        verified_count=verified_count,
        failed_count=failed_count,
        entries=tuple(entries),
        retention=retention,
    )
