"""PostgreSQL physical base backup (pg_basebackup), WAL archive verification, and isolated PITR helpers."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import subprocess
import tarfile
import tempfile
import uuid

from cryptography.hazmat.primitives.asymmetric import x25519
from sqlalchemy import text
from sqlalchemy.engine import URL, make_url

from .backup import (
    BACKUP_ENCRYPTION_ALGORITHM,
    DEFAULT_CHUNK_SIZE,
    BackupError,
    BackupRestoreError,
    BackupTargetError,
    BackupToolError,
    BackupVerificationError,
    _atomic_write_json,
    _is_strict_int,
    _resolve_container_ssl_settings,
    _sanitized_subprocess_env,
    _scrub_secret_text,
    _write_pgpass_file,
    decrypt_file_authenticated,
    encrypt_file_authenticated,
    key_fingerprint,
    validate_restore_database_url,
    verify_restored_database,
)
from .db import make_engine
from .migration_safety import (
    parse_bounded_port,
    validate_private_container_db_host,
)

ALLOWED_CONTAINER_PITR_USERS = frozenset({"p072_pitr_repl"})
DEFAULT_WAL_SEGMENT_SIZE_BYTES = 16 * 1024 * 1024
_WAL_SEGMENT_RE = re.compile(r"^[0-9A-F]{24}$")
_WAL_BACKUP_HISTORY_RE = re.compile(r"^[0-9A-F]{24}\.[0-9A-F]{8}\.backup$")
_TIMELINE_HISTORY_RE = re.compile(r"^[0-9A-F]{8}\.history$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_LSN_RE = re.compile(r"^[0-9A-Fa-f]{1,8}/[0-9A-Fa-f]{1,8}$")
_BASEBACKUP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,80}$")
_START_WAL_RE = re.compile(r"START WAL LOCATION:\s*([0-9A-Fa-f]+/[0-9A-Fa-f]+)\s*\(file\s+([0-9A-F]{24})\)")
_STOP_WAL_RE = re.compile(r"STOP WAL LOCATION:\s*([0-9A-Fa-f]+/[0-9A-Fa-f]+)\s*\(file\s+([0-9A-F]{24})\)")
_STOP_TIME_RE = re.compile(r"^STOP TIME:\s*(.+)$", re.MULTILINE)
_BACKUP_LABEL_RE = re.compile(r"^LABEL:\s*(.+)$", re.MULTILINE)
_CONFLICTING_RECOVERY_KEYS = frozenset({
    "restore_command",
    "recovery_end_command",
    "recovery_min_apply_delay",
    "recovery_target",
    "recovery_target_time",
    "recovery_target_lsn",
    "recovery_target_xid",
    "recovery_target_name",
    "recovery_target_timeline",
    "recovery_target_inclusive",
    "recovery_target_action",
    "primary_conninfo",
    "primary_slot_name",
})
_CONF_ASSIGNMENT_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s)\s*(.+?)\s*$")
_BASEBACKUP_MANIFEST_KEYS = frozenset({
    "version",
    "basebackup_id",
    "created_at_utc",
    "format",
    "wal_method",
    "encrypted",
    "encryption",
    "artifact_filename",
    "pg_manifest_filename",
    "pg_manifest_sha256",
    "ciphertext_size_bytes",
    "ciphertext_sha256",
    "plaintext_size_bytes",
    "plaintext_sha256",
    "database",
})


class PitrError(BackupError):
    """Base failure for PostgreSQL WAL archive, basebackup, or PITR operations."""


class PitrTargetError(BackupTargetError):
    """Configured PITR target, replication endpoint, or recovery target failed validation."""


class PitrWalError(BackupVerificationError):
    """WAL archive directory or segment failed integrity or continuity verification."""


@dataclass(frozen=True, slots=True)
class WalSegmentInfo:
    name: str
    kind: str
    size_bytes: int
    sha256: str
    checksum_verified: bool
    timeline: int | None
    log_id: int | None
    seg_id: int | None


@dataclass(frozen=True, slots=True)
class WalInventoryResult:
    archive_dir: Path
    segment_count: int
    backup_history_count: int
    timeline_history_count: int
    total_bytes: int
    earliest_segment: str | None
    latest_segment: str | None
    timelines: tuple[int, ...]
    segments: tuple[WalSegmentInfo, ...]
    contiguous: bool


@dataclass(frozen=True, slots=True)
class BaseBackupResult:
    basebackup_id: str
    manifest_path: Path
    artifact_path: Path
    pg_manifest_path: Path
    encrypted: bool
    ciphertext_sha256: str
    plaintext_sha256: str
    ciphertext_size_bytes: int
    plaintext_size_bytes: int
    key_fingerprint: str | None


@dataclass(frozen=True, slots=True)
class PreparedRecoveryResult:
    basebackup_id: str
    recovery_data_dir: Path
    wal_archive_dir: Path
    recovery_target_type: str
    recovery_target_value: str
    recovery_target_timeline: str
    consistency_lsn: str
    config_file: Path
    signal_file: Path
    wal_segments_verified: int


def _parse_lsn_int(raw_lsn: str, *, label: str = "LSN") -> tuple[str, int]:
    """Parse PostgreSQL HI/LO LSN string into canonical uppercase form and reject zero (0/0)."""
    candidate = str(raw_lsn).strip().upper()
    if not _LSN_RE.fullmatch(candidate):
        raise PitrTargetError(f"{label} must match PostgreSQL LSN syntax (e.g. 0/1A00060)")
    hi_str, lo_str = candidate.split("/", 1)
    hi_val = int(hi_str, 16)
    lo_val = int(lo_str, 16)
    lsn_int = (hi_val << 32) | lo_val
    if lsn_int == 0:
        raise PitrTargetError(f"{label} cannot be zero (0/0)")
    return candidate, lsn_int


def _lsn_to_wal_segment(timeline: int, lsn_int: int, *, segment_size: int = DEFAULT_WAL_SEGMENT_SIZE_BYTES) -> str:
    if timeline < 1:
        raise PitrWalError("WAL timeline must be >= 1")
    seg_bytes = segment_size if segment_size and segment_size > 0 else DEFAULT_WAL_SEGMENT_SIZE_BYTES
    segs_per_log = max(1, 0x100000000 // seg_bytes)
    seg_no = lsn_int // seg_bytes
    log_id = seg_no // segs_per_log
    seg_id = seg_no % segs_per_log
    return f"{timeline:08X}{log_id:08X}{seg_id:08X}"


@dataclass(frozen=True, slots=True)
class BackupConsistencyInfo:
    timeline: int
    start_lsn: str
    start_lsn_int: int
    end_lsn: str
    end_lsn_int: int
    start_segment: str
    end_segment: str
    stop_time_utc: datetime | None


def _file_sha256_and_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def resolve_pg_basebackup_executable(explicit_path: Path | None = None) -> Path:
    """Resolve pg_basebackup binary safely across Windows and Debian pg_wrapper."""
    if explicit_path is not None:
        resolved = explicit_path.resolve()
        if resolved.is_file():
            return resolved
        raise BackupToolError("Configured pg_basebackup executable was not found")

    env_path = os.getenv("P072_PG_BASEBACKUP_BIN")
    if env_path:
        candidate = Path(env_path)
        if candidate.is_file():
            return candidate
        raise BackupToolError(f"P072_PG_BASEBACKUP_BIN does not exist: {candidate}")

    which = shutil.which("pg_basebackup")
    if which:
        candidate = Path(os.path.abspath(which))
        resolved = candidate.resolve()
        if resolved.name == "pg_wrapper":
            direct = Path("/usr/lib/postgresql/18/bin/pg_basebackup")
            return direct if direct.is_file() else candidate
        return resolved

    if os.name == "nt":
        candidate = Path(r"C:\Program Files\PostgreSQL\18\bin\pg_basebackup.exe")
        if candidate.is_file():
            return candidate

    raise BackupToolError("pg_basebackup executable was not found on PATH or standard install paths")


def validate_pitr_replication_url(
    database_url: str,
    *,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
) -> URL:
    """Validate replication connection target for pg_basebackup with strict TLS and host guards."""
    if not database_url or not database_url.strip():
        raise PitrTargetError("Replication PostgreSQL URL must be explicitly provided")
    try:
        parsed = make_url(database_url.strip())
    except Exception as exc:
        raise PitrTargetError("Replication PostgreSQL URL is invalid") from exc

    if parsed.get_backend_name() != "postgresql":
        raise PitrTargetError("pg_basebackup requires a postgresql URL")
    if parsed.query:
        raise PitrTargetError("Arbitrary PostgreSQL URL query parameters are not permitted")
    if not parsed.host or parsed.port is None or not parsed.username or not parsed.password:
        raise PitrTargetError("Replication PostgreSQL URL must include host, port, username, and password")

    if target_mode == "disposable":
        host = (parsed.host or "").strip().lower()
        if host not in {"localhost", "127.0.0.1", "::1"}:
            raise PitrTargetError("Disposable replication target must use loopback host")
        if parsed.port in {5432, 55432}:
            raise PitrTargetError("Disposable replication target must use a dedicated non-5432/55432 port")
        return parsed

    if target_mode != "container":
        raise PitrTargetError("PITR replication target_mode must be 'disposable' or 'container'")

    effective_host = (
        container_host
        if container_host is not None
        else (os.getenv("P072_PITR_CONTAINER_HOST") or os.getenv("P072_BACKUP_CONTAINER_HOST") or None)
    )
    if not effective_host or not effective_host.strip():
        raise PitrTargetError("P072_PITR_CONTAINER_HOST is required for container pg_basebackup")
    try:
        validated_host = validate_private_container_db_host(
            effective_host, env_name="P072_PITR_CONTAINER_HOST"
        )
        if isinstance(container_port, int):
            if not 1 <= container_port <= 65535:
                raise ValueError("P072_PITR_CONTAINER_PORT must be between 1 and 65535")
            effective_port = container_port
        else:
            raw_port = (
                container_port
                if container_port is not None
                else (os.getenv("P072_PITR_CONTAINER_PORT") or os.getenv("P072_BACKUP_CONTAINER_PORT"))
            )
            effective_port = parse_bounded_port(
                raw_port, default=5432, env_name="P072_PITR_CONTAINER_PORT"
            )
    except ValueError as exc:
        raise PitrTargetError(str(exc)) from exc

    try:
        _resolve_container_ssl_settings(
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            mode_env_name="P072_PITR_SSL_MODE" if os.getenv("P072_PITR_SSL_MODE") else "P072_BACKUP_SSL_MODE",
            cert_env_name=(
                "P072_PITR_SSL_ROOT_CERT_FILE"
                if os.getenv("P072_PITR_SSL_ROOT_CERT_FILE")
                else "P072_BACKUP_SSL_ROOT_CERT_FILE"
            ),
        )
    except BackupTargetError as exc:
        raise PitrTargetError(str(exc)) from exc

    if (parsed.host or "").strip().lower() != validated_host or parsed.port != effective_port:
        raise PitrTargetError("Container replication target does not match configured PostgreSQL endpoint")

    if (parsed.username or "") not in ALLOWED_CONTAINER_PITR_USERS:
        raise PitrTargetError(
            "Container pg_basebackup requires dedicated replication role p072_pitr_repl"
        )
    return parsed


def _parse_wal_segment_coords(name: str) -> tuple[int, int, int]:
    timeline = int(name[0:8], 16)
    log_id = int(name[8:16], 16)
    seg_id = int(name[16:24], 16)
    return timeline, log_id, seg_id


def _wal_segment_linear_index(name: str) -> tuple[int, int]:
    timeline, log_id, seg_id = _parse_wal_segment_coords(name)
    # PostgreSQL 16MB segments use 0x00..0xFF per 4GB log_id; linear step check detects gaps cleanly.
    return timeline, (log_id << 8) + seg_id


def verify_wal_archive(
    archive_dir: Path,
    *,
    require_checksums: bool = True,
    expected_segment_size: int | None = DEFAULT_WAL_SEGMENT_SIZE_BYTES,
    min_start_segment: str | None = None,
    min_end_segment: str | None = None,
) -> WalInventoryResult:
    """Validate WAL archive directory, SHA-256 sidecars, and timeline segment continuity."""
    if archive_dir.is_symlink():
        raise PitrWalError("WAL archive directory must not be a symbolic link")
    resolved_dir = archive_dir.resolve()
    if resolved_dir.is_symlink() or not resolved_dir.is_dir():
        raise PitrWalError("WAL archive directory does not exist")

    data_files: dict[str, Path] = {}
    sidecar_files: dict[str, Path] = {}

    for entry in sorted(resolved_dir.iterdir(), key=lambda item: item.name):
        if entry.is_symlink():
            raise PitrWalError(f"WAL archive contains forbidden symbolic link: {entry.name}")
        if entry.is_dir():
            raise PitrWalError(f"WAL archive contains unexpected subdirectory: {entry.name}")
        if not entry.is_file():
            raise PitrWalError(f"WAL archive contains non-regular file: {entry.name}")

        if entry.name.endswith(".sha256"):
            base_name = entry.name[: -len(".sha256")]
            if not (
                _WAL_SEGMENT_RE.fullmatch(base_name)
                or _WAL_BACKUP_HISTORY_RE.fullmatch(base_name)
                or _TIMELINE_HISTORY_RE.fullmatch(base_name)
            ):
                raise PitrWalError(f"Unexpected checksum sidecar in WAL archive: {entry.name}")
            sidecar_files[base_name] = entry
        elif (
            _WAL_SEGMENT_RE.fullmatch(entry.name)
            or _WAL_BACKUP_HISTORY_RE.fullmatch(entry.name)
            or _TIMELINE_HISTORY_RE.fullmatch(entry.name)
        ):
            data_files[entry.name] = entry
        else:
            raise PitrWalError(f"Unexpected or partial file in WAL archive: {entry.name}")

    orphan_sidecars = sorted(set(sidecar_files) - set(data_files))
    if orphan_sidecars:
        raise PitrWalError(
            f"WAL archive has checksum sidecar(s) without matching data file: {', '.join(orphan_sidecars)}"
        )

    segments_info: list[WalSegmentInfo] = []
    segment_names: list[str] = []
    backup_history_count = 0
    timeline_history_count = 0
    total_bytes = 0
    timelines: set[int] = set()

    for name, path in sorted(data_files.items()):
        actual_sha, size = _file_sha256_and_size(path)
        if size <= 0:
            raise PitrWalError(f"WAL archive file is empty/truncated: {name}")

        sidecar = sidecar_files.get(name)
        checksum_verified = False
        if sidecar is not None:
            raw_line = sidecar.read_text(encoding="utf-8", errors="strict").strip()
            expected_sha = raw_line.split()[0].lower() if raw_line else ""
            if not _SHA256_HEX_RE.fullmatch(expected_sha):
                raise PitrWalError(f"Malformed WAL SHA-256 sidecar for {name}")
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise PitrWalError(f"WAL checksum mismatch (corrupted or tampered): {name}")
            checksum_verified = True
        elif require_checksums:
            raise PitrWalError(f"Missing required SHA-256 sidecar for WAL archive file: {name}")

        if _WAL_SEGMENT_RE.fullmatch(name):
            if expected_segment_size is not None and size != expected_segment_size:
                raise PitrWalError(
                    f"WAL segment {name} has unexpected size {size} (expected {expected_segment_size})"
                )
            tl, log_id, seg_id = _parse_wal_segment_coords(name)
            timelines.add(tl)
            segment_names.append(name)
            segments_info.append(
                WalSegmentInfo(
                    name=name,
                    kind="wal_segment",
                    size_bytes=size,
                    sha256=actual_sha,
                    checksum_verified=checksum_verified,
                    timeline=tl,
                    log_id=log_id,
                    seg_id=seg_id,
                )
            )
        elif _WAL_BACKUP_HISTORY_RE.fullmatch(name):
            backup_history_count += 1
            tl, log_id, seg_id = _parse_wal_segment_coords(name[:24])
            timelines.add(tl)
            segments_info.append(
                WalSegmentInfo(
                    name=name,
                    kind="backup_history",
                    size_bytes=size,
                    sha256=actual_sha,
                    checksum_verified=checksum_verified,
                    timeline=tl,
                    log_id=log_id,
                    seg_id=seg_id,
                )
            )
        else:
            timeline_history_count += 1
            tl = int(name[:8], 16)
            timelines.add(tl)
            segments_info.append(
                WalSegmentInfo(
                    name=name,
                    kind="timeline_history",
                    size_bytes=size,
                    sha256=actual_sha,
                    checksum_verified=checksum_verified,
                    timeline=tl,
                    log_id=None,
                    seg_id=None,
                )
            )
        total_bytes += size

    # Detect gaps within each timeline's archived WAL segments
    contiguous = True
    by_timeline: dict[int, list[int]] = {}
    for seg_name in segment_names:
        tl, idx = _wal_segment_linear_index(seg_name)
        by_timeline.setdefault(tl, []).append(idx)

    for tl, indices in sorted(by_timeline.items()):
        indices.sort()
        for prev, curr in zip(indices, indices[1:]):
            if curr != prev + 1:
                raise PitrWalError(
                    f"Missing WAL segment gap detected on timeline {tl:08X} between index {prev:#x} and {curr:#x}"
                )

    if min_start_segment is not None:
        if not _WAL_SEGMENT_RE.fullmatch(min_start_segment):
            raise PitrWalError("min_start_segment must be a valid 24-hex WAL filename")
        req_tl, start_idx = _wal_segment_linear_index(min_start_segment)
        if min_end_segment is not None:
            if not _WAL_SEGMENT_RE.fullmatch(min_end_segment):
                raise PitrWalError("min_end_segment must be a valid 24-hex WAL filename")
            end_tl, end_idx = _wal_segment_linear_index(min_end_segment)
            if end_tl != req_tl or end_idx < start_idx:
                raise PitrWalError("min_end_segment must belong to the same timeline and not precede min_start_segment")
        else:
            end_idx = start_idx
        tl_indices = set(by_timeline.get(req_tl, ()))
        for idx in range(start_idx, end_idx + 1):
            if idx not in tl_indices:
                raise PitrWalError(
                    f"WAL archive is missing required recovery segment index {idx:#x} on timeline {req_tl:08X}"
                )
    elif min_end_segment is not None:
        if not _WAL_SEGMENT_RE.fullmatch(min_end_segment):
            raise PitrWalError("min_end_segment must be a valid 24-hex WAL filename")
        end_tl, end_idx = _wal_segment_linear_index(min_end_segment)
        if end_idx not in set(by_timeline.get(end_tl, ())):
            raise PitrWalError(
                f"WAL archive is missing required recovery segment index {end_idx:#x} on timeline {end_tl:08X}"
            )

    return WalInventoryResult(
        archive_dir=resolved_dir,
        segment_count=len(segment_names),
        backup_history_count=backup_history_count,
        timeline_history_count=timeline_history_count,
        total_bytes=total_bytes,
        earliest_segment=segment_names[0] if segment_names else None,
        latest_segment=segment_names[-1] if segment_names else None,
        timelines=tuple(sorted(timelines)),
        segments=tuple(segments_info),
        contiguous=contiguous,
    )


def create_basebackup(
    *,
    database_url: str,
    output_dir: Path,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    encryption_public_key: x25519.X25519PublicKey | None = None,
    pg_basebackup_path: Path | None = None,
    wal_method: str = "none",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> BaseBackupResult:
    """Create an atomic, verified (and optionally X25519-encrypted) pg_basebackup snapshot."""
    if wal_method not in {"none", "fetch"}:
        raise PitrTargetError("wal_method must be 'none' or 'fetch'")

    parsed = validate_pitr_replication_url(
        database_url,
        target_mode=target_mode,
        container_host=container_host,
        container_port=container_port,
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
    )
    resolved_ssl_mode: str | None = None
    resolved_ssl_cert: Path | None = None
    if target_mode == "container":
        resolved_ssl_mode, resolved_ssl_cert = _resolve_container_ssl_settings(
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            mode_env_name="P072_PITR_SSL_MODE" if os.getenv("P072_PITR_SSL_MODE") else "P072_BACKUP_SSL_MODE",
            cert_env_name=(
                "P072_PITR_SSL_ROOT_CERT_FILE"
                if os.getenv("P072_PITR_SSL_ROOT_CERT_FILE")
                else "P072_BACKUP_SSL_ROOT_CERT_FILE"
            ),
        )

    basebackup_exe = resolve_pg_basebackup_executable(pg_basebackup_path)
    if output_dir.is_symlink():
        raise PitrError("Basebackup output directory must not be a symbolic link")
    resolved_output = output_dir.resolve()
    resolved_output.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    bb_id = f"bb-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    final_dir = resolved_output / bb_id
    if final_dir.exists():
        raise PitrError(f"Basebackup directory already exists: {bb_id}")

    stage_root = Path(tempfile.mkdtemp(prefix=f".p072-bb-tmp-{bb_id}-", dir=str(resolved_output)))
    pgpass_dir = Path(tempfile.mkdtemp(prefix=".p072-pitr-pgpass-"))
    try:
        pgpass_file = pgpass_dir / ".pgpass"
        # libpq matches the virtual database name "replication" in .pgpass for pg_basebackup.
        _write_pgpass_file(pgpass_file, parsed.set(database="replication"))

        raw_capture = stage_root / "raw"
        raw_capture.mkdir()
        cmd = [
            str(basebackup_exe),
            "--no-password",
            f"--host={parsed.host}",
            f"--port={parsed.port}",
            f"--username={parsed.username}",
            "--format=tar",
            "--gzip",
            "--checkpoint=fast",
            "--manifest-checksums=SHA256",
            f"--wal-method={wal_method}",
            f"--label={bb_id}",
            f"--pgdata={raw_capture}",
        ]
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                env=_sanitized_subprocess_env(
                    pgpass_path=pgpass_file,
                    ssl_mode=resolved_ssl_mode,
                    ssl_root_cert_file=resolved_ssl_cert,
                ),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                timeout=600,
            )
        except OSError as exc:
            raise BackupToolError(f"Failed to execute pg_basebackup ({type(exc).__name__})") from exc
        except subprocess.TimeoutExpired as exc:
            raise BackupToolError("pg_basebackup timed out before completing") from exc
        finally:
            pgpass_file.unlink(missing_ok=True)

        if proc.returncode != 0:
            detail = _scrub_secret_text(proc.stderr or proc.stdout or "", parsed.password)
            raise BackupToolError(
                f"pg_basebackup failed with exit code {proc.returncode}" + (f": {detail}" if detail else "")
            )

        base_tar_gz = raw_capture / "base.tar.gz"
        pg_manifest = raw_capture / "backup_manifest"
        if not base_tar_gz.is_file() or base_tar_gz.stat().st_size == 0:
            raise BackupToolError("pg_basebackup did not produce a valid base.tar.gz")
        if not pg_manifest.is_file() or pg_manifest.stat().st_size == 0:
            raise BackupToolError("pg_basebackup did not produce backup_manifest")

        pg_manifest_sha, _ = _file_sha256_and_size(pg_manifest)

        package_stage = stage_root / "pkg"
        package_stage.mkdir()
        staged_pg_manifest = package_stage / "backup_manifest"
        shutil.copy2(pg_manifest, staged_pg_manifest)

        encrypted = encryption_public_key is not None
        fp: str | None = None
        enc_meta: dict[str, object] | None = None
        if encryption_public_key is not None:
            artifact_name = f"{bb_id}.base.tar.gz.enc"
            staged_artifact = package_stage / artifact_name
            cipher_sha, plain_sha, cipher_size, plain_size = encrypt_file_authenticated(
                base_tar_gz,
                staged_artifact,
                public_key=encryption_public_key,
                backup_id=bb_id,
                chunk_size=chunk_size,
                archive_format="pg_basebackup_targz",
            )
            fp = key_fingerprint(encryption_public_key)
            enc_meta = {
                "algorithm": BACKUP_ENCRYPTION_ALGORITHM,
                "key_fingerprint": fp,
                "chunk_size": chunk_size,
            }
        else:
            artifact_name = "base.tar.gz"
            staged_artifact = package_stage / artifact_name
            shutil.copy2(base_tar_gz, staged_artifact)
            plain_sha, plain_size = _file_sha256_and_size(staged_artifact)
            cipher_sha, cipher_size = plain_sha, plain_size

        manifest_payload: dict[str, object] = {
            "version": 1,
            "basebackup_id": bb_id,
            "created_at_utc": now.isoformat().replace("+00:00", "Z"),
            "format": "pg_basebackup_targz",
            "wal_method": wal_method,
            "encrypted": encrypted,
            "encryption": enc_meta,
            "artifact_filename": artifact_name,
            "pg_manifest_filename": "backup_manifest",
            "pg_manifest_sha256": pg_manifest_sha,
            "ciphertext_size_bytes": cipher_size,
            "ciphertext_sha256": cipher_sha,
            "plaintext_size_bytes": plain_size,
            "plaintext_sha256": plain_sha,
            "database": {
                "dialect": "postgresql",
                "host": parsed.host,
                "port": parsed.port,
                "user": parsed.username,
            },
        }
        tmp_manifest = package_stage / f".{bb_id}.pitr.manifest.tmp"
        final_staged_manifest = package_stage / f"{bb_id}.pitr.manifest.json"
        _atomic_write_json(tmp_manifest, final_staged_manifest, manifest_payload)
        shutil.rmtree(raw_capture, ignore_errors=True)

        os.replace(package_stage, final_dir)
        return BaseBackupResult(
            basebackup_id=bb_id,
            manifest_path=final_dir / f"{bb_id}.pitr.manifest.json",
            artifact_path=final_dir / artifact_name,
            pg_manifest_path=final_dir / "backup_manifest",
            encrypted=encrypted,
            ciphertext_sha256=cipher_sha,
            plaintext_sha256=plain_sha,
            ciphertext_size_bytes=cipher_size,
            plaintext_size_bytes=plain_size,
            key_fingerprint=fp,
        )
    finally:
        shutil.rmtree(pgpass_dir, ignore_errors=True)
        shutil.rmtree(stage_root, ignore_errors=True)


def verify_basebackup(
    manifest_path: Path,
    *,
    private_key: x25519.X25519PrivateKey | None = None,
    decrypted_tar_out: Path | None = None,
) -> tuple[dict[str, object], Path]:
    """Verify PITR basebackup manifest, backup_manifest SHA-256, and artifact/decryption integrity."""
    if manifest_path.is_symlink():
        raise BackupVerificationError("Basebackup manifest must not be a symbolic link")
    resolved_manifest = manifest_path.resolve()
    if resolved_manifest.is_symlink() or not resolved_manifest.is_file():
        raise BackupVerificationError("Basebackup manifest file is missing")
    try:
        doc = json.loads(resolved_manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupVerificationError("Basebackup manifest could not be parsed") from exc

    if not isinstance(doc, dict) or set(doc) != _BASEBACKUP_MANIFEST_KEYS:
        raise BackupVerificationError("Basebackup manifest contains missing or unexpected fields")
    if not _is_strict_int(doc["version"]) or doc["version"] != 1 or doc["format"] != "pg_basebackup_targz":
        raise BackupVerificationError("Unsupported basebackup manifest version or format")
    bb_id = doc["basebackup_id"]
    if not isinstance(bb_id, str) or not _BASEBACKUP_ID_RE.fullmatch(bb_id):
        raise BackupVerificationError("Invalid basebackup_id")
    if resolved_manifest.name != f"{bb_id}.pitr.manifest.json":
        raise BackupVerificationError("Basebackup manifest filename does not match basebackup_id")

    artifact_name = str(doc["artifact_filename"])
    pg_manifest_name = str(doc["pg_manifest_filename"])
    for fname in (artifact_name, pg_manifest_name):
        if "/" in fname or "\\" in fname or Path(fname).name != fname:
            raise BackupVerificationError("Unsafe filename inside basebackup manifest")

    artifact_path = resolved_manifest.parent / artifact_name
    pg_manifest_path = resolved_manifest.parent / pg_manifest_name
    if artifact_path.is_symlink() or not artifact_path.is_file():
        raise BackupVerificationError("Basebackup artifact file is missing")
    if pg_manifest_path.is_symlink() or not pg_manifest_path.is_file():
        raise BackupVerificationError("PostgreSQL backup_manifest file is missing")

    actual_pg_sha, _ = _file_sha256_and_size(pg_manifest_path)
    if not hmac.compare_digest(actual_pg_sha, str(doc["pg_manifest_sha256"])):
        raise BackupVerificationError("backup_manifest SHA-256 mismatch")

    actual_cipher_sha, actual_cipher_size = _file_sha256_and_size(artifact_path)
    if actual_cipher_size != doc["ciphertext_size_bytes"]:
        raise BackupVerificationError("Basebackup artifact size mismatch")
    if not hmac.compare_digest(actual_cipher_sha, str(doc["ciphertext_sha256"])):
        raise BackupVerificationError("Basebackup artifact checksum mismatch")

    encrypted = bool(doc["encrypted"])
    if encrypted:
        if private_key is None:
            if decrypted_tar_out is not None:
                raise BackupVerificationError("Decrypted output requires basebackup X25519 private key")
            return doc, artifact_path
        enc_meta = doc["encryption"]
        if not isinstance(enc_meta, dict) or enc_meta.get("algorithm") != BACKUP_ENCRYPTION_ALGORITHM:
            raise BackupVerificationError("Unsupported basebackup encryption algorithm")
        actual_fp = key_fingerprint(private_key.public_key())
        if not hmac.compare_digest(actual_fp, str(enc_meta.get("key_fingerprint", ""))):
            raise BackupVerificationError("Basebackup private key fingerprint mismatch")
        plain_sha, plain_size, _magic = decrypt_file_authenticated(
            artifact_path,
            private_key=private_key,
            expected_backup_id=bb_id,
            destination_path=decrypted_tar_out,
            expected_format="pg_basebackup_targz",
        )
        if plain_size != doc["plaintext_size_bytes"] or not hmac.compare_digest(
            plain_sha, str(doc["plaintext_sha256"])
        ):
            raise BackupVerificationError("Decrypted basebackup checksum or size mismatch")
        return doc, decrypted_tar_out if decrypted_tar_out is not None else artifact_path

    if decrypted_tar_out is not None:
        shutil.copy2(artifact_path, decrypted_tar_out)
    return doc, artifact_path


def validate_recovery_target_timeline(
    recovery_target_timeline: str | int | None,
    *,
    available_timelines: tuple[int, ...] = (),
    basebackup_timeline: int | None = None,
) -> str:
    """Validate recovery_target_timeline explicitly without defaulting blindly to 'latest'."""
    if recovery_target_timeline is None:
        if basebackup_timeline is not None:
            if available_timelines and basebackup_timeline not in available_timelines:
                raise PitrWalError(
                    f"WAL archive does not contain basebackup timeline {basebackup_timeline}"
                )
            return str(basebackup_timeline)
        return "current"

    if isinstance(recovery_target_timeline, bool):
        raise PitrTargetError("recovery_target_timeline cannot be a boolean")

    raw = str(recovery_target_timeline).strip()
    if not raw or any(ch in raw for ch in ("'", '"', "\\", "\n", "\r", ";")):
        raise PitrTargetError("recovery_target_timeline is invalid")

    lowered = raw.lower()
    if lowered in {"current", "latest"}:
        if lowered == "latest" and available_timelines and len(available_timelines) > 1:
            # Explicit 'latest' is allowed when history exists, still verify non-empty timelines.
            return "latest"
        if lowered == "latest" and available_timelines:
            return "latest"
        if lowered == "current":
            return "current"
        raise PitrTargetError("recovery_target_timeline='latest' requires verified archive timelines")

    if not raw.isdigit():
        raise PitrTargetError("recovery_target_timeline must be a positive integer timeline ID, 'current', or 'latest'")
    tl_id = int(raw, 10)
    if not 1 <= tl_id <= 0x7FFFFFFF:
        raise PitrTargetError("recovery_target_timeline must be between 1 and 2147483647")
    if available_timelines and tl_id not in available_timelines:
        raise PitrTargetError(
            f"Requested recovery_target_timeline={tl_id} was not found in WAL archive"
        )
    return str(tl_id)


def _parse_pg_backup_history_time(raw_ts: str) -> datetime | None:
    cleaned = raw_ts.strip()
    for suffix in (" GMT", " UTC"):
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)].strip() + "+00:00"
            break
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def validate_basebackup_consistency(
    pg_manifest_path: Path,
    *,
    basebackup_id: str,
    wal_archive_dir: Path,
    expected_segment_size: int | None = DEFAULT_WAL_SEGMENT_SIZE_BYTES,
) -> BackupConsistencyInfo:
    """Parse PostgreSQL backup_manifest WAL-Ranges and cross-check .backup history if present."""
    if pg_manifest_path.is_symlink() or not pg_manifest_path.is_file():
        raise BackupVerificationError("PostgreSQL backup_manifest file is missing")
    try:
        pg_doc = json.loads(pg_manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupVerificationError("PostgreSQL backup_manifest could not be parsed") from exc

    if not isinstance(pg_doc, dict):
        raise BackupVerificationError("PostgreSQL backup_manifest has invalid structure")
    mf_ver = pg_doc.get("PostgreSQL-Backup-Manifest-Version")
    if not _is_strict_int(mf_ver) or mf_ver not in {1, 2}:
        raise BackupVerificationError("Unsupported PostgreSQL backup_manifest version")

    wal_ranges = pg_doc.get("WAL-Ranges")
    if not isinstance(wal_ranges, list) or not wal_ranges:
        raise BackupVerificationError("PostgreSQL backup_manifest is missing non-empty WAL-Ranges")

    parsed_ranges: list[tuple[int, str, int, str, int]] = []
    for item in wal_ranges:
        if not isinstance(item, dict):
            raise BackupVerificationError("Malformed entry in backup_manifest WAL-Ranges")
        tl = item.get("Timeline")
        start_raw = item.get("Start-LSN")
        end_raw = item.get("End-LSN")
        if not _is_strict_int(tl) or tl < 1:
            raise BackupVerificationError("Invalid Timeline in backup_manifest WAL-Ranges")
        if not isinstance(start_raw, str) or not isinstance(end_raw, str):
            raise BackupVerificationError("Missing Start-LSN or End-LSN in backup_manifest WAL-Ranges")
        try:
            start_lsn, start_int = _parse_lsn_int(start_raw, label="WAL-Ranges Start-LSN")
            end_lsn, end_int = _parse_lsn_int(end_raw, label="WAL-Ranges End-LSN")
        except PitrTargetError as exc:
            raise BackupVerificationError(str(exc)) from exc
        if end_int < start_int:
            raise BackupVerificationError("backup_manifest WAL-Ranges End-LSN precedes Start-LSN")
        parsed_ranges.append((tl, start_lsn, start_int, end_lsn, end_int))

    # Primary basebackup consistency range is the last/highest WAL range reported by pg_basebackup.
    tl, start_lsn, start_int, end_lsn, end_int = parsed_ranges[-1]
    seg_bytes = expected_segment_size if expected_segment_size and expected_segment_size > 0 else DEFAULT_WAL_SEGMENT_SIZE_BYTES
    start_seg = _lsn_to_wal_segment(tl, start_int, segment_size=seg_bytes)
    last_written_byte = end_int - 1 if end_int > start_int else end_int
    end_seg = _lsn_to_wal_segment(tl, last_written_byte, segment_size=seg_bytes)
    stop_time_utc: datetime | None = None

    # Cross-check matching .backup history file in wal_archive_dir when present.
    for entry in sorted(wal_archive_dir.iterdir(), key=lambda p: p.name):
        if not _WAL_BACKUP_HISTORY_RE.fullmatch(entry.name) or not entry.is_file() or entry.is_symlink():
            continue
        text_body = entry.read_text(encoding="utf-8", errors="replace")
        label_m = _BACKUP_LABEL_RE.search(text_body)
        start_m = _START_WAL_RE.search(text_body)
        stop_m = _STOP_WAL_RE.search(text_body)
        matched_label = label_m is not None and label_m.group(1).strip() == basebackup_id
        matched_lsn = False
        if start_m is not None:
            try:
                _, hist_start_int = _parse_lsn_int(start_m.group(1), label="backup history START WAL")
                matched_lsn = hist_start_int == start_int
            except PitrTargetError:
                matched_lsn = False
        if not (matched_label or matched_lsn):
            continue
        if start_m is None or stop_m is None:
            raise PitrWalError(f"Matched .backup history file {entry.name} is missing START/STOP WAL locations")
        hist_start_lsn, hist_start_int = _parse_lsn_int(start_m.group(1), label="backup history START WAL")
        hist_stop_lsn, hist_stop_int = _parse_lsn_int(stop_m.group(1), label="backup history STOP WAL")
        if hist_stop_int < hist_start_int:
            raise PitrWalError(f"Backup history file {entry.name} has STOP WAL earlier than START WAL")
        hist_tl = int(start_m.group(2)[:8], 16)
        if hist_tl != tl:
            raise PitrWalError(f"Backup history timeline {hist_tl} does not match backup_manifest timeline {tl}")
        start_seg = start_m.group(2)
        end_seg = stop_m.group(2)
        start_lsn, start_int = hist_start_lsn, hist_start_int
        if hist_stop_int > end_int:
            end_lsn, end_int = hist_stop_lsn, hist_stop_int
        stop_time_m = _STOP_TIME_RE.search(text_body)
        if stop_time_m is not None:
            stop_time_utc = _parse_pg_backup_history_time(stop_time_m.group(1))
        break

    return BackupConsistencyInfo(
        timeline=tl,
        start_lsn=start_lsn,
        start_lsn_int=start_int,
        end_lsn=end_lsn,
        end_lsn_int=end_int,
        start_segment=start_seg,
        end_segment=end_seg,
        stop_time_utc=stop_time_utc,
    )


def validate_recovery_target(
    *,
    recovery_target_time: str | None = None,
    recovery_target_lsn: str | None = None,
) -> tuple[str, str]:
    """Validate strict PITR recovery target time (UTC ISO-8601) or non-zero LSN without injection."""
    has_time = bool(recovery_target_time and recovery_target_time.strip())
    has_lsn = bool(recovery_target_lsn and recovery_target_lsn.strip())
    if has_time == has_lsn:
        raise PitrTargetError("Specify exactly one of recovery_target_time or recovery_target_lsn")

    if has_time:
        raw_t = str(recovery_target_time).strip()
        if any(ch in raw_t for ch in ("'", '"', "\\", "\n", "\r", ";")):
            raise PitrTargetError("recovery_target_time contains invalid characters")
        normalized = raw_t.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise PitrTargetError("recovery_target_time must be an ISO-8601 UTC timestamp") from exc
        if parsed.tzinfo is None:
            raise PitrTargetError("recovery_target_time must include explicit UTC/timezone offset")
        utc_str = parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f+00")
        return "recovery_target_time", utc_str

    canonical_lsn, _lsn_int = _parse_lsn_int(str(recovery_target_lsn), label="recovery_target_lsn")
    return "recovery_target_lsn", canonical_lsn


def _reject_conflicting_pg_conf(conf_path: Path, *, source_name: str) -> None:
    """Reject any pre-existing conflicting PITR or replication parameter in extracted PG config."""
    if conf_path.is_symlink():
        raise PitrTargetError(f"Extracted {source_name} must not be a symbolic link")
    if not conf_path.is_file():
        return
    try:
        content = conf_path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise PitrTargetError(f"Extracted {source_name} could not be parsed cleanly") from exc

    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped:
            continue
        match = _CONF_ASSIGNMENT_RE.match(stripped)
        if not match:
            continue
        key = match.group(1).strip().lower()
        if key in _CONFLICTING_RECOVERY_KEYS:
            raise PitrTargetError(
                f"Extracted {source_name} line {lineno} contains conflicting PITR/replication parameter: {key}"
            )


def _normalize_posix_member_parts(raw_path: str) -> tuple[str, ...]:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise PitrError(f"Unsafe archive member path in basebackup: {raw_path!r}")
    if raw_path.startswith("/") or (len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha()):
        raise PitrError(f"Absolute archive member path forbidden in basebackup: {raw_path!r}")
    norm = posixpath.normpath(raw_path)
    if norm in {"", "."}:
        return ()
    parts = PurePosixPath(norm).parts
    if any(part in {"..", ""} for part in parts):
        raise PitrError(f"Unsafe archive member traversal in basebackup: {raw_path!r}")
    return parts


def _safe_extract_tar_gz(archive_path: Path, destination_dir: Path) -> None:
    """Safely extract PostgreSQL base.tar.gz rejecting traversal, chained links, and unsafe types."""
    dest_resolved = destination_dir.resolve()
    known_symlinks: set[Path] = set()
    known_targets: dict[Path, Path] = {}

    with tarfile.open(archive_path, mode="r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            if not (member.isdir() or member.isreg() or member.issym() or member.islnk()):
                raise PitrError(f"Unsupported archive entry type in basebackup: {member.name}")
            parts = _normalize_posix_member_parts(member.name)
            if not parts:
                if member.issym() or member.islnk() or member.isreg():
                    raise PitrError("Invalid root entry inside basebackup tar")
                continue

            target = (dest_resolved / Path(*parts)).resolve()
            if target == dest_resolved or not target.is_relative_to(dest_resolved):
                raise PitrError(f"Archive member escapes recovery directory: {member.name}")

            # Ensure no ancestor directory was already created as a symbolic link (blocks intermediate symlink traversal).
            cursor = dest_resolved
            for part in parts[:-1]:
                cursor = cursor / part
                if cursor in known_symlinks or (cursor.exists() and cursor.is_symlink()):
                    raise PitrError(f"Archive member traverses through a symbolic link: {member.name}")

            if member.issym():
                raw_link = member.linkname
                if not raw_link or "\x00" in raw_link or "\\" in raw_link or raw_link.startswith("/"):
                    raise PitrError(f"Unsafe symlink target in basebackup: {member.name} -> {raw_link!r}")
                if len(raw_link) >= 2 and raw_link[1] == ":" and raw_link[0].isalpha():
                    raise PitrError(f"Unsafe drive-letter symlink in basebackup: {member.name}")
                rel_base = posixpath.dirname(posixpath.normpath(member.name))
                joined_rel = posixpath.normpath(
                    posixpath.join(rel_base, raw_link) if rel_base else raw_link
                )
                if joined_rel == ".." or joined_rel.startswith("../") or "\x00" in joined_rel:
                    raise PitrError(f"Symlink escapes recovery directory: {member.name} -> {raw_link}")
                resolved_link = (dest_resolved / Path(*PurePosixPath(joined_rel).parts)).resolve()
                if resolved_link != dest_resolved and not resolved_link.is_relative_to(dest_resolved):
                    raise PitrError(f"Symlink target escapes recovery directory: {member.name}")
                if resolved_link in known_symlinks:
                    raise PitrError(f"Chained symbolic link forbidden in basebackup: {member.name}")
                known_symlinks.add(target)
                known_targets[target] = resolved_link
            elif member.islnk():
                link_parts = _normalize_posix_member_parts(member.linkname)
                if not link_parts:
                    raise PitrError(f"Invalid hardlink target in basebackup: {member.name}")
                resolved_hard = (dest_resolved / Path(*link_parts)).resolve()
                if resolved_hard == dest_resolved or not resolved_hard.is_relative_to(dest_resolved):
                    raise PitrError(f"Hardlink escapes recovery directory: {member.name}")
                if resolved_hard in known_symlinks:
                    raise PitrError(f"Hardlink to symbolic link forbidden in basebackup: {member.name}")
                h_cursor = dest_resolved
                for part in link_parts[:-1]:
                    h_cursor = h_cursor / part
                    if h_cursor in known_symlinks:
                        raise PitrError(f"Hardlink traverses through symlink: {member.name}")

        tf.extractall(path=dest_resolved, members=members, filter="fully_trusted")


def prepare_pitr_recovery(
    *,
    basebackup_manifest_path: Path,
    wal_archive_dir: Path,
    recovery_data_dir: Path,
    recovery_target_time: str | None = None,
    recovery_target_lsn: str | None = None,
    recovery_target_timeline: str | int | None = None,
    private_key: x25519.X25519PrivateKey | None = None,
    container_wal_archive_mount: str | Path | None = None,
    require_wal_checksums: bool = True,
    expected_wal_segment_size: int | None = DEFAULT_WAL_SEGMENT_SIZE_BYTES,
) -> PreparedRecoveryResult:
    """Verify basebackup consistency + WAL archive coverage and stage an isolated PITR PGDATA."""
    if recovery_data_dir.is_symlink():
        raise PitrTargetError("Recovery PGDATA directory must not be a symbolic link")
    resolved_pgdata = recovery_data_dir.resolve()
    if resolved_pgdata.name == "data" and resolved_pgdata.parent.name == "postgresql":
        raise PitrTargetError("Refusing live /var/lib/postgresql/data target for PITR recovery")
    if resolved_pgdata.exists():
        if not resolved_pgdata.is_dir():
            raise PitrTargetError("Recovery target path must be an empty directory")
        if any(resolved_pgdata.iterdir()):
            raise PitrTargetError("Refusing to recover into non-empty PITR PGDATA directory")
    else:
        resolved_pgdata.mkdir(parents=True, mode=0o700)

    target_key, target_val = validate_recovery_target(
        recovery_target_time=recovery_target_time,
        recovery_target_lsn=recovery_target_lsn,
    )

    tmp_tar_dir = Path(tempfile.mkdtemp(prefix=".p072-pitr-unpack-"))
    try:
        dec_tar = tmp_tar_dir / "base.tar.gz"
        manifest_doc, source_tar = verify_basebackup(
            basebackup_manifest_path,
            private_key=private_key,
            decrypted_tar_out=dec_tar,
        )
        pg_manifest_path = basebackup_manifest_path.resolve().parent / str(manifest_doc["pg_manifest_filename"])
        consistency = validate_basebackup_consistency(
            pg_manifest_path,
            basebackup_id=str(manifest_doc["basebackup_id"]),
            wal_archive_dir=wal_archive_dir,
            expected_segment_size=expected_wal_segment_size,
        )

        seg_bytes = (
            expected_wal_segment_size
            if expected_wal_segment_size and expected_wal_segment_size > 0
            else DEFAULT_WAL_SEGMENT_SIZE_BYTES
        )
        req_end_seg = consistency.end_segment
        if target_key == "recovery_target_lsn":
            _, target_lsn_int = _parse_lsn_int(target_val, label="recovery_target_lsn")
            if target_lsn_int < consistency.end_lsn_int:
                raise PitrTargetError(
                    f"recovery_target_lsn {target_val} precedes basebackup consistency point {consistency.end_lsn}"
                )
            req_end_seg = max(
                consistency.end_segment,
                _lsn_to_wal_segment(consistency.timeline, target_lsn_int, segment_size=seg_bytes),
            )
        else:
            parsed_target_dt = datetime.strptime(target_val, "%Y-%m-%d %H:%M:%S.%f+00").replace(tzinfo=timezone.utc)
            min_boundary_dt = consistency.stop_time_utc
            if min_boundary_dt is None:
                raw_created = str(manifest_doc.get("created_at_utc", "")).strip()
                if raw_created.endswith("Z"):
                    min_boundary_dt = datetime.fromisoformat(raw_created.replace("Z", "+00:00"))
            if min_boundary_dt is not None and parsed_target_dt < min_boundary_dt:
                raise PitrTargetError(
                    "recovery_target_time precedes the basebackup valid consistency boundary"
                )

        wal_inventory = verify_wal_archive(
            wal_archive_dir,
            require_checksums=require_wal_checksums,
            expected_segment_size=expected_wal_segment_size,
            min_start_segment=consistency.start_segment,
            min_end_segment=req_end_seg,
        )
        if wal_inventory.segment_count == 0:
            raise PitrWalError("WAL archive contains zero archived WAL segments for PITR replay")

        validated_timeline = validate_recovery_target_timeline(
            recovery_target_timeline,
            available_timelines=wal_inventory.timelines,
            basebackup_timeline=consistency.timeline,
        )
        _safe_extract_tar_gz(source_tar, resolved_pgdata)
    finally:
        shutil.rmtree(tmp_tar_dir, ignore_errors=True)

    # Detect and fail closed on any pre-existing signals or conflicting auto/primary PG recovery config.
    for forbidden_signal in ("standby.signal", "recovery.signal"):
        sig_candidate = resolved_pgdata / forbidden_signal
        if sig_candidate.exists() or sig_candidate.is_symlink():
            raise PitrTargetError(
                f"Extracted basebackup already contains conflicting recovery state: {forbidden_signal}"
            )
    _reject_conflicting_pg_conf(resolved_pgdata / "postgresql.auto.conf", source_name="postgresql.auto.conf")
    _reject_conflicting_pg_conf(resolved_pgdata / "postgresql.conf", source_name="postgresql.conf")

    archive_mount = (
        container_wal_archive_mount.as_posix()
        if isinstance(container_wal_archive_mount, Path)
        else (container_wal_archive_mount or wal_inventory.archive_dir.as_posix())
    )
    if any(ch in archive_mount for ch in ("'", '"', "\n", "\r", ";")):
        raise PitrTargetError("Invalid characters in WAL archive mount path")

    # Checksum-verifying POSIX restore_command (single quotes forbidden inside postgresql.conf literal).
    if require_wal_checksums:
        restore_cmd = (
            f'SRC="{archive_mount}/%f"; CHK="${{SRC}}.sha256"; '
            'test -f "$SRC" && test -f "$CHK" && '
            '[ "$(cut -d" " -f1 "$CHK")" = "$(sha256sum "$SRC" | cut -d" " -f1)" ] && '
            'cp "$SRC" %p'
        )
    else:
        restore_cmd = f'SRC="{archive_mount}/%f"; test -f "$SRC" && cp "$SRC" %p'

    # Write strict PITR config and load via both postgresql.conf and postgresql.auto.conf (highest precedence).
    pitr_conf_path = resolved_pgdata / "p072_pitr_recovery.conf"
    conf_lines = [
        "# Generated by Permission Monitor Task 5D.12D PITR recovery preparation",
        "archive_mode = off",
        "archive_command = ''",
        f"restore_command = '{restore_cmd}'",
        f"{target_key} = '{target_val}'",
        f"recovery_target_timeline = '{validated_timeline}'",
        "recovery_target_inclusive = true",
        "recovery_target_action = 'promote'",
    ]
    conf_payload = "\n".join(conf_lines) + "\n"
    pitr_conf_path.write_text(conf_payload, encoding="utf-8", newline="\n")

    pg_conf = resolved_pgdata / "postgresql.conf"
    existing_conf = pg_conf.read_text(encoding="utf-8") if pg_conf.is_file() else ""
    include_directive = "include_if_exists = 'p072_pitr_recovery.conf'"
    if include_directive not in existing_conf:
        pg_conf.write_text(
            existing_conf.rstrip("\n") + "\n" + include_directive + "\n",
            encoding="utf-8",
            newline="\n",
        )

    # Also append our explicit PITR settings to postgresql.auto.conf so ALTER SYSTEM cannot supersede them.
    auto_conf = resolved_pgdata / "postgresql.auto.conf"
    existing_auto = auto_conf.read_text(encoding="utf-8") if auto_conf.is_file() else ""
    auto_block = (
        existing_auto.rstrip("\n")
        + ("\n" if existing_auto.strip() else "")
        + conf_payload
    )
    auto_conf.write_text(auto_block, encoding="utf-8", newline="\n")

    signal_path = resolved_pgdata / "recovery.signal"
    signal_path.write_text("", encoding="utf-8")

    return PreparedRecoveryResult(
        basebackup_id=str(manifest_doc["basebackup_id"]),
        recovery_data_dir=resolved_pgdata,
        wal_archive_dir=wal_inventory.archive_dir,
        recovery_target_type=target_key,
        recovery_target_value=target_val,
        recovery_target_timeline=validated_timeline,
        consistency_lsn=consistency.end_lsn,
        config_file=pitr_conf_path,
        signal_file=signal_path,
        wal_segments_verified=wal_inventory.segment_count,
    )


def verify_pitr_promoted_database(
    *,
    database_url: str,
    target_mode: str = "container",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    allow_non_disposable_restore: bool | str | None = None,
    alembic_ini_path: Path | None = None,
    checkpoint_store: object | None = None,
) -> tuple[str, bool, dict[str, int], bool | None, str | None, str]:
    """Validate destination BEFORE connecting, confirm promotion, and verify schema/FK/Alembic/audit chain."""
    validate_restore_database_url(
        database_url,
        target_mode=target_mode,
        container_host=container_host,
        container_port=container_port,
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
        allow_non_disposable_restore=allow_non_disposable_restore,
    )
    resolved_ssl_mode: str | None = None
    resolved_ssl_cert: Path | None = None
    if target_mode == "container":
        resolved_ssl_mode, resolved_ssl_cert = _resolve_container_ssl_settings(
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            mode_env_name="P072_RESTORE_SSL_MODE",
            cert_env_name="P072_RESTORE_SSL_ROOT_CERT_FILE",
        )
    engine = (
        make_engine(database_url, ssl_mode=resolved_ssl_mode, ssl_root_cert_file=resolved_ssl_cert)
        if resolved_ssl_mode is not None
        else make_engine(database_url)
    )
    try:
        with engine.connect() as conn:
            in_recovery = conn.execute(text("SELECT pg_is_in_recovery()")).scalar_one()
            if in_recovery:
                raise BackupRestoreError("PITR cluster is still in recovery (not yet promoted)")
            lsn = str(conn.execute(text("SELECT pg_current_wal_lsn()::text")).scalar_one())
    finally:
        engine.dispose()

    alembic_rev, alembic_ok, counts, audit_ok, audit_msg = verify_restored_database(
        database_url=database_url,
        target_mode=target_mode,
        container_host=container_host,
        container_port=container_port,
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
        allow_non_disposable_restore=allow_non_disposable_restore,
        alembic_ini_path=alembic_ini_path,
        checkpoint_store=checkpoint_store,
    )
    return alembic_rev, alembic_ok, counts, audit_ok, audit_msg, lsn


_DISPOSABLE_DOCKER_NAME_RE = re.compile(r"^p072_5d12[a-z0-9_]+$")
_PROTECTED_DOCKER_TOKENS = (
    "project072",
    "etasp",
    "xotic",
    "django",
    "postgres_db",
    "redis_cache",
    "pgbouncer",
    "mautic",
    "tectranz",
    "t124",
    "interceptor",
    "lms",
    "modest_mcclintock",
    "bridge",
    "host",
    "none",
)


def _validate_disposable_docker_resource_name(name: str, *, kind: str) -> str:
    cleaned = str(name).strip()
    lowered = cleaned.lower()
    if any(tok in lowered for tok in _PROTECTED_DOCKER_TOKENS):
        raise PitrTargetError(
            f"Refusing to remove protected or live Docker {kind}: {cleaned}"
        )
    if not _DISPOSABLE_DOCKER_NAME_RE.fullmatch(cleaned):
        raise PitrTargetError(
            f"Disposable Docker {kind} name must start with 'p072_5d12': {cleaned}"
        )
    return cleaned


def cleanup_disposable_docker_resources(
    *,
    containers: Sequence[str] = (),
    named_volumes: Sequence[str] = (),
    networks: Sequence[str] = (),
    docker_executable: str = "docker",
    runner: Callable[..., Any] | None = None,
) -> dict[str, list[str]]:
    """Remove only exact disposable containers (-fv for anonymous PGDATA volumes), named volumes, and networks."""
    validated_containers = [
        _validate_disposable_docker_resource_name(c, kind="container") for c in containers
    ]
    validated_volumes = [
        _validate_disposable_docker_resource_name(v, kind="volume") for v in named_volumes
    ]
    validated_networks = [
        _validate_disposable_docker_resource_name(n, kind="network") for n in networks
    ]

    exec_fn = runner or (
        lambda cmd: subprocess.run(cmd, capture_output=True, text=True, check=False)
    )
    removed: dict[str, list[str]] = {"containers": [], "volumes": [], "networks": []}

    for cname in validated_containers:
        proc = exec_fn([docker_executable, "rm", "-fv", cname])
        if getattr(proc, "returncode", 1) == 0:
            removed["containers"].append(cname)

    for vname in validated_volumes:
        proc = exec_fn([docker_executable, "volume", "rm", vname])
        if getattr(proc, "returncode", 1) == 0:
            removed["volumes"].append(vname)

    for net_name in validated_networks:
        proc = exec_fn([docker_executable, "network", "rm", net_name])
        if getattr(proc, "returncode", 1) == 0:
            removed["networks"].append(net_name)

    return removed
