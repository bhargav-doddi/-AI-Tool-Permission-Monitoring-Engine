"""Operational backup monitoring, shared locking, path safety, and health evaluation."""
from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any

from .backup import BackupError, _atomic_write_json, _scrub_secret_text

MONITORING_STATE_VERSION = 1
_PROCESS_OP_LOCKS: dict[str, threading.Lock] = {}
_PROCESS_OP_LOCKS_GUARD = threading.Lock()
_LOCK_FILENAME = ".p072-backup-ops.lock"

_CREDENTIAL_PATTERN_RE = re.compile(
    r"(?i)"
    r"(?:postgresql(?:\+\w+)?://[^\s\"']+|"
    r"rediss?://[^\s\"']+|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|"
    r"(?:password|passwd|secret|token|private_key)\s*[=:]\s*[^\s,;\"']+)"
)


def utc_now_iso(now: datetime | None = None) -> str:
    """Return canonical UTC ISO-8601 timestamp ending with Z."""
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def parse_utc_iso(raw_ts: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp cleanly."""
    cleaned = str(raw_ts).strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        raise BackupError(f"Timestamp must include timezone offset: {raw_ts!r}")
    return parsed.astimezone(timezone.utc)


def sanitize_monitoring_text(text: str | None, *secrets: str | None) -> str | None:
    """Scrub secret values, DSNs, credentials, and private key blocks from logs/status."""
    if text is None:
        return None
    scrubbed = _scrub_secret_text(str(text), *secrets)
    scrubbed = _CREDENTIAL_PATTERN_RE.sub("<REDACTED>", scrubbed)
    return scrubbed[:1000]


def validate_safe_directory(path: Path, *, label: str = "directory", create: bool = False) -> Path:
    """Validate that a directory and its ancestors inside creation do not use symlinks."""
    if path.is_symlink():
        raise BackupError(f"{label} must not be a symbolic link")
    if create:
        path.mkdir(parents=True, exist_ok=True)
    if not path.is_dir():
        raise BackupError(f"{label} must be an existing directory")
    resolved = path.resolve()
    if resolved.is_symlink():
        raise BackupError(f"Resolved {label} must not be a symbolic link")
    return resolved


def resolve_contained_path(base_dir: Path, target_path: Path, *, label: str = "path") -> Path:
    """Verify target_path is non-symlink and strictly contained inside base_dir."""
    base_resolved = validate_safe_directory(base_dir, label="backup root", create=False)
    if target_path.is_symlink():
        raise BackupError(f"Refusing symlink {label}: {target_path.name}")
    # Check intermediate path parts relative to base if target is under base syntactically.
    candidate = target_path if target_path.is_absolute() else (base_resolved / target_path)
    if not candidate.is_absolute():
        raise BackupError(f"{label} could not be resolved safely")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(base_resolved):
        raise BackupError(f"Refusing {label} outside configured backup root")
    rel = resolved.relative_to(base_resolved)
    cur = base_resolved
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise BackupError(f"Refusing intermediate symlink in {label}: {part}")
    return resolved


@contextmanager
def acquire_backup_operation_lock(
    lock_dir: Path,
    *,
    non_blocking: bool = False,
) -> Generator[None, None, None]:
    """Serialize concurrent backup, retention, and scheduler runs using in-process + OS file locks."""
    resolved_dir = validate_safe_directory(lock_dir, label="lock directory", create=True)
    lock_path = resolved_dir / _LOCK_FILENAME
    if lock_path.is_symlink():
        raise BackupError("Backup operation lock file must not be a symbolic link")

    lock_key = os.path.normcase(str(resolved_dir))
    with _PROCESS_OP_LOCKS_GUARD:
        proc_lock = _PROCESS_OP_LOCKS.get(lock_key)
        if proc_lock is None:
            proc_lock = threading.Lock()
            _PROCESS_OP_LOCKS[lock_key] = proc_lock

    acquired = proc_lock.acquire(blocking=not non_blocking)
    if not acquired:
        raise BackupError("Concurrent backup or retention operation is already running")

    try:
        if lock_path.is_symlink():
            raise BackupError("Backup operation lock file must not be a symbolic link")
        with lock_path.open("a+b") as handle:
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt

                mode = msvcrt.LK_NBLCK if non_blocking else msvcrt.LK_LOCK
                try:
                    msvcrt.locking(handle.fileno(), mode, 1)
                except OSError as exc:
                    raise BackupError("Concurrent backup operation lock contention detected") from exc
                try:
                    yield
                finally:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if non_blocking else 0)
                try:
                    fcntl.flock(handle.fileno(), flags)
                except OSError as exc:
                    raise BackupError("Concurrent backup operation lock contention detected") from exc
                try:
                    yield
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    finally:
        proc_lock.release()


def _default_state() -> dict[str, Any]:
    return {
        "version": MONITORING_STATE_VERSION,
        "updated_at_utc": None,
        "last_successful_backup": None,
        "last_failed_backup": None,
        "last_backup_duration_seconds": None,
        "last_backup_size_bytes": None,
        "backup_verification_status": {
            "status": "unknown",
            "checked_at_utc": None,
            "verified_count": 0,
            "failed_count": 0,
            "error": None,
        },
        "wal_archive_health": {
            "status": "unknown",
            "checked_at_utc": None,
            "segment_count": 0,
            "earliest_segment": None,
            "latest_segment": None,
            "contiguous": None,
            "total_bytes": 0,
            "error": None,
        },
        "audit_ledger_replication_status": {
            "status": "unknown",
            "checked_at_utc": None,
            "last_backup_id": None,
            "uploaded_keys": [],
            "worm_immutable_count": 0,
            "checkpoint_count": None,
            "error": None,
        },
        "retention_status": {
            "status": "unknown",
            "last_run_at_utc": None,
            "dry_run": True,
            "retained_count": 0,
            "expired_count": 0,
            "held_unverified_count": 0,
            "pitr_protected_count": 0,
            "worm_protected_count": 0,
            "error": None,
        },
        "restore_drill_status": {
            "status": "unknown",
            "last_run_at_utc": None,
            "duration_seconds": None,
            "alembic_checked": None,
            "audit_chain_verified": None,
            "target": None,
            "error": None,
        },
        "scheduler_health": {
            "enabled": False,
            "running": False,
            "timezone": "UTC",
            "last_tick_at_utc": None,
            "registered_jobs": [],
            "active_jobs": [],
            "consecutive_failures": 0,
            "shutdown_requested": False,
        },
        "pending_retries": [],
    }


class BackupMonitoringStore:
    """Thread/process-safe persistent operational monitoring state and execution history."""

    def __init__(self, staging_root: Path) -> None:
        self.staging_root = validate_safe_directory(staging_root, label="staging root", create=True)
        self.monitoring_dir = validate_safe_directory(
            self.staging_root / "monitoring", label="monitoring directory", create=True
        )
        self.state_path = self.monitoring_dir / "monitoring_state.json"
        self.history_path = self.monitoring_dir / "execution_history.jsonl"

    def _read_state_unlocked(self) -> dict[str, Any]:
        if self.state_path.is_symlink():
            raise BackupError("Monitoring state file must not be a symbolic link")
        if not self.state_path.is_file():
            return _default_state()
        try:
            loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupError("Monitoring state file is malformed") from exc
        if not isinstance(loaded, dict):
            raise BackupError("Monitoring state JSON must be an object")
        merged = _default_state()
        merged.update(loaded)
        return merged

    def _write_state_unlocked(self, state: dict[str, Any]) -> None:
        if self.state_path.is_symlink():
            raise BackupError("Monitoring state file must not be a symbolic link")
        fd, tmp_name = tempfile.mkstemp(prefix=".p072-mon-", dir=str(self.monitoring_dir))
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            _atomic_write_json(tmp_path, self.state_path, state)
        finally:
            tmp_path.unlink(missing_ok=True)

    def _append_history_unlocked(self, record: dict[str, Any]) -> None:
        if self.history_path.is_symlink():
            raise BackupError("Monitoring history file must not be a symbolic link")
        line = json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n"
        with self.history_path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def load_state(self) -> dict[str, Any]:
        with acquire_backup_operation_lock(self.monitoring_dir):
            return self._read_state_unlocked()

    def load_history(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        with acquire_backup_operation_lock(self.monitoring_dir):
            if self.history_path.is_symlink():
                raise BackupError("Monitoring history file must not be a symbolic link")
            if not self.history_path.is_file():
                return []
            lines = [ln for ln in self.history_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            out: list[dict[str, Any]] = []
            for ln in lines[-limit:]:
                out.append(json.loads(ln))
            return out

    def update_state(self, mutator) -> dict[str, Any]:
        with acquire_backup_operation_lock(self.monitoring_dir):
            state = self._read_state_unlocked()
            mutator(state)
            state["updated_at_utc"] = utc_now_iso()
            self._write_state_unlocked(state)
            return state

    def record_job_execution(
        self,
        *,
        run_id: str,
        job_name: str,
        job_type: str,
        slot_key: str,
        status: str,
        started_at_utc: str,
        completed_at_utc: str,
        duration_seconds: float,
        attempt: int = 1,
        size_bytes: int | None = None,
        backup_id: str | None = None,
        coordination_id: str | None = None,
        details: dict[str, Any] | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
    ) -> dict[str, Any]:
        safe_error = sanitize_monitoring_text(error_message)
        history_entry = {
            "run_id": run_id,
            "job_name": job_name,
            "job_type": job_type,
            "slot_key": slot_key,
            "status": status,
            "attempt": attempt,
            "started_at_utc": started_at_utc,
            "completed_at_utc": completed_at_utc,
            "duration_seconds": round(float(duration_seconds), 3),
            "size_bytes": size_bytes,
            "backup_id": backup_id,
            "coordination_id": coordination_id,
            "error_type": error_type,
            "error_message": safe_error,
        }

        def _mutate(state: dict[str, Any]) -> None:
            info = details or {}
            if status == "succeeded":
                if job_type in {"postgres_backup", "coordinated_backup"}:
                    state["last_successful_backup"] = {
                        "job_name": job_name,
                        "job_type": job_type,
                        "backup_id": backup_id,
                        "coordination_id": coordination_id,
                        "completed_at_utc": completed_at_utc,
                        "duration_seconds": round(float(duration_seconds), 3),
                        "size_bytes": size_bytes,
                        "verified": bool(info.get("verified", True)),
                    }
                    state["last_backup_duration_seconds"] = round(float(duration_seconds), 3)
                    state["last_backup_size_bytes"] = size_bytes
                    if job_type == "coordinated_backup":
                        uploaded = [str(k) for k in info.get("uploaded_keys", [])]
                        worm_cnt = sum(1 for k in uploaded if k.startswith("ledger/"))
                        state["audit_ledger_replication_status"] = {
                            "status": "replicated" if worm_cnt > 0 else "staged_local",
                            "checked_at_utc": completed_at_utc,
                            "last_backup_id": info.get("ledger_backup_id"),
                            "uploaded_keys": uploaded,
                            "worm_immutable_count": worm_cnt,
                            "checkpoint_count": info.get("checkpoint_count"),
                            "error": None,
                        }
                elif job_type == "wal_verify":
                    state["wal_archive_health"] = {
                        "status": "healthy" if info.get("contiguous") else "degraded",
                        "checked_at_utc": completed_at_utc,
                        "segment_count": int(info.get("segment_count", 0)),
                        "earliest_segment": info.get("earliest_segment"),
                        "latest_segment": info.get("latest_segment"),
                        "contiguous": bool(info.get("contiguous", False)),
                        "total_bytes": int(info.get("total_bytes", 0)),
                        "error": None,
                    }
                elif job_type == "inventory_verify":
                    failed_cnt = int(info.get("failed_count", 0))
                    state["backup_verification_status"] = {
                        "status": "verified" if failed_cnt == 0 else "degraded",
                        "checked_at_utc": completed_at_utc,
                        "verified_count": int(info.get("verified_count", 0)),
                        "failed_count": failed_cnt,
                        "error": None if failed_cnt == 0 else f"{failed_cnt} backup artifact(s) failed verification",
                    }
                elif job_type == "restore_drill":
                    state["restore_drill_status"] = {
                        "status": "succeeded",
                        "last_run_at_utc": completed_at_utc,
                        "duration_seconds": round(float(duration_seconds), 3),
                        "alembic_checked": info.get("alembic_checked"),
                        "audit_chain_verified": info.get("audit_chain_verified"),
                        "target": info.get("target"),
                        "error": None,
                    }
            elif status == "failed":
                if job_type in {"postgres_backup", "coordinated_backup"}:
                    state["last_failed_backup"] = {
                        "job_name": job_name,
                        "job_type": job_type,
                        "failed_at_utc": completed_at_utc,
                        "duration_seconds": round(float(duration_seconds), 3),
                        "error_type": error_type,
                        "error_message": safe_error,
                    }
                elif job_type == "wal_verify":
                    state["wal_archive_health"] = {
                        "status": "failed",
                        "checked_at_utc": completed_at_utc,
                        "segment_count": 0,
                        "earliest_segment": None,
                        "latest_segment": None,
                        "contiguous": False,
                        "total_bytes": 0,
                        "error": safe_error,
                    }
                elif job_type == "inventory_verify":
                    state["backup_verification_status"] = {
                        "status": "failed",
                        "checked_at_utc": completed_at_utc,
                        "verified_count": 0,
                        "failed_count": 1,
                        "error": safe_error,
                    }
                elif job_type == "restore_drill":
                    state["restore_drill_status"] = {
                        "status": "failed",
                        "last_run_at_utc": completed_at_utc,
                        "duration_seconds": round(float(duration_seconds), 3),
                        "alembic_checked": False,
                        "audit_chain_verified": False,
                        "target": info.get("target"),
                        "error": safe_error,
                    }

        with acquire_backup_operation_lock(self.monitoring_dir):
            state = self._read_state_unlocked()
            _mutate(state)
            state["updated_at_utc"] = utc_now_iso()
            self._append_history_unlocked(history_entry)
            self._write_state_unlocked(state)
            return state

    def record_retention_result(
        self,
        *,
        run_at_utc: str,
        dry_run: bool,
        retained_count: int,
        expired_count: int,
        held_unverified_count: int,
        pitr_protected_count: int,
        worm_protected_count: int,
        error_message: str | None = None,
    ) -> dict[str, Any]:
        safe_err = sanitize_monitoring_text(error_message)

        def _mutate(state: dict[str, Any]) -> None:
            state["retention_status"] = {
                "status": "failed" if safe_err else ("dry_run_ok" if dry_run else "applied"),
                "last_run_at_utc": run_at_utc,
                "dry_run": dry_run,
                "retained_count": retained_count,
                "expired_count": expired_count,
                "held_unverified_count": held_unverified_count,
                "pitr_protected_count": pitr_protected_count,
                "worm_protected_count": worm_protected_count,
                "error": safe_err,
            }

        return self.update_state(_mutate)


def evaluate_backup_health(
    state: dict[str, Any],
    *,
    max_backup_age_hours: float = 26.0,
    max_wal_age_minutes: float = 15.0,
    max_drill_age_days: float = 14.0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compute operational readiness, SLA alerts, and sanitized summary metrics."""
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    alerts: list[dict[str, str]] = []

    last_ok = state.get("last_successful_backup")
    last_fail = state.get("last_failed_backup")
    wal = state.get("wal_archive_health") or {}
    ver = state.get("backup_verification_status") or {}
    drill = state.get("restore_drill_status") or {}
    ledger_rep = state.get("audit_ledger_replication_status") or {}
    retention = state.get("retention_status") or {}
    scheduler = state.get("scheduler_health") or {}
    pending_retries = list(state.get("pending_retries") or [])

    backup_age_seconds: float | None = None
    if not isinstance(last_ok, dict) or not last_ok.get("completed_at_utc"):
        alerts.append({
            "severity": "critical",
            "code": "no_successful_backup",
            "message": "No successful PostgreSQL backup has been recorded",
        })
    else:
        ok_dt = parse_utc_iso(str(last_ok["completed_at_utc"]))
        backup_age_seconds = max(0.0, (current - ok_dt).total_seconds())
        if backup_age_seconds > max_backup_age_hours * 3600.0:
            alerts.append({
                "severity": "critical",
                "code": "backup_stale",
                "message": f"Last successful backup exceeds max age ({max_backup_age_hours}h)",
            })
        if isinstance(last_fail, dict) and last_fail.get("failed_at_utc"):
            fail_dt = parse_utc_iso(str(last_fail["failed_at_utc"]))
            if fail_dt > ok_dt:
                alerts.append({
                    "severity": "critical",
                    "code": "latest_backup_failed",
                    "message": "Most recent backup attempt failed after the last success",
                })

    if wal.get("status") == "failed":
        alerts.append({
            "severity": "critical",
            "code": "wal_archive_failed",
            "message": sanitize_monitoring_text(wal.get("error")) or "WAL archive check failed",
        })
    elif wal.get("status") == "degraded" or wal.get("contiguous") is False:
        alerts.append({
            "severity": "critical",
            "code": "wal_archive_non_contiguous",
            "message": "WAL archive continuity check reported missing segments",
        })
    elif wal.get("checked_at_utc"):
        wal_age = max(0.0, (current - parse_utc_iso(str(wal["checked_at_utc"]))).total_seconds())
        if wal_age > max_wal_age_minutes * 60.0:
            alerts.append({
                "severity": "warning",
                "code": "wal_check_stale",
                "message": f"WAL verification exceeds {max_wal_age_minutes}m interval",
            })

    if int(ver.get("failed_count", 0)) > 0 or ver.get("status") == "failed":
        alerts.append({
            "severity": "critical",
            "code": "backup_verification_failed",
            "message": sanitize_monitoring_text(ver.get("error")) or "Backup inventory verification failed",
        })

    if drill.get("status") == "failed":
        alerts.append({
            "severity": "critical",
            "code": "restore_drill_failed",
            "message": sanitize_monitoring_text(drill.get("error")) or "Latest restore drill failed",
        })
    elif drill.get("last_run_at_utc"):
        drill_age_days = max(0.0, (current - parse_utc_iso(str(drill["last_run_at_utc"]))).total_seconds()) / 86400.0
        if drill_age_days > max_drill_age_days:
            alerts.append({
                "severity": "warning",
                "code": "restore_drill_stale",
                "message": f"Restore drill is older than {max_drill_age_days} days",
            })

    if retention.get("status") == "failed":
        alerts.append({
            "severity": "warning",
            "code": "retention_failed",
            "message": sanitize_monitoring_text(retention.get("error")) or "Retention run reported an error",
        })

    if int(scheduler.get("consecutive_failures", 0)) > 0:
        alerts.append({
            "severity": "warning",
            "code": "scheduler_failures",
            "message": f"Scheduler consecutive failures={scheduler.get('consecutive_failures')}",
        })

    if pending_retries:
        alerts.append({
            "severity": "warning",
            "code": "pending_retries",
            "message": f"{len(pending_retries)} backup job retry attempt(s) pending",
        })

    has_critical = any(a["severity"] == "critical" for a in alerts)
    has_warning = any(a["severity"] == "warning" for a in alerts)
    if state.get("updated_at_utc") is None:
        overall_status = "unconfigured"
    elif has_critical:
        overall_status = "unhealthy"
    elif has_warning:
        overall_status = "degraded"
    else:
        overall_status = "healthy"

    enriched_ok = dict(last_ok) if isinstance(last_ok, dict) else None
    if enriched_ok is not None:
        enriched_ok["age_seconds"] = round(backup_age_seconds, 1) if backup_age_seconds is not None else None

    return {
        "generated_at_utc": utc_now_iso(current),
        "overall_status": overall_status,
        "ready": overall_status in {"healthy", "degraded"},
        "alerts": alerts,
        "last_successful_backup": enriched_ok,
        "last_failed_backup": last_fail,
        "last_backup_duration_seconds": state.get("last_backup_duration_seconds"),
        "last_backup_size_bytes": state.get("last_backup_size_bytes"),
        "backup_verification_status": ver,
        "wal_archive_health": wal,
        "audit_ledger_replication_status": ledger_rep,
        "retention_status": retention,
        "restore_drill_status": drill,
        "scheduler_health": scheduler,
        "pending_retries": pending_retries,
    }


def _read_status_snapshot_from_file(status_file: Path | None) -> dict[str, Any] | None:
    if status_file is None or status_file.is_symlink() or not status_file.is_file():
        return None
    doc = json.loads(status_file.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return None
    if "overall_status" in doc and "ready" in doc:
        return doc
    return evaluate_backup_health(doc)


def render_backup_health_probe(status_file: Path | None) -> tuple[int, dict[str, Any]]:
    """Return unauthenticated minimal probe without leaking backup IDs, paths, or errors."""
    if status_file is None:
        return 503, {"status": "unconfigured", "ready": False}
    try:
        report = _read_status_snapshot_from_file(status_file)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, BackupError):
        return 503, {"status": "unhealthy", "ready": False}
    if report is None:
        return 503, {"status": "unconfigured", "ready": False}
    status_val = str(report.get("overall_status", "unhealthy"))
    ready = bool(report.get("ready", False))
    return (200 if ready else 503), {"status": status_val, "ready": ready}


def render_admin_backup_summary(status_file: Path | None) -> dict[str, Any]:
    """Return scrubbed backup monitoring summary for authenticated Admin operators."""
    if status_file is None:
        return {
            "configured": False,
            "overall_status": "unconfigured",
            "ready": False,
            "alerts": [],
        }
    try:
        report = _read_status_snapshot_from_file(status_file)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, BackupError):
        return {
            "configured": True,
            "overall_status": "unhealthy",
            "ready": False,
            "alerts": [{"severity": "critical", "code": "status_unreadable", "message": "Monitoring status file is invalid"}],
        }
    if report is None:
        return {
            "configured": True,
            "overall_status": "unconfigured",
            "ready": False,
            "alerts": [],
        }
    return {"configured": True, **report}
