"""Disabled-by-default automated scheduler for Permission Monitor backup, verification, and DR jobs."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .backup import BackupError, _atomic_write_json, _is_strict_int
from .backup_monitoring import (
    BackupMonitoringStore,
    acquire_backup_operation_lock,
    parse_utc_iso,
    sanitize_monitoring_text,
    utc_now_iso,
    validate_safe_directory,
)

logger = logging.getLogger("permission_monitor.storage.backup_scheduler")

VALID_JOB_TYPES = frozenset({
    "postgres_backup",
    "coordinated_backup",
    "wal_verify",
    "inventory_verify",
    "restore_drill",
    "retention_evaluate",
})
VALID_CADENCES = frozenset({"interval", "daily", "weekly", "monthly"})


class BackupSchedulerError(BackupError):
    """Raised on invalid scheduler configuration, duplicate job definitions, or lock conflicts."""


@dataclass(frozen=True)
class JobRunResult:
    status: str = "succeeded"  # "succeeded" | "skipped_overlap" | "skipped_duplicate"
    backup_id: str | None = None
    coordination_id: str | None = None
    size_bytes: int | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ScheduleRule:
    name: str
    job_type: str
    cadence: str = "daily"  # "interval" | "daily" | "weekly" | "monthly"
    timezone_name: str = "UTC"
    interval_seconds: int | None = None
    hour: int = 2
    minute: int = 0
    weekday: int | None = None  # 0=Monday .. 6=Sunday
    day_of_month: int | None = None  # 1..28
    max_retries: int = 2
    initial_backoff_seconds: float = 30.0
    max_backoff_seconds: float = 600.0
    backoff_multiplier: float = 2.0
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise BackupSchedulerError("Scheduled job name must be non-empty")
        if self.job_type not in VALID_JOB_TYPES:
            raise BackupSchedulerError(f"Unsupported scheduled job_type: {self.job_type!r}")
        if self.cadence not in VALID_CADENCES:
            raise BackupSchedulerError(f"Unsupported schedule cadence: {self.cadence!r}")
        try:
            ZoneInfo(self.timezone_name)
        except ZoneInfoNotFoundError as exc:
            raise BackupSchedulerError(f"Invalid schedule timezone: {self.timezone_name!r}") from exc

        if self.cadence == "interval":
            if not _is_strict_int(self.interval_seconds) or int(self.interval_seconds) < 1:
                raise BackupSchedulerError("interval cadence requires interval_seconds >= 1")
        else:
            if not _is_strict_int(self.hour) or not 0 <= self.hour <= 23:
                raise BackupSchedulerError("Schedule hour must be between 0 and 23")
            if not _is_strict_int(self.minute) or not 0 <= self.minute <= 59:
                raise BackupSchedulerError("Schedule minute must be between 0 and 59")
            if self.cadence == "weekly":
                if not _is_strict_int(self.weekday) or not 0 <= int(self.weekday) <= 6:
                    raise BackupSchedulerError("weekly cadence requires weekday between 0 (Mon) and 6 (Sun)")
            if self.cadence == "monthly":
                if not _is_strict_int(self.day_of_month) or not 1 <= int(self.day_of_month) <= 28:
                    raise BackupSchedulerError("monthly cadence requires day_of_month between 1 and 28")

        if not _is_strict_int(self.max_retries) or self.max_retries < 0 or self.max_retries > 10:
            raise BackupSchedulerError("max_retries must be between 0 and 10")
        if self.initial_backoff_seconds <= 0 or self.max_backoff_seconds < self.initial_backoff_seconds:
            raise BackupSchedulerError("Bounded backoff values must satisfy 0 < initial <= max")
        if self.backoff_multiplier < 1.0:
            raise BackupSchedulerError("backoff_multiplier must be >= 1.0")


def compute_due_slot(rule: ScheduleRule, now: datetime) -> tuple[str, datetime]:
    """Compute the latest active deterministic schedule slot key (UTC ISO) for `now`."""
    current_utc = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
    if rule.cadence == "interval":
        interval = int(rule.interval_seconds or 1)
        epoch = int(current_utc.timestamp())
        slot_epoch = (epoch // interval) * interval
        slot_utc = datetime.fromtimestamp(slot_epoch, tz=timezone.utc)
        return utc_now_iso(slot_utc), slot_utc

    tz = ZoneInfo(rule.timezone_name)
    local_now = current_utc.astimezone(tz)

    if rule.cadence == "daily":
        candidate_local = local_now.replace(hour=rule.hour, minute=rule.minute, second=0, microsecond=0)
        if candidate_local > local_now:
            candidate_local -= timedelta(days=1)
        slot_utc = candidate_local.astimezone(timezone.utc)
        return utc_now_iso(slot_utc), slot_utc

    if rule.cadence == "weekly":
        target_wd = int(rule.weekday or 0)
        days_back = (local_now.weekday() - target_wd) % 7
        candidate_local = (local_now - timedelta(days=days_back)).replace(
            hour=rule.hour, minute=rule.minute, second=0, microsecond=0
        )
        if candidate_local > local_now:
            candidate_local -= timedelta(days=7)
        slot_utc = candidate_local.astimezone(timezone.utc)
        return utc_now_iso(slot_utc), slot_utc

    # monthly
    dom = int(rule.day_of_month or 1)
    candidate_local = local_now.replace(day=dom, hour=rule.hour, minute=rule.minute, second=0, microsecond=0)
    if candidate_local > local_now:
        year = candidate_local.year
        month = candidate_local.month - 1
        if month == 0:
            month = 12
            year -= 1
        candidate_local = candidate_local.replace(year=year, month=month, day=dom)
    slot_utc = candidate_local.astimezone(timezone.utc)
    return utc_now_iso(slot_utc), slot_utc


class BackupScheduler:
    """Safe, lock-guarded, persistent backup scheduler (disabled by default)."""

    def __init__(
        self,
        *,
        staging_root: Path,
        enabled: bool = False,
        default_timezone: str = "UTC",
        monitoring_store: BackupMonitoringStore | None = None,
    ) -> None:
        try:
            ZoneInfo(default_timezone)
        except ZoneInfoNotFoundError as exc:
            raise BackupSchedulerError(f"Invalid default timezone: {default_timezone!r}") from exc

        self.staging_root = validate_safe_directory(staging_root, label="staging root", create=True)
        self.enabled = bool(enabled)
        self.default_timezone = default_timezone
        self.monitoring_store = monitoring_store or BackupMonitoringStore(self.staging_root)
        self.scheduler_state_path = self.monitoring_store.monitoring_dir / "scheduler_state.json"

        self._jobs: dict[str, tuple[ScheduleRule, Callable[[], JobRunResult]]] = {}
        self._dispatch_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._active_jobs: set[str] = set()
        self._sync_scheduler_monitoring(running=False)

    def register_job(
        self,
        rule: ScheduleRule,
        runner: Callable[[], JobRunResult],
    ) -> None:
        """Register a unique scheduled backup/verification job."""
        if rule.name in self._jobs:
            raise BackupSchedulerError(f"Duplicate scheduled job name: {rule.name!r}")
        for existing_rule, _ in self._jobs.values():
            if existing_rule.job_type == rule.job_type and existing_rule.cadence == rule.cadence and existing_rule.timezone_name == rule.timezone_name:
                if existing_rule.hour == rule.hour and existing_rule.minute == rule.minute and existing_rule.interval_seconds == rule.interval_seconds and existing_rule.weekday == rule.weekday and existing_rule.day_of_month == rule.day_of_month:
                    raise BackupSchedulerError(
                        f"Duplicate schedule specification for job_type={rule.job_type!r}: {rule.name!r}"
                    )
        self._jobs[rule.name] = (rule, runner)
        self._sync_scheduler_monitoring(running=self.is_running())

    def registered_job_names(self) -> tuple[str, ...]:
        return tuple(self._jobs.keys())

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _read_scheduler_state_unlocked(self) -> dict[str, Any]:
        if self.scheduler_state_path.is_symlink():
            raise BackupSchedulerError("Scheduler state file must not be a symbolic link")
        if not self.scheduler_state_path.is_file():
            return {
                "version": 1,
                "completed_slots": {},
                "pending_retries": {},
                "consecutive_failures": {},
            }
        doc = json.loads(self.scheduler_state_path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise BackupSchedulerError("Scheduler state file is malformed")
        return {
            "version": 1,
            "completed_slots": dict(doc.get("completed_slots") or {}),
            "pending_retries": dict(doc.get("pending_retries") or {}),
            "consecutive_failures": dict(doc.get("consecutive_failures") or {}),
        }

    def _write_scheduler_state_unlocked(self, state: dict[str, Any]) -> None:
        if self.scheduler_state_path.is_symlink():
            raise BackupSchedulerError("Scheduler state file must not be a symbolic link")
        fd, tmp_name = tempfile.mkstemp(
            prefix=".p072-sched-", dir=str(self.monitoring_store.monitoring_dir)
        )
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            _atomic_write_json(tmp_path, self.scheduler_state_path, state)
        finally:
            tmp_path.unlink(missing_ok=True)

    def _sync_scheduler_monitoring(self, *, running: bool, now: datetime | None = None) -> None:
        try:
            with acquire_backup_operation_lock(self.monitoring_store.monitoring_dir):
                sched_doc = self._read_scheduler_state_unlocked()
                retries = sorted(sched_doc["pending_retries"].values(), key=lambda r: r.get("next_retry_at_utc", ""))
                total_failures = sum(int(v) for v in sched_doc["consecutive_failures"].values())
        except BackupError:
            retries = []
            total_failures = 0

        def _mutate(mon: dict[str, Any]) -> None:
            mon["scheduler_health"] = {
                "enabled": self.enabled,
                "running": running,
                "timezone": self.default_timezone,
                "last_tick_at_utc": utc_now_iso(now) if now is not None else mon.get("scheduler_health", {}).get("last_tick_at_utc"),
                "registered_jobs": list(self._jobs.keys()),
                "active_jobs": sorted(self._active_jobs),
                "consecutive_failures": total_failures,
                "shutdown_requested": self._stop_event.is_set(),
            }
            mon["pending_retries"] = retries

        self.monitoring_store.update_state(_mutate)

    def run_pending(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """Evaluate all registered jobs once at `now`; safe no-op if scheduler is disabled."""
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        else:
            current = current.astimezone(timezone.utc)

        if not self.enabled:
            self._sync_scheduler_monitoring(running=self.is_running(), now=current)
            return []

        if not self._dispatch_lock.acquire(blocking=False):
            return [{"status": "skipped_overlap", "reason": "Scheduler tick already running"}]

        outcomes: list[dict[str, Any]] = []
        try:
            for job_name, (rule, runner) in list(self._jobs.items()):
                if self._stop_event.is_set():
                    break
                if not rule.enabled:
                    continue

                slot_key, _ = compute_due_slot(rule, current)
                with acquire_backup_operation_lock(self.monitoring_store.monitoring_dir):
                    sched = self._read_scheduler_state_unlocked()
                    completed_slot = sched["completed_slots"].get(job_name)
                    retry_info = sched["pending_retries"].get(job_name)

                if completed_slot == slot_key:
                    continue

                attempt = 1
                if isinstance(retry_info, dict) and retry_info.get("slot_key") == slot_key:
                    next_at = parse_utc_iso(str(retry_info["next_retry_at_utc"]))
                    if current < next_at:
                        continue
                    attempt = int(retry_info.get("attempt", 1)) + 1

                outcome = self._execute_single_job(
                    rule=rule,
                    runner=runner,
                    slot_key=slot_key,
                    attempt=attempt,
                    now=current,
                )
                outcomes.append(outcome)
        finally:
            self._dispatch_lock.release()
            self._sync_scheduler_monitoring(running=self.is_running(), now=current)
        return outcomes

    def _execute_single_job(
        self,
        *,
        rule: ScheduleRule,
        runner: Callable[[], JobRunResult],
        slot_key: str,
        attempt: int,
        now: datetime,
    ) -> dict[str, Any]:
        run_id = f"sched-{uuid.uuid4().hex[:12]}"
        started_dt = now
        t0 = time.monotonic()
        self._active_jobs.add(rule.name)
        self._sync_scheduler_monitoring(running=self.is_running(), now=now)

        try:
            with acquire_backup_operation_lock(self.staging_root, non_blocking=True):
                result = runner()
            elapsed = round(max(0.0, time.monotonic() - t0), 3)
            completed_dt = started_dt + timedelta(seconds=elapsed)
            completed_iso = utc_now_iso(completed_dt)

            if result.status == "skipped_overlap":
                return {
                    "run_id": run_id,
                    "job_name": rule.name,
                    "job_type": rule.job_type,
                    "slot_key": slot_key,
                    "status": "skipped_overlap",
                }

            with acquire_backup_operation_lock(self.monitoring_store.monitoring_dir):
                sched = self._read_scheduler_state_unlocked()
                sched["completed_slots"][rule.name] = slot_key
                sched["pending_retries"].pop(rule.name, None)
                sched["consecutive_failures"][rule.name] = 0
                self._write_scheduler_state_unlocked(sched)

            self.monitoring_store.record_job_execution(
                run_id=run_id,
                job_name=rule.name,
                job_type=rule.job_type,
                slot_key=slot_key,
                status="succeeded",
                started_at_utc=utc_now_iso(started_dt),
                completed_at_utc=completed_iso,
                duration_seconds=elapsed,
                attempt=attempt,
                size_bytes=result.size_bytes,
                backup_id=result.backup_id,
                coordination_id=result.coordination_id,
                details=result.details,
            )
            logger.info("Scheduled job %s (%s) succeeded for slot %s", rule.name, rule.job_type, slot_key)
            return {
                "run_id": run_id,
                "job_name": rule.name,
                "job_type": rule.job_type,
                "slot_key": slot_key,
                "attempt": attempt,
                "status": "succeeded",
                "backup_id": result.backup_id,
                "coordination_id": result.coordination_id,
            }
        except Exception as exc:
            elapsed = round(max(0.0, time.monotonic() - t0), 3)
            completed_dt = started_dt + timedelta(seconds=elapsed)
            completed_iso = utc_now_iso(completed_dt)
            safe_err = sanitize_monitoring_text(str(exc)) or type(exc).__name__

            # Check if overlap contention triggered the outer BackupError lock
            if "lock contention" in safe_err.lower() or "already running" in safe_err.lower():
                logger.warning("Scheduled job %s skipped due to concurrent backup/retention lock", rule.name)
                return {
                    "run_id": run_id,
                    "job_name": rule.name,
                    "job_type": rule.job_type,
                    "slot_key": slot_key,
                    "status": "skipped_overlap",
                }

            next_retry_iso: str | None = None
            retries_remaining = max(0, rule.max_retries - (attempt - 1))
            with acquire_backup_operation_lock(self.monitoring_store.monitoring_dir):
                sched = self._read_scheduler_state_unlocked()
                sched["consecutive_failures"][rule.name] = int(sched["consecutive_failures"].get(rule.name, 0)) + 1
                if retries_remaining > 0:
                    backoff = min(
                        rule.max_backoff_seconds,
                        rule.initial_backoff_seconds * (rule.backoff_multiplier ** (attempt - 1)),
                    )
                    next_retry_iso = utc_now_iso(started_dt + timedelta(seconds=backoff))
                    sched["pending_retries"][rule.name] = {
                        "job_name": rule.name,
                        "job_type": rule.job_type,
                        "slot_key": slot_key,
                        "attempt": attempt,
                        "max_retries": rule.max_retries,
                        "next_retry_at_utc": next_retry_iso,
                        "last_error": safe_err,
                    }
                else:
                    # Exhausted retries for this slot: seal slot so broken job waits for next cycle instead of spinning.
                    sched["pending_retries"].pop(rule.name, None)
                    sched["completed_slots"][rule.name] = slot_key
                self._write_scheduler_state_unlocked(sched)

            self.monitoring_store.record_job_execution(
                run_id=run_id,
                job_name=rule.name,
                job_type=rule.job_type,
                slot_key=slot_key,
                status="failed",
                started_at_utc=utc_now_iso(started_dt),
                completed_at_utc=completed_iso,
                duration_seconds=elapsed,
                attempt=attempt,
                error_type=type(exc).__name__,
                error_message=safe_err,
            )
            logger.error("Scheduled job %s failed (%s)", rule.name, type(exc).__name__)
            return {
                "run_id": run_id,
                "job_name": rule.name,
                "job_type": rule.job_type,
                "slot_key": slot_key,
                "attempt": attempt,
                "status": "failed",
                "next_retry_at_utc": next_retry_iso,
                "error_type": type(exc).__name__,
                "error_message": safe_err,
            }
        finally:
            self._active_jobs.discard(rule.name)

    def start(self, *, poll_interval_seconds: float = 15.0) -> None:
        """Start background scheduling loop if explicitly enabled."""
        if not self.enabled:
            raise BackupSchedulerError(
                "Backup scheduler is disabled by default; set enabled=True to start scheduled execution"
            )
        if poll_interval_seconds <= 0:
            raise BackupSchedulerError("poll_interval_seconds must be positive")
        if self.is_running():
            raise BackupSchedulerError("Backup scheduler is already running")

        self._stop_event.clear()

        def _loop() -> None:
            self._sync_scheduler_monitoring(running=True)
            try:
                while not self._stop_event.is_set():
                    try:
                        self.run_pending()
                    except Exception as exc:  # pragma: no cover - defensive boundary
                        logger.error("Scheduler loop iteration failed (%s)", type(exc).__name__)
                    if self._stop_event.wait(timeout=poll_interval_seconds):
                        break
            finally:
                self._sync_scheduler_monitoring(running=False)

        self._thread = threading.Thread(
            target=_loop,
            name="p072-backup-scheduler",
            daemon=True,
        )
        self._thread.start()

    def stop(self, *, timeout_seconds: float = 15.0) -> bool:
        """Signal graceful shutdown and wait cleanly for active job completion."""
        self._stop_event.set()
        self._sync_scheduler_monitoring(running=self.is_running())
        thread = self._thread
        clean = True
        if thread is not None:
            thread.join(timeout=timeout_seconds)
            clean = not thread.is_alive()
            if clean:
                self._thread = None
        self._sync_scheduler_monitoring(running=False)
        return clean


def load_schedule_rules_from_json(
    config_path: Path, *, default_timezone: str = "UTC"
) -> list[ScheduleRule]:
    """Load validated ScheduleRule entries from a non-symlink JSON config file."""
    if config_path.is_symlink() or not config_path.is_file():
        raise BackupSchedulerError("Schedule config file must be an existing non-symlink file")
    doc = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), list):
        raise BackupSchedulerError("Schedule config JSON must contain a 'jobs' list")
    tz_fallback = str(doc.get("timezone", default_timezone))
    rules: list[ScheduleRule] = []
    for raw in doc["jobs"]:
        if not isinstance(raw, dict):
            raise BackupSchedulerError("Each scheduled job entry must be an object")
        rules.append(
            ScheduleRule(
                name=str(raw["name"]),
                job_type=str(raw["job_type"]),
                cadence=str(raw.get("cadence", "daily")),
                timezone_name=str(raw.get("timezone", tz_fallback)),
                interval_seconds=raw.get("interval_seconds"),
                hour=int(raw.get("hour", 2)),
                minute=int(raw.get("minute", 0)),
                weekday=raw.get("weekday"),
                day_of_month=raw.get("day_of_month"),
                max_retries=int(raw.get("max_retries", 2)),
                initial_backoff_seconds=float(raw.get("initial_backoff_seconds", 30.0)),
                max_backoff_seconds=float(raw.get("max_backoff_seconds", 600.0)),
                backoff_multiplier=float(raw.get("backoff_multiplier", 2.0)),
                enabled=bool(raw.get("enabled", True)),
            )
        )
    return rules


def make_postgres_backup_runner(
    *,
    staging_store: Any,
    database_url_provider: Callable[[], str],
    encryption_public_key: Any,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    pg_dump_path: Path | None = None,
) -> Callable[[], JobRunResult]:
    from .backup import backup_postgresql

    def _run() -> JobRunResult:
        res = backup_postgresql(
            database_url=database_url_provider(),
            output_dir=staging_store.postgres_dir(),
            encryption_public_key=encryption_public_key,
            target_mode=target_mode,
            container_host=container_host,
            container_port=container_port,
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            pg_dump_path=pg_dump_path,
        )
        return JobRunResult(
            backup_id=res.backup_id,
            size_bytes=res.ciphertext_size_bytes,
            details={"verified": True},
        )

    return _run


def make_coordinated_backup_runner(
    *,
    staging_store: Any,
    database_url_provider: Callable[[], str],
    ledger_dir: Path,
    trusted_keys_file: Path,
    postgres_encryption_public_key: Any,
    ledger_encryption_public_key: Any,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    pg_dump_path: Path | None = None,
    offhost_target: Any | None = None,
) -> Callable[[], JobRunResult]:
    from .backup_orchestrator import run_coordinated_backup

    def _run() -> JobRunResult:
        res = run_coordinated_backup(
            database_url=database_url_provider(),
            ledger_dir=ledger_dir,
            trusted_keys_file=trusted_keys_file,
            staging_store=staging_store,
            postgres_encryption_public_key=postgres_encryption_public_key,
            ledger_encryption_public_key=ledger_encryption_public_key,
            target_mode=target_mode,
            container_host=container_host,
            container_port=container_port,
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            pg_dump_path=pg_dump_path,
            offhost_target=offhost_target,
        )
        total_sz = res.postgres_artifact_path.stat().st_size + res.ledger_artifact_path.stat().st_size
        return JobRunResult(
            backup_id=res.postgres_backup_id,
            coordination_id=res.coordination_id,
            size_bytes=total_sz,
            details={
                "verified": res.overall_verified,
                "ledger_backup_id": res.ledger_backup_id,
                "uploaded_keys": list(res.uploaded_keys),
            },
        )

    return _run


def make_wal_verify_runner(
    *,
    wal_archive_dir: Path,
    require_checksums: bool = True,
    expected_segment_size: int | None = None,
) -> Callable[[], JobRunResult]:
    from .pitr import verify_wal_archive

    def _run() -> JobRunResult:
        inv = verify_wal_archive(
            wal_archive_dir,
            require_checksums=require_checksums,
            expected_segment_size=expected_segment_size,
        )
        return JobRunResult(
            size_bytes=inv.total_bytes,
            details={
                "segment_count": inv.segment_count,
                "earliest_segment": inv.earliest_segment,
                "latest_segment": inv.latest_segment,
                "contiguous": inv.contiguous,
                "total_bytes": inv.total_bytes,
            },
        )

    return _run


def make_inventory_verify_runner(
    *,
    staging_store: Any,
    postgres_private_key: Any | None = None,
    ledger_private_key: Any | None = None,
) -> Callable[[], JobRunResult]:
    from .backup_orchestrator import build_integrity_report

    def _run() -> JobRunResult:
        report = build_integrity_report(
            staging_store=staging_store,
            postgres_private_key=postgres_private_key,
            ledger_private_key=ledger_private_key,
        )
        return JobRunResult(
            details={
                "total_coordinated_manifests": report.total_coordinated_manifests,
                "verified_count": report.verified_count,
                "failed_count": report.failed_count,
            }
        )

    return _run


def make_restore_drill_runner(
    *,
    staging_store: Any,
    drill_fn: Callable[[], tuple[bool, bool, str]] | None = None,
) -> Callable[[], JobRunResult]:
    """Wrap a disposable restore drill callable returning (alembic_checked, audit_chain_verified, target_label)."""

    def _run() -> JobRunResult:
        if drill_fn is None:
            raise BackupSchedulerError("Restore drill runner requires an explicit disposable drill target callback")
        alembic_ok, chain_ok, target_label = drill_fn()
        return JobRunResult(
            details={
                "alembic_checked": bool(alembic_ok),
                "audit_chain_verified": bool(chain_ok),
                "target": str(target_label),
            }
        )

    return _run
