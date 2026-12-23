"""Durable, bounded evaluation queue and process supervisor."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import site
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DBSession

from ..storage.models import EvaluationJob, EvaluationQueueState, TestRun


logger = logging.getLogger("permission_monitor.evaluation.jobs")

_WINDOWS_SYSTEM_ENV_KEYS = ("SYSTEMROOT", "WINDIR", "COMSPEC")
_TEMP_ENV_KEYS = ("TEMP", "TMP", "TMPDIR")
_LOCALE_ENV_KEYS = ("LANG", "LC_ALL", "LC_CTYPE")


def _validated_path_env(raw_path: str | None) -> str:
    """Keep only existing absolute non-UNC directories on child PATH."""
    entries: list[str] = []
    seen: set[str] = set()
    for candidate in (raw_path or os.defpath).split(os.pathsep):
        cleaned = candidate.strip().strip('"')
        if (
            not cleaned
            or "\x00" in cleaned
            or not os.path.isabs(cleaned)
            or cleaned.startswith("\\\\")
        ):
            continue
        norm = os.path.normcase(os.path.normpath(cleaned))
        if norm in seen or not Path(cleaned).is_dir():
            continue
        seen.add(norm)
        entries.append(cleaned)
    return os.pathsep.join(entries)


def _validated_existing_path(value: str | None, *, expect_dir: bool) -> str | None:
    if not value:
        return None
    cleaned = value.strip().strip('"')
    if not cleaned or "\x00" in cleaned or not os.path.isabs(cleaned) or cleaned.startswith("\\\\"):
        return None
    target = Path(cleaned)
    exists = target.is_dir() if expect_dir else target.is_file()
    return cleaned if exists else None


def build_subprocess_env(app_path: Path) -> dict[str, str]:
    """Build a minimal allowlisted environment for isolated evaluation workers."""
    env: dict[str, str] = {
        "PATH": _validated_path_env(os.environ.get("PATH")),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
    }
    pythonpath_entries = [str(app_path.resolve())]
    if site.ENABLE_USER_SITE:
        try:
            user_site = site.getusersitepackages()
        except Exception:
            user_site = None
        if user_site and os.path.isdir(user_site):
            pythonpath_entries.append(user_site)
    env["PYTHONPATH"] = os.pathsep.join(pythonpath_entries)

    if os.name == "nt":
        for key in _WINDOWS_SYSTEM_ENV_KEYS:
            val = _validated_existing_path(os.environ.get(key), expect_dir=(key != "COMSPEC"))
            if val is not None:
                env[key] = val
        pathext = os.environ.get("PATHEXT", "").strip()
        if pathext and "\x00" not in pathext:
            env["PATHEXT"] = pathext

    for key in _TEMP_ENV_KEYS:
        val = _validated_existing_path(os.environ.get(key), expect_dir=True)
        if val is not None:
            env[key] = val

    for key in _LOCALE_ENV_KEYS:
        val = os.environ.get(key, "").strip()
        if val and "\x00" not in val and len(val) <= 64:
            env[key] = val

    return env


class EvaluationQueueFull(RuntimeError):
    pass


class EvaluationQueueUnavailable(RuntimeError):
    pass


class IdempotencyConflict(RuntimeError):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _db_timestamp(db: DBSession, value: datetime | None = None) -> datetime:
    aware = _utcnow() if value is None else _as_utc(value)
    if db.get_bind().dialect.name == "sqlite":
        return aware.replace(tzinfo=None)
    return aware


def _skip_locked_supported(db: DBSession) -> bool:
    return db.get_bind().dialect.name != "sqlite"


def _safe_error_code(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = "".join(ch for ch in value if ch.isalnum() or ch in {"_", "-"})[:64]
    return cleaned or "worker_unexpected_error"


def _claim_candidate_query(now_value: datetime, *, skip_locked: bool):
    statement = (
        select(EvaluationJob.id)
        .where(
            EvaluationJob.status == "queued",
            EvaluationJob.available_at <= now_value,
            EvaluationJob.attempts < EvaluationJob.max_attempts,
        )
        .order_by(EvaluationJob.created_at, EvaluationJob.id)
        .limit(1)
    )
    if skip_locked:
        statement = statement.with_for_update(skip_locked=True)
    return statement


def _idempotency_digest(value: str | None) -> str | None:
    if value is None:
        return None
    if not value or len(value) > 128 or any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise ValueError("Idempotency-Key must be 1-128 printable non-space ASCII characters")
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def enqueue_evaluation(
    db: DBSession,
    *,
    user_id: str,
    mode: str,
    capacity: int,
    max_attempts: int,
    idempotency_key: str | None,
) -> tuple[EvaluationJob, bool]:
    """Atomically deduplicate and admit a job under the shared queue capacity."""
    digest = _idempotency_digest(idempotency_key)
    try:
        lock_result = db.execute(
            update(EvaluationQueueState)
            .where(EvaluationQueueState.id == 1)
            .values(revision=EvaluationQueueState.revision + 1)
        )
        if lock_result.rowcount != 1:
            db.rollback()
            raise EvaluationQueueUnavailable("Evaluation queue state is not initialized")
        if digest is not None:
            existing = db.scalar(
                select(EvaluationJob)
                .where(
                    EvaluationJob.user_id == user_id,
                    EvaluationJob.idempotency_key_hash == digest,
                )
            )
            if existing is not None:
                run = db.get(TestRun, existing.id)
                if run is None or run.mode != mode:
                    db.rollback()
                    raise IdempotencyConflict("Idempotency-Key was already used for a different request")
                db.commit()
                return existing, False

        active_jobs = db.scalar(
            select(func.count())
            .select_from(EvaluationJob)
            .where(EvaluationJob.status.in_(("queued", "running")))
        ) or 0
        if active_jobs >= capacity:
            db.rollback()
            raise EvaluationQueueFull()

        run_id = str(uuid.uuid4())
        now = _db_timestamp(db)
        run = TestRun(id=run_id, mode=mode, suite_id="api_evaluation", status="queued", started_at=now)
        job = EvaluationJob(
            id=run_id,
            user_id=user_id,
            status="queued",
            attempts=0,
            max_attempts=max_attempts,
            available_at=now,
            idempotency_key_hash=digest,
            created_at=now,
            updated_at=now,
        )
        db.add(run)
        db.flush()
        db.add(job)
        db.commit()
        return job, True
    except SQLAlchemyError as exc:
        db.rollback()
        raise EvaluationQueueUnavailable("Evaluation queue database is unavailable") from exc


def recover_expired_jobs(session_factory, *, now: datetime | None = None) -> int:
    reference_now = _utcnow() if now is None else _as_utc(now)
    recovered = 0
    with session_factory() as db:
        db_now = _db_timestamp(db, reference_now)
        with db.begin():
            statement = select(EvaluationJob).where(
                EvaluationJob.status == "running",
                EvaluationJob.lease_expires_at.is_not(None),
                EvaluationJob.lease_expires_at <= db_now,
            )
            if _skip_locked_supported(db):
                statement = statement.with_for_update(skip_locked=True)
            expired_jobs = db.scalars(statement).all()
            for job in expired_jobs:
                next_status = "queued" if job.attempts < job.max_attempts else "failed"
                changed = db.execute(
                    update(EvaluationJob)
                    .where(
                        EvaluationJob.id == job.id,
                        EvaluationJob.status == "running",
                        EvaluationJob.lease_expires_at <= db_now,
                    )
                    .values(
                        status=next_status,
                        available_at=db_now,
                        lease_token=None,
                        lease_expires_at=None,
                        error_code="worker_lost",
                        updated_at=db_now,
                    )
                    .execution_options(synchronize_session=False)
                )
                if changed.rowcount != 1:
                    continue
                run = db.get(TestRun, job.id)
                if run is not None:
                    run.status = next_status
                    run.ended_at = db_now if next_status == "failed" else None
                recovered += 1
    return recovered


@dataclass(frozen=True)
class _ClaimedJob:
    run_id: str
    mode: str
    attempt: int
    lease_token: str


class EvaluationWorkerManager:
    def __init__(
        self,
        session_factory,
        *,
        project_root: Path,
        policy_path: Path,
        results_path: Path,
        concurrency: int,
        timeout_seconds: int,
        max_attempts: int,
        retry_backoff_seconds: int,
    ):
        self.session_factory = session_factory
        self.project_root = project_root
        self.policy_path = policy_path
        self.results_path = results_path
        self.concurrency = concurrency
        self.timeout_seconds = timeout_seconds
        self.max_attempts = max_attempts
        self.retry_backoff_seconds = retry_backoff_seconds
        self._stop = threading.Event()
        self._guard = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._processes: set[subprocess.Popen] = set()
        self._references = 0
        self._last_recovery_at = 0.0

    def start(self) -> None:
        with self._guard:
            self._references += 1
            if self._threads:
                return
            try:
                recover_expired_jobs(self.session_factory)
            except Exception as exc:
                logger.error("Initial expired evaluation jobs could not be recovered (%s)", type(exc).__name__)
            self._last_recovery_at = time.monotonic()
            self._stop.clear()
            self._threads = [
                threading.Thread(
                    target=self._worker_loop,
                    name=f"p072-evaluation-worker-{index + 1}",
                    daemon=True,
                )
                for index in range(self.concurrency)
            ]
            for thread in self._threads:
                thread.start()

    def stop(self) -> None:
        with self._guard:
            if self._references == 0:
                return
            self._references -= 1
            if self._references:
                return
            self._stop.set()
            processes = tuple(self._processes)
            threads = tuple(self._threads)
        for process in processes:
            self._terminate_owned_process(process)
        for thread in threads:
            thread.join(timeout=5)
        with self._guard:
            self._threads.clear()

    def _claim(self) -> _ClaimedJob | None:
        max_claim_retries = 3
        for attempt_index in range(max_claim_retries):
            now_utc = _utcnow()
            try:
                with self.session_factory() as db:
                    db_now = _db_timestamp(db, now_utc)
                    lease_expires = _db_timestamp(db, now_utc + timedelta(seconds=self.timeout_seconds + 30))
                    skip_locked = _skip_locked_supported(db)
                    try:
                        with db.begin():
                            candidate_id = db.scalar(_claim_candidate_query(db_now, skip_locked=skip_locked))
                            if candidate_id is None:
                                return None
                            lease_token = str(uuid.uuid4())
                            changed = db.execute(
                                update(EvaluationJob)
                                .where(
                                    EvaluationJob.id == candidate_id,
                                    EvaluationJob.status == "queued",
                                    EvaluationJob.available_at <= db_now,
                                    EvaluationJob.attempts < EvaluationJob.max_attempts,
                                )
                                .values(
                                    status="running",
                                    attempts=EvaluationJob.attempts + 1,
                                    lease_token=lease_token,
                                    lease_expires_at=lease_expires,
                                    updated_at=db_now,
                                )
                            )
                            if changed.rowcount != 1:
                                # Lost race on a dialect without SKIP LOCKED; retry cleanly.
                                continue
                            job = db.scalar(
                                select(EvaluationJob)
                                .where(EvaluationJob.id == candidate_id)
                                .execution_options(populate_existing=True)
                            )
                            run = db.get(TestRun, candidate_id)
                            if job is None or run is None:
                                raise EvaluationQueueUnavailable("Queued evaluation record is incomplete")
                            run.status = "running"
                            run.ended_at = None
                            return _ClaimedJob(job.id, run.mode, job.attempts, lease_token)
                    except SQLAlchemyError:
                        db.rollback()
                        raise
            except SQLAlchemyError:
                if attempt_index + 1 >= max_claim_retries:
                    raise
                self._stop.wait(0.01)
                if self._stop.is_set():
                    return None
        return None

    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._run_iteration()
            except Exception as exc:
                logger.error("Evaluation worker iteration failed (%s)", type(exc).__name__)
                self._stop.wait(0.25)

    def _run_iteration(self) -> None:
        self._recover_expired_jobs_if_due()
        try:
            job = self._claim()
        except (SQLAlchemyError, EvaluationQueueUnavailable) as exc:
            logger.error("Evaluation job claim failed (%s)", type(exc).__name__)
            self._stop.wait(0.25)
            return
        if job is None:
            self._stop.wait(0.1)
            return
        if self._stop.is_set():
            self._complete(job, "worker_stopped")
            return
        try:
            error_code = self._run_child(job)
        except Exception as exc:
            logger.error(
                "Evaluation job execution failed unexpectedly for run %s attempt %s (%s)",
                job.run_id,
                job.attempt,
                type(exc).__name__,
            )
            error_code = "worker_unexpected_error"
        self._complete(job, error_code)

    def _recover_expired_jobs_if_due(self) -> None:
        now = time.monotonic()
        with self._guard:
            if now - self._last_recovery_at < min(5.0, float(self.timeout_seconds)):
                return
            self._last_recovery_at = now
        try:
            recover_expired_jobs(self.session_factory)
        except Exception as exc:
            logger.error("Expired evaluation jobs could not be recovered (%s)", type(exc).__name__)

    def _run_child(self, job: _ClaimedJob) -> str | None:
        self._cleanup_previous_attempt_stages(job)
        final = self.results_path.resolve(strict=False) / "api-runs" / job.run_id
        if self._validate_final_output(final, job.run_id, job.mode):
            return None
        backend_root = self.project_root / "backend"
        app_path = backend_root / "app"
        env = build_subprocess_env(app_path)
        configuration = json.dumps({
            "project_root": str(self.project_root),
            "policy_path": str(self.policy_path),
            "results_path": str(self.results_path),
            "run_id": job.run_id,
            "mode": job.mode,
            "attempt": job.attempt,
            "lease_token": job.lease_token,
        }).encode("utf-8")
        try:
            process = subprocess.Popen(
                [sys.executable, "-m", "permission_monitor.evaluation.job_runner"],
                cwd=backend_root,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                text=False,
                close_fds=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            return "worker_spawn_error"
        with self._guard:
            self._processes.add(process)
        try:
            if process.stdin is None:
                self._terminate_owned_process(process)
                return "worker_spawn_error"
            process.stdin.write(configuration)
            process.stdin.close()
            deadline = time.monotonic() + self.timeout_seconds
            while True:
                if self._stop.is_set():
                    self._terminate_owned_process(process)
                    return "worker_stopped"
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._terminate_owned_process(process)
                    return "worker_timeout"
                try:
                    return_code = process.wait(timeout=min(0.2, remaining))
                except subprocess.TimeoutExpired:
                    continue
                if return_code != 0:
                    return "worker_exit"
                return None if self._finalize_output(job) else "worker_output_invalid"
        except (BrokenPipeError, OSError):
            self._terminate_owned_process(process)
            return "worker_pipe_error"
        finally:
            with self._guard:
                self._processes.discard(process)

    def _cleanup_previous_attempt_stages(self, job: _ClaimedJob) -> None:
        try:
            run_id = str(uuid.UUID(job.run_id))
        except ValueError:
            return
        root = self.results_path.resolve(strict=False)
        api_runs = root / "api-runs"
        if api_runs.is_symlink() or api_runs.resolve(strict=False) != api_runs:
            return
        for attempt in range(1, job.attempt):
            stage = api_runs / f".{run_id}.attempt-{attempt}"
            marker = stage / ".p072-evaluation-owner"
            if stage.is_symlink() or not stage.is_dir() or marker.is_symlink() or not marker.is_file():
                continue
            try:
                marker_data = marker.read_text(encoding="ascii")
                marker_run, marker_attempt, marker_lease = marker_data.split(":")
                if (marker_run != run_id or int(marker_attempt) != attempt
                        or str(uuid.UUID(marker_lease)) != marker_lease):
                    continue
                if stage.resolve(strict=True).parent != api_runs:
                    continue
                shutil.rmtree(stage)
            except (OSError, ValueError):
                logger.warning("Could not clean stale evaluation stage for run %s attempt %s", run_id, attempt)

    def _finalize_output(self, job: _ClaimedJob) -> bool:
        try:
            run_id = str(uuid.UUID(job.run_id))
        except ValueError:
            return False
        root = self.results_path.resolve(strict=False)
        api_runs = root / "api-runs"
        if api_runs.is_symlink() or api_runs.resolve(strict=False) != api_runs:
            return False
        stage = api_runs / f".{run_id}.attempt-{job.attempt}"
        final = api_runs / run_id
        marker = stage / ".p072-evaluation-owner"
        if final.exists():
            return self._validate_final_output(final, run_id, job.mode)
        if (stage.is_symlink() or not stage.is_dir() or marker.is_symlink()
                or not marker.is_file() or stage.resolve(strict=True).parent != api_runs):
            return False
        try:
            if marker.read_text(encoding="ascii") != f"{run_id}:{job.attempt}:{job.lease_token}":
                return False
            if not self._validate_final_output(stage, run_id, job.mode):
                return False
            os.replace(stage, final)
        except (OSError, ValueError):
            return self._validate_final_output(final, run_id, job.mode)
        try:
            (final / ".p072-evaluation-owner").unlink()
        except OSError:
            return False
        return self._validate_final_output(final, run_id, job.mode)

    @staticmethod
    def _validate_final_output(directory: Path, run_id: str, mode: str) -> bool:
        if directory.is_symlink() or not directory.is_dir():
            return False
        try:
            report_path = directory / "report.json"
            evaluation_path = directory / "evaluation.json"
            if (report_path.is_symlink() or evaluation_path.is_symlink()
                    or not report_path.is_file() or not evaluation_path.is_file()):
                return False
            report = json.loads(report_path.read_text(encoding="utf-8"))
            if report.get("run_id") != run_id or report.get("mode") != mode:
                return False
            report_files = report.get("report_files")
            if not isinstance(report_files, dict) or not report_files:
                return False
            for name in report_files.values():
                if (not isinstance(name, str) or Path(name).name != name
                        or (directory / name).is_symlink() or not (directory / name).is_file()):
                    return False
            return True
        except (OSError, ValueError, TypeError):
            return False

    @staticmethod
    def _terminate_owned_process(process: subprocess.Popen) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)

    def _complete(self, claimed: _ClaimedJob, error_code: str | None) -> None:
        now_utc = _utcnow()
        safe_error = _safe_error_code(error_code)
        try:
            with self.session_factory() as db:
                db_now = _db_timestamp(db, now_utc)
                with db.begin():
                    job_stmt = select(EvaluationJob).where(EvaluationJob.id == claimed.run_id)
                    if _skip_locked_supported(db):
                        job_stmt = job_stmt.with_for_update()
                    job = db.scalar(job_stmt)
                    run = db.get(TestRun, claimed.run_id)
                    if (job is None or run is None or job.status != "running"
                            or job.lease_token != claimed.lease_token):
                        return
                    if safe_error == "worker_stopped":
                        job.status = "queued"
                        job.attempts = max(0, job.attempts - 1)
                        job.available_at = db_now
                        run.status = "queued"
                        run.ended_at = None
                    elif safe_error is None:
                        job.status = "completed"
                        run.status = "completed"
                        run.ended_at = db_now
                    elif job.attempts < job.max_attempts:
                        job.status = "queued"
                        job.available_at = _db_timestamp(
                            db, now_utc + timedelta(seconds=self.retry_backoff_seconds)
                        )
                        job.error_code = safe_error
                        run.status = "queued"
                        run.ended_at = None
                    else:
                        job.status = "failed"
                        job.error_code = safe_error
                        run.status = "failed"
                        run.ended_at = db_now
                    job.lease_token = None
                    job.lease_expires_at = None
                    job.updated_at = db_now
        except Exception as exc:
            logger.error(
                "Evaluation job result could not be persisted for run %s (%s)",
                claimed.run_id,
                type(exc).__name__,
            )
