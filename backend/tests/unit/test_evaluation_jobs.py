from concurrent.futures import ThreadPoolExecutor
import io
import json
import subprocess
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

from permission_monitor.evaluation import jobs
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import EvaluationJob, TestRun as EvaluationRun, User


def _queue(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'evaluation-queue.sqlite3').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)
    with factory() as db:
        db.add(User(
            id="synthetic-evaluator",
            username="synthetic-evaluator@example.test",
            email="synthetic-evaluator@example.test",
            active=True,
            account_status="active",
        ))
        db.commit()
    return engine, factory


def _enqueue(factory, *, capacity=4, max_attempts=2, key=None, mode="monitor"):
    with factory() as db:
        return jobs.enqueue_evaluation(
            db,
            user_id="synthetic-evaluator",
            mode=mode,
            capacity=capacity,
            max_attempts=max_attempts,
            idempotency_key=key,
        )


def _manager(factory, tmp_path, *, timeout=10):
    project_root = Path(__file__).resolve().parents[3]
    return jobs.EvaluationWorkerManager(
        factory,
        project_root=project_root,
        policy_path=project_root / "backend" / "config" / "evaluation_policy.yaml",
        results_path=tmp_path / "results",
        concurrency=1,
        timeout_seconds=timeout,
        max_attempts=2,
        retry_backoff_seconds=0,
    )


def test_queue_capacity_and_idempotency_are_enforced(tmp_path):
    engine, factory = _queue(tmp_path)
    try:
        first, created = _enqueue(factory, capacity=1, key="request-1")
        repeated, created_again = _enqueue(factory, capacity=1, key="request-1")
        assert created is True
        assert created_again is False
        assert repeated.id == first.id
        with pytest.raises(jobs.IdempotencyConflict):
            _enqueue(factory, capacity=1, key="request-1", mode="enforce")
        with pytest.raises(jobs.EvaluationQueueFull):
            _enqueue(factory, capacity=1, key="request-2")
        with factory() as db:
            assert db.scalar(select(EvaluationJob).where(EvaluationJob.id == first.id)).status == "queued"
    finally:
        engine.dispose()


def test_expired_running_job_is_recovered_or_failed_at_attempt_limit(tmp_path):
    engine, factory = _queue(tmp_path)
    try:
        job, _ = _enqueue(factory, max_attempts=2)
        now = datetime.now(timezone.utc)
        with factory() as db:
            row = db.get(EvaluationJob, job.id)
            row.status = "running"
            row.attempts = 1
            row.lease_token = str(uuid.uuid4())
            row.lease_expires_at = now - timedelta(seconds=1)
            db.get(EvaluationRun, job.id).status = "running"
            db.commit()
        assert jobs.recover_expired_jobs(factory, now=now) == 1
        with factory() as db:
            row = db.get(EvaluationJob, job.id)
            assert (row.status, row.error_code, row.lease_token) == ("queued", "worker_lost", None)
            assert db.get(EvaluationRun, job.id).status == "queued"

            row.status = "running"
            row.attempts = 2
            row.lease_expires_at = now - timedelta(seconds=1)
            db.get(EvaluationRun, job.id).status = "running"
            db.commit()
        assert jobs.recover_expired_jobs(factory, now=now) == 1
        with factory() as db:
            assert db.get(EvaluationJob, job.id).status == "failed"
            assert db.get(EvaluationRun, job.id).status == "failed"
    finally:
        engine.dispose()


def test_worker_claim_is_unique_and_failure_retries_then_completes(tmp_path):
    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path)
    try:
        job, _ = _enqueue(factory)
        claimed = manager._claim()
        assert claimed is not None and claimed.run_id == job.id and claimed.attempt == 1
        assert manager._claim() is None
        manager._complete(claimed, "worker_exit")
        with factory() as db:
            row = db.get(EvaluationJob, job.id)
            assert (row.status, row.attempts, row.error_code) == ("queued", 1, "worker_exit")
        retried = manager._claim()
        assert retried is not None and retried.attempt == 2
        manager._complete(retried, None)
        with factory() as db:
            assert db.get(EvaluationJob, job.id).status == "completed"
            assert db.get(EvaluationRun, job.id).status == "completed"
    finally:
        engine.dispose()


def test_concurrent_workers_never_claim_the_same_job(tmp_path):
    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path)
    try:
        _enqueue(factory, key="request-1")
        _enqueue(factory, key="request-2")
        barrier = threading.Barrier(2)

        def claim():
            barrier.wait()
            return manager._claim()

        with ThreadPoolExecutor(max_workers=2) as pool:
            claimed = list(pool.map(lambda _index: claim(), range(2)))
        run_ids = [item.run_id for item in claimed if item is not None]
        assert len(run_ids) == len(set(run_ids))
        assert run_ids
    finally:
        engine.dispose()


def test_worker_sweep_recovers_leases_that_expire_after_startup(tmp_path):
    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path)
    try:
        job, _ = _enqueue(factory)
        claimed = manager._claim()
        assert claimed is not None
        with factory() as db:
            row = db.get(EvaluationJob, job.id)
            row.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            db.commit()
        manager._last_recovery_at = 0
        manager._recover_expired_jobs_if_due()
        with factory() as db:
            assert db.get(EvaluationJob, job.id).status == "queued"
    finally:
        engine.dispose()


def test_finalized_output_is_reconciled_without_relaunching_child(tmp_path, monkeypatch):
    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path)
    try:
        job, _ = _enqueue(factory)
        claimed = manager._claim()
        assert claimed is not None
        output = manager.results_path / "api-runs" / claimed.run_id
        output.mkdir(parents=True)
        (output / "evaluation.json").write_text("{}", encoding="utf-8")
        (output / "report.html").write_text("<html></html>", encoding="utf-8")
        (output / "report.json").write_text(json.dumps({
            "run_id": claimed.run_id,
            "mode": claimed.mode,
            "report_files": {"html": "report.html"},
        }), encoding="utf-8")
        monkeypatch.setattr(
            jobs.subprocess,
            "Popen",
            lambda *args, **kwargs: pytest.fail("completed output must not rerun"),
        )
        assert manager._run_child(claimed) is None
        manager._complete(claimed, None)
        with factory() as db:
            assert db.get(EvaluationJob, job.id).status == "completed"
    finally:
        engine.dispose()


def test_owned_attempt_output_is_atomically_promoted(tmp_path):
    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path)
    try:
        job, _ = _enqueue(factory)
        claimed = manager._claim()
        assert claimed is not None
        api_runs = manager.results_path / "api-runs"
        api_runs.mkdir(parents=True)
        stage = api_runs / f".{claimed.run_id}.attempt-{claimed.attempt}"
        stage.mkdir()
        (stage / ".p072-evaluation-owner").write_text(
            f"{claimed.run_id}:{claimed.attempt}:{claimed.lease_token}",
            encoding="ascii",
        )
        (stage / "evaluation.json").write_text("{}", encoding="utf-8")
        (stage / "report.html").write_text("<html></html>", encoding="utf-8")
        (stage / "report.json").write_text(json.dumps({
            "run_id": claimed.run_id,
            "mode": claimed.mode,
            "report_files": {"html": "report.html"},
        }), encoding="utf-8")

        assert manager._finalize_output(claimed)
        final = api_runs / claimed.run_id
        assert final.is_dir()
        assert not stage.exists()
        assert not (final / ".p072-evaluation-owner").exists()
    finally:
        engine.dispose()


def test_worker_timeout_is_reported_for_retry(monkeypatch, tmp_path):
    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path, timeout=1)

    class HungProcess:
        def __init__(self):
            self.stdin = io.BytesIO()
            self.returncode = None

        def wait(self, timeout=None):
            if self.returncode is not None:
                return self.returncode
            raise subprocess.TimeoutExpired("evaluation-worker", timeout)

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = -15

        def kill(self):
            self.returncode = -9

    try:
        job, _ = _enqueue(factory)
        claimed = manager._claim()
        assert claimed is not None
        monkeypatch.setattr(jobs.subprocess, "Popen", lambda *args, **kwargs: HungProcess())
        assert manager._run_child(claimed) == "worker_timeout"
        manager._complete(claimed, "worker_timeout")
        with factory() as db:
            row = db.get(EvaluationJob, job.id)
            assert (row.status, row.error_code) == ("queued", "worker_timeout")
    finally:
        engine.dispose()


def test_subprocess_env_allowlist_strips_all_secrets_and_p072_variables(monkeypatch, tmp_path):
    import os
    import time

    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path, timeout=5)
    secret_vars = {
        "P072_DATABASE_URL": "postgresql+psycopg2://project072_app:supersecret-db@127.0.0.1:55432/project072",
        "P072_REDIS_URL": "redis://:supersecret-redis@127.0.0.1:16379/0",
        "P072_MFA_ENCRYPTION_KEY": "supersecret-mfa-key",
        "P072_CSRF_SECRET": "supersecret-csrf-key",
        "P072_RATE_LIMIT_IDENTITY_SECRET": "supersecret-rl-key",
        "P072_JWT_PRIVATE_KEY_FILE": "C:/ProgramData/Project072/secrets/jwt_private.pem",
        "P072_SMTP_PASSWORD": "supersecret-smtp-password",
        "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD": "supersecret-checkpoint-pass",
        "DATABASE_URL": "postgresql://leaked/db",
        "REDIS_URL": "redis://:leaked/0",
        "AWS_SECRET_ACCESS_KEY": "leaked-aws-secret",
        "PYTHONPATH": "/evil/hijack",
    }
    for key, val in secret_vars.items():
        monkeypatch.setenv(key, val)
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(tmp_path / "missing"), os.environ.get("PATH", "")]))

    captured: dict = {}

    class DummyDoneProcess:
        def __init__(self, *args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            self.stdin = io.BytesIO()
            self.returncode = 1

        def wait(self, timeout=None):
            return 1

        def poll(self):
            return 1

    try:
        job, _ = _enqueue(factory)
        claimed = manager._claim()
        assert claimed is not None
        monkeypatch.setattr(jobs.subprocess, "Popen", DummyDoneProcess)
        assert manager._run_child(claimed) == "worker_exit"

        child_env = captured["kwargs"]["env"]
        assert captured["kwargs"]["shell"] is False
        assert not any(k.startswith("P072_") for k in child_env)
        for forbidden in ("DATABASE_URL", "REDIS_URL", "AWS_SECRET_ACCESS_KEY"):
            assert forbidden not in child_env
        serialized_env = json.dumps(child_env)
        for secret_val in secret_vars.values():
            assert secret_val not in serialized_env
        path_parts = child_env["PATH"].split(os.pathsep)
        assert "." not in path_parts
        assert str(tmp_path / "missing") not in path_parts
        assert all(os.path.isabs(p) and Path(p).is_dir() for p in path_parts if p)
        assert "/evil/hijack" not in child_env["PYTHONPATH"]
    finally:
        engine.dispose()


def test_worker_executes_real_job_runner_with_restricted_environment(monkeypatch, tmp_path):
    import time

    monkeypatch.setenv("P072_DATABASE_URL", "postgresql://secret:secret@127.0.0.1:55432/project072")
    monkeypatch.setenv("P072_MFA_ENCRYPTION_KEY", "secret-mfa-value")
    monkeypatch.setenv("P072_CSRF_SECRET", "secret-csrf-value")
    monkeypatch.setenv("P072_SMTP_PASSWORD", "secret-smtp-value")

    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path, timeout=60)
    try:
        job, created = _enqueue(factory, mode="monitor")
        assert created is True
        manager.start()
        deadline = time.monotonic() + 60.0
        status = None
        while time.monotonic() < deadline:
            with factory() as db:
                row = db.get(EvaluationJob, job.id)
                status = row.status
                if status in {"completed", "failed"}:
                    break
            time.sleep(0.25)
        assert status == "completed"
        final_dir = manager.results_path / "api-runs" / job.id
        assert (final_dir / "report.json").is_file()
        assert (final_dir / "evaluation.json").is_file()
    finally:
        manager.stop()
        engine.dispose()


def test_worker_loop_survives_unexpected_exception_and_processes_subsequent_job(monkeypatch, tmp_path, caplog):
    import logging
    import time

    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path, timeout=5)
    monkeypatch.setattr(jobs.logger, "disabled", False)
    caplog.set_level(logging.ERROR, logger="permission_monitor.evaluation.jobs")
    try:
        first_job, _ = _enqueue(factory, key="job-first", max_attempts=1)
        second_job, _ = _enqueue(factory, key="job-second", max_attempts=1)
        calls = {"count": 0}
        secret_leak = "postgresql://user:ULTRA_SECRET_PW@127.0.0.1/db token=SECRET_TOKEN"

        def flaky_run_child(claimed):
            calls["count"] += 1
            if calls["count"] == 1:
                raise RuntimeError(secret_leak)
            return None

        monkeypatch.setattr(manager, "_run_child", flaky_run_child)
        manager.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with factory() as db:
                row1 = db.get(EvaluationJob, first_job.id)
                row2 = db.get(EvaluationJob, second_job.id)
                if row1.status == "failed" and row2.status == "completed":
                    break
            time.sleep(0.05)

        with factory() as db:
            row1 = db.get(EvaluationJob, first_job.id)
            row2 = db.get(EvaluationJob, second_job.id)
            assert row1.status == "failed"
            assert row1.error_code == "worker_unexpected_error"
            assert row2.status == "completed"
        assert calls["count"] == 2
        assert "RuntimeError" in caplog.text
        assert "ULTRA_SECRET_PW" not in caplog.text
        assert "SECRET_TOKEN" not in caplog.text
    finally:
        manager.stop()
        engine.dispose()


def test_worker_loop_outer_boundary_recovers_from_claim_exception_without_leaking(monkeypatch, tmp_path, caplog):
    import logging
    import time

    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path, timeout=5)
    monkeypatch.setattr(jobs.logger, "disabled", False)
    caplog.set_level(logging.ERROR, logger="permission_monitor.evaluation.jobs")
    original_claim = manager._claim
    seen = {"failed_once": False}

    def flaky_claim():
        if not seen["failed_once"]:
            seen["failed_once"] = True
            raise ValueError("redis://:SENSITIVE_REDIS_PASS@127.0.0.1:16379/0")
        return original_claim()

    try:
        job, _ = _enqueue(factory, key="after-claim-error")
        monkeypatch.setattr(manager, "_claim", flaky_claim)
        monkeypatch.setattr(manager, "_run_child", lambda _claimed: None)
        manager.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with factory() as db:
                if db.get(EvaluationJob, job.id).status == "completed":
                    break
            time.sleep(0.05)
        with factory() as db:
            assert db.get(EvaluationJob, job.id).status == "completed"
        assert "ValueError" in caplog.text
        assert "SENSITIVE_REDIS_PASS" not in caplog.text
    finally:
        manager.stop()
        engine.dispose()


def test_postgresql_claim_query_uses_skip_locked_and_attempt_bound():
    from sqlalchemy.dialects import postgresql, sqlite

    now = datetime.now(timezone.utc)
    pg_sql = str(
        jobs._claim_candidate_query(now, skip_locked=True).compile(dialect=postgresql.dialect())
    ).upper()
    sqlite_sql = str(
        jobs._claim_candidate_query(now.replace(tzinfo=None), skip_locked=False).compile(dialect=sqlite.dialect())
    ).upper()

    assert "FOR UPDATE SKIP LOCKED" in pg_sql
    assert "EVALUATION_JOBS.ATTEMPTS < EVALUATION_JOBS.MAX_ATTEMPTS" in pg_sql
    assert "FOR UPDATE" not in sqlite_sql
    assert "EVALUATION_JOBS.ATTEMPTS < EVALUATION_JOBS.MAX_ATTEMPTS" in sqlite_sql


def test_claim_ignores_exhausted_queued_job_and_stale_worker_cannot_overwrite(tmp_path):
    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path)
    try:
        exhausted, _ = _enqueue(factory, max_attempts=1, key="exhausted")
        with factory() as db:
            row = db.get(EvaluationJob, exhausted.id)
            row.attempts = 1
            db.commit()
        assert manager._claim() is None

        active_job, _ = _enqueue(factory, max_attempts=2, key="active-job")
        stale_claim = manager._claim()
        assert stale_claim is not None
        with factory() as db:
            row = db.get(EvaluationJob, active_job.id)
            row.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=2)
            db.commit()
        assert jobs.recover_expired_jobs(factory) == 1
        fresh_claim = manager._claim()
        assert fresh_claim is not None and fresh_claim.lease_token != stale_claim.lease_token

        # Stale worker completing with its old lease token must be ignored.
        manager._complete(stale_claim, "worker_exit")
        with factory() as db:
            row = db.get(EvaluationJob, active_job.id)
            assert row.status == "running"
            assert row.lease_token == fresh_claim.lease_token
    finally:
        engine.dispose()


def test_worker_shutdown_during_idle_polling_is_prompt(tmp_path):
    import time

    engine, factory = _queue(tmp_path)
    manager = _manager(factory, tmp_path, timeout=5)
    try:
        manager.start()
        time.sleep(0.15)
        start_stop = time.monotonic()
        manager.stop()
        elapsed = time.monotonic() - start_stop
        assert elapsed < 2.0
        assert not manager._threads
    finally:
        manager.stop()
        engine.dispose()


def test_disposable_postgres_concurrent_skip_locked_claiming(monkeypatch, tmp_path):
    import os
    from sqlalchemy import create_engine, inspect
    from permission_monitor.storage.migration_safety import validate_migration_target

    database_url = os.getenv("P072_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set P072_TEST_POSTGRES_URL to a disposable PostgreSQL database")

    parsed = validate_migration_target(database_url, "disposable")
    assert parsed.port != 55432 and parsed.database != "project072"
    engine = make_engine(database_url)
    try:
        assert engine.dialect.name == "postgresql"
        initialize_database(engine)
        factory = make_session_factory(engine)
        with factory() as db:
            if db.get(User, "pg-evaluator") is None:
                db.add(User(
                    id="pg-evaluator",
                    username="pg-evaluator@example.test",
                    email="pg-evaluator@example.test",
                    active=True,
                    account_status="active",
                ))
                db.commit()
        with factory() as db:
            j1, _ = jobs.enqueue_evaluation(
                db, user_id="pg-evaluator", mode="monitor", capacity=10, max_attempts=2, idempotency_key=f"pg-1-{uuid.uuid4()}"
            )
            j2, _ = jobs.enqueue_evaluation(
                db, user_id="pg-evaluator", mode="monitor", capacity=10, max_attempts=2, idempotency_key=f"pg-2-{uuid.uuid4()}"
            )
        manager_a = _manager(factory, tmp_path)
        manager_b = _manager(factory, tmp_path)
        barrier = threading.Barrier(2)

        def worker_claim(mgr):
            barrier.wait()
            return mgr._claim()

        with ThreadPoolExecutor(max_workers=2) as pool:
            res = list(pool.map(worker_claim, (manager_a, manager_b)))
        claimed_ids = {item.run_id for item in res if item is not None}
        assert claimed_ids == {j1.id, j2.id}
    finally:
        engine.dispose()
