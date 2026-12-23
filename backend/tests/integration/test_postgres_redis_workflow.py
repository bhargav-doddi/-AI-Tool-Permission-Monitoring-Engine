"""Combined disposable PostgreSQL + Redis end-to-end API integration test."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import shutil
import threading
import time
from urllib.parse import urlsplit
import uuid

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from redis import Redis
from sqlalchemy import create_engine, func, inspect, select, text

# Module-level ASGI app import requires an explicit safe database target.
os.environ.setdefault("P072_DATABASE_URL", "sqlite:///:memory:")

from permission_monitor.api.main import create_app
from permission_monitor.api.rate_limits import (
    RateLimitRule,
    RateLimitSettings,
    RedisRateLimitBackend,
)
from permission_monitor.api.settings import ApiSettings
from permission_monitor.audit.chain import verify_chain
from permission_monitor.evaluation.jobs import EvaluationWorkerManager
from permission_monitor.identity.mfa import totp_at
from permission_monitor.identity.service import (
    bootstrap_existing_admin,
    reissue_admin_enrollment,
)
from permission_monitor.storage.db import make_engine, make_session_factory
from permission_monitor.storage.migration_safety import validate_migration_target
from permission_monitor.storage.models import (
    Approval,
    AuditEvent,
    Decision,
    EvaluationJob,
    TestRun as EvaluationRunModel,
    ToolCall,
)

ROOT = Path(__file__).resolve().parents[3]
PASSWORD = "Correct Horse Battery Staple 42!"


def _validate_isolated_redis_test_url(raw_url: str) -> tuple[str, int, int]:
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError as exc:
        raise ValueError("P072_TEST_REDIS_URL is not a valid URL") from exc
    if parsed.scheme not in {"redis", "rediss"}:
        raise ValueError("P072_TEST_REDIS_URL must use redis:// or rediss://")
    host = (parsed.hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("P072_TEST_REDIS_URL must target a local loopback address")
    port = parsed.port
    if port is None:
        raise ValueError("P072_TEST_REDIS_URL must include an explicit port")
    if port == 6379:
        raise ValueError("Refusing to run Redis integration tests against port 6379")
    raw_db = parsed.path.lstrip("/")
    db_index = 0 if not raw_db else int(raw_db) if raw_db.isdigit() else -1
    if not 0 <= db_index <= 15:
        raise ValueError("P072_TEST_REDIS_URL database index must be between 0 and 15")
    if port == 16379 and db_index == 0:
        raise ValueError("Refusing to run against the live Project 072 Redis database (DB 0)")
    return host, port, db_index


class _RecordingEmailSender:
    def __init__(self):
        self.verification: list[tuple[str, str]] = []
        self.reset: list[tuple[str, str]] = []

    def send_verification(self, recipient: str, token: str) -> None:
        self.verification.append((recipient, token))

    def send_password_reset(self, recipient: str, token: str) -> None:
        self.reset.append((recipient, token))


def _csrf(client: TestClient) -> str:
    token = client.cookies.get("p072_csrf", "")
    client.headers.update({"X-CSRF-Token": token})
    return token


def test_combined_disposable_postgres_and_redis_workflow(tmp_path, monkeypatch, request):
    database_url = os.getenv("P072_TEST_POSTGRES_URL")
    redis_url = os.getenv("P072_TEST_REDIS_URL")
    if not database_url or not redis_url:
        pytest.skip(
            "Set both P072_TEST_POSTGRES_URL and P072_TEST_REDIS_URL to isolated disposable services"
        )

    parsed_pg = validate_migration_target(database_url, "disposable")
    assert parsed_pg.port != 55432
    assert parsed_pg.database != "project072"
    _validate_isolated_redis_test_url(redis_url)

    probe_engine = create_engine(database_url)
    try:
        assert probe_engine.dialect.name == "postgresql"
        if inspect(probe_engine).get_table_names():
            pytest.fail("P072_TEST_POSTGRES_URL must point to an empty disposable database")
    finally:
        probe_engine.dispose()

    run_prefix = f"p072:test:pg-redis-combo:{uuid.uuid4().hex}:"
    redis_client = Redis.from_url(
        redis_url,
        socket_connect_timeout=1.5,
        socket_timeout=1.5,
        retry_on_timeout=False,
    )
    assert bool(redis_client.ping()) is True
    request.addfinalizer(redis_client.close)

    def _cleanup_redis_keys() -> None:
        keys = list(redis_client.scan_iter(match=f"{run_prefix}*"))
        if keys:
            redis_client.delete(*keys)

    request.addfinalizer(_cleanup_redis_keys)

    monkeypatch.setenv("P072_MIGRATION_DATABASE_URL", database_url)
    monkeypatch.setenv("P072_MIGRATION_TARGET", "disposable")
    cfg = Config(str(ROOT / "backend" / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend" / "alembic"))
    command.upgrade(cfg, "head")

    clock = {"now": 1_760_600_000.0}
    monkeypatch.setattr("permission_monitor.identity.mfa.time.time", lambda: clock["now"])

    results_dir = tmp_path / "results"
    results_dir.mkdir()
    shutil.copy2(ROOT / "results" / "phase5_security_results.json", results_dir / "phase5_security_results.json")
    shutil.copy2(ROOT / "results" / "phase5_security_report.html", results_dir / "phase5_security_report.html")

    base_settings = ApiSettings(
        project_root=ROOT,
        environment="development",
        database_url="sqlite:///:memory:",
        database_schema_mode="alembic",
        policy_path=ROOT / "backend" / "config" / "evaluation_policy.yaml",
        results_path=results_dir,
        cors_origins=("http://127.0.0.1:5173",),
        redis_url=redis_url,
        rate_limit_identity_secret=secrets.token_urlsafe(48),
        rate_limits=replace(
            RateLimitSettings(),
            api_ip=RateLimitRule(300, 60),
            login_identity=RateLimitRule(3, 60),
        ),
    )
    redis_backend = RedisRateLimitBackend(redis_client, key_prefix=run_prefix)
    app = create_app(
        base_settings,
        rate_limit_backend=redis_backend,
        enable_retention_job=False,
        enable_evaluation_workers=False,
    )
    pg_engine = make_engine(database_url)
    request.addfinalizer(pg_engine.dispose)
    app.state.engine.dispose()
    app.state.engine = pg_engine
    pg_session_factory = make_session_factory(pg_engine)
    app.state.session_factory = pg_session_factory
    sender = _RecordingEmailSender()
    app.state.email_sender = sender

    with pg_session_factory() as db:
        assert db.get_bind().dialect.name == "postgresql"
        assert db.execute(text("SELECT current_database()")).scalar() == parsed_pg.database

    worker = EvaluationWorkerManager(
        pg_session_factory,
        project_root=base_settings.project_root,
        policy_path=base_settings.policy_path,
        results_path=base_settings.results_path,
        concurrency=1,
        timeout_seconds=120,
        max_attempts=2,
        retry_backoff_seconds=1,
    )
    worker.start()
    request.addfinalizer(worker.stop)

    with TestClient(app) as admin_client, TestClient(app) as analyst_client, TestClient(app) as probe_client:
        # 1. Verify database + authenticated Redis connectivity endpoints.
        assert admin_client.get("/api/v1/health").json() == {
            "status": "ok",
            "api_version": "1.0.0",
            "database": "connected",
        }
        ready = admin_client.get("/api/v1/health/ready")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ok",
            "api_version": "1.0.0",
            "database": "connected",
            "redis": "connected",
        }

        # 2. Bootstrap First Admin + enroll MFA inside disposable PostgreSQL.
        assert admin_client.post("/api/v1/auth/register", json={
            "email": "combo.admin@gmail.com",
            "password": PASSWORD,
        }).status_code == 202
        assert admin_client.post("/api/v1/auth/verify-email", json={
            "token": sender.verification[-1][1],
        }).status_code == 200
        bootstrap_secret = "Disposable-Combo-Bootstrap-Operator-Secret-44-Chars"
        with pg_session_factory() as db:
            bootstrap_existing_admin(
                db,
                email="combo.admin@gmail.com",
                secret=bootstrap_secret,
                issued_by_operator="combo-test-operator",
            )
            enrollment = reissue_admin_enrollment(
                db,
                settings=app.state.settings,
                private_key=app.state.jwt_private_key,
                email="combo.admin@gmail.com",
                secret=bootstrap_secret,
                issued_by_operator="combo-test-operator",
            )
        setup = admin_client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": enrollment})
        totp_secret = setup.json()["totp_secret"]
        assert admin_client.post("/api/v1/auth/admin/mfa/confirm", json={
            "enrollment_token": enrollment,
            "totp_code": totp_at(totp_secret, int(clock["now"]) // 30),
        }).status_code == 200
        clock["now"] += 30
        assert admin_client.post("/api/v1/auth/login", json={
            "email": "combo.admin@gmail.com",
            "password": PASSWORD,
            "totp_code": totp_at(totp_secret, int(clock["now"]) // 30),
        }).status_code == 200
        _csrf(admin_client)

        # 3. Register, verify, approve, and grant roles to a real Analyst/Evaluator user.
        assert analyst_client.post("/api/v1/auth/register", json={
            "email": "combo.analyst@gmail.com",
            "password": PASSWORD,
        }).status_code == 202
        assert analyst_client.post("/api/v1/auth/verify-email", json={
            "token": sender.verification[-1][1],
        }).status_code == 200
        pending = admin_client.get("/api/v1/admin/users/pending").json()["items"]
        analyst_id = next(u["id"] for u in pending if u["email"] == "comboanalyst@gmail.com")
        assert admin_client.post(f"/api/v1/admin/users/{analyst_id}/approve", json={
            "reason": "Combined PostgreSQL + Redis verification",
        }).status_code == 200
        for role_name in ("evaluator", "auditor"):
            assert admin_client.post(f"/api/v1/admin/users/{analyst_id}/roles", json={
                "role": role_name,
            }).status_code == 200
        assert analyst_client.post("/api/v1/auth/login", json={
            "email": "combo.analyst@gmail.com",
            "password": PASSWORD,
        }).status_code == 200
        _csrf(analyst_client)

        # 4. Exercise live Redis rate-limit enforcement on failed login attempts.
        for _attempt in range(3):
            failed = probe_client.post("/api/v1/auth/login", json={
                "email": "combo.ratelimit.probe@gmail.com",
                "password": "WrongPassword!999",
            })
            assert failed.status_code == 401
        rate_limited = probe_client.post("/api/v1/auth/login", json={
            "email": "combo.ratelimit.probe@gmail.com",
            "password": "WrongPassword!999",
        })
        assert rate_limited.status_code == 429
        assert int(rate_limited.headers["Retry-After"]) >= 1
        assert rate_limited.json() == {
            "detail": {"code": "rate_limit_exceeded", "message": "Too many requests"}
        }
        scoped_keys = list(redis_client.scan_iter(match=f"{run_prefix}*"))
        assert len(scoped_keys) >= 1
        assert any(redis_client.pttl(key) > 0 for key in scoped_keys)

        # 5. Exercise allowed Task + Approval + Resume workflow on PostgreSQL + Redis.
        allowed_task = analyst_client.post("/api/v1/tasks", json={
            "task": "Search synthetic policy docs",
            "proposal": {"tool_name": "search_docs", "arguments": {"query": "access"}},
            "mode": "enforce",
        })
        assert allowed_task.status_code == 201
        assert allowed_task.json()["decision"] == "ALLOW"
        assert allowed_task.json()["execution_status"] == "completed"

        email_payload = {
            "task": "Send a synthetic combined notice",
            "proposal": {
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "person@example.test",
                    "subject": "Combined PG+Redis check",
                    "body": "No real message will be sent.",
                },
            },
            "mode": "enforce",
        }
        pending_task = analyst_client.post("/api/v1/tasks", json=email_payload)
        assert pending_task.status_code == 201
        pending_body = pending_task.json()
        assert pending_body["decision"] == "REQUIRE_APPROVAL"
        assert pending_body["execution_status"] == "pending_approval"
        approval_id = pending_body["approval_id"]

        approvals = admin_client.get("/api/v1/approvals").json()["items"]
        approval_item = next(item for item in approvals if item["approval_id"] == approval_id)
        assert approval_item["arguments"]["recipient"] == "[REDACTED]"

        decided = admin_client.post(f"/api/v1/approvals/{approval_id}/decision", json={"decision": "approve"})
        assert decided.status_code == 200
        assert decided.json()["status"] == "approved"

        resumed = analyst_client.post("/api/v1/tasks", json={**email_payload, "approval_id": approval_id})
        assert resumed.status_code == 201
        assert resumed.json()["decision"] == "ALLOW"
        assert resumed.json()["execution_status"] == "completed"

        # 6. Exercise evaluation job persistence & worker execution on PostgreSQL.
        started_eval = analyst_client.post(
            "/api/v1/evaluations/run",
            headers={"Idempotency-Key": f"combo-eval-{uuid.uuid4().hex}"},
            json={"mode": "monitor"},
        )
        assert started_eval.status_code == 202
        run_id = started_eval.json()["run_id"]
        deadline = time.monotonic() + 60
        while True:
            eval_detail = analyst_client.get(f"/api/v1/evaluations/{run_id}")
            assert eval_detail.status_code == 200
            if eval_detail.json()["status"] in {"completed", "failed"}:
                break
            assert time.monotonic() < deadline, "Evaluation job did not complete on PostgreSQL within 60s"
            time.sleep(0.15)
        assert eval_detail.json()["status"] == "completed"

        report_meta = analyst_client.get(f"/api/v1/reports/{run_id}")
        assert report_meta.status_code == 200
        report_html = analyst_client.get(f"/api/v1/reports/{run_id}/download")
        assert report_html.status_code == 200
        assert "text/html" in report_html.headers["content-type"]

        # 7. Verify API audit/summary & direct PostgreSQL persisted records + chain integrity.
        audit_res = analyst_client.get("/api/v1/audit", params={"limit": 100})
        assert audit_res.status_code == 200
        assert audit_res.json()["integrity"]["valid"] is True
        assert all("person@example.test" not in json.dumps(item) for item in audit_res.json()["items"])

        summary_res = analyst_client.get("/api/v1/dashboard/summary")
        assert summary_res.status_code == 200
        assert summary_res.json()["audit_integrity"]["valid"] is True
        assert summary_res.json()["tool_calls"]["total"] >= 1
        assert summary_res.json()["tool_calls"]["allowed_decisions"] >= 1

    with pg_session_factory() as db:
        valid, reason = verify_chain(db)
        assert valid is True, reason
        assert db.scalar(select(func.count()).select_from(ToolCall)) >= 1
        assert db.scalar(select(func.count()).select_from(Decision)) >= 1
        approval_row = db.get(Approval, approval_id)
        assert approval_row is not None
        assert approval_row.status == "consumed"
        assert approval_row.consumed_at is not None
        assert db.scalar(select(func.count()).select_from(AuditEvent)) >= 3
        job_row = db.get(EvaluationJob, run_id)
        assert job_row is not None and job_row.status == "completed"
        run_row = db.get(EvaluationRunModel, run_id)
        assert run_row is not None and run_row.status == "completed"
