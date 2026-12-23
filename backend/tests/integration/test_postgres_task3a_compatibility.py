import os
import threading
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text

from permission_monitor.api.main import create_app
from permission_monitor.api.settings import ApiSettings
from permission_monitor.identity.mfa import totp_at
from permission_monitor.identity.service import issue_admin_invitation
from permission_monitor.storage.db import make_engine, make_session_factory
from permission_monitor.storage.migration_safety import validate_migration_target
from permission_monitor.storage.models import AuthSecurityEvent, User

ROOT = Path(__file__).resolve().parents[3]
PASSWORD = "Correct Horse Battery Staple 42!"


class _MemoryRateLimitBackend:
    def __init__(self):
        self.now = 0.0
        self._values = {}
        self._lock = threading.Lock()

    def consume(self, key, *, rule):
        with self._lock:
            count, expires_at = self._values.get(key, (0, self.now))
            if expires_at <= self.now:
                count, expires_at = 0, self.now + rule.window_seconds
            count += 1
            self._values[key] = (count, expires_at)
            return count <= rule.limit, max(0.0, expires_at - self.now)

    def close(self):
        return None


class _RecordingEmailSender:
    def __init__(self):
        self.verification = []
        self.reset = []

    def send_verification(self, recipient, token):
        self.verification.append((recipient, token))

    def send_password_reset(self, recipient, token):
        self.reset.append((recipient, token))


def test_task3a_postgres_migration_preservation_invited_registration_and_unverified_login(
    tmp_path, monkeypatch, request
):
    database_url = os.getenv("P072_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set P072_TEST_POSTGRES_URL to a disposable PostgreSQL database")

    parsed = validate_migration_target(database_url, "disposable")
    assert parsed.port != 55432
    assert parsed.database != "project072"

    probe_engine = create_engine(database_url)
    try:
        assert probe_engine.dialect.name == "postgresql"
        if inspect(probe_engine).get_table_names():
            pytest.fail("P072_TEST_POSTGRES_URL must point to an empty disposable database")
    finally:
        probe_engine.dispose()

    monkeypatch.setenv("P072_MIGRATION_DATABASE_URL", database_url)
    monkeypatch.setenv("P072_MIGRATION_TARGET", "disposable")
    cfg = Config(str(ROOT / "backend" / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend" / "alembic"))

    # 1. Start at previous revision c8e2a1f4b903, seed an existing AuthSecurityEvent row,
    #    then run additive upgrade to head (e4a7c9b12d05) and verify zero data loss.
    command.upgrade(cfg, "c8e2a1f4b903")
    seed_id = str(uuid.uuid4())
    pre_engine = make_engine(database_url)
    try:
        with pre_engine.begin() as conn:
            pre_len = conn.execute(text(
                "SELECT character_maximum_length FROM information_schema.columns "
                "WHERE table_name = 'auth_security_events' AND column_name = 'outcome'"
            )).scalar_one()
            assert pre_len == 24
            conn.execute(text(
                "INSERT INTO auth_security_events (id, event_type, occurred_at, outcome, metadata_redacted) "
                "VALUES (:id, 'login', NOW(), 'success', '{}')"
            ), {"id": seed_id})
    finally:
        pre_engine.dispose()

    command.upgrade(cfg, "head")
    command.check(cfg)

    post_engine = make_engine(database_url)
    try:
        with post_engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "e4a7c9b12d05"
            post_len = conn.execute(text(
                "SELECT character_maximum_length FROM information_schema.columns "
                "WHERE table_name = 'auth_security_events' AND column_name = 'outcome'"
            )).scalar_one()
            assert post_len == 64
            assert conn.execute(text(
                "SELECT outcome FROM auth_security_events WHERE id = :id"
            ), {"id": seed_id}).scalar_one() == "success"
    finally:
        post_engine.dispose()

    # 2. Boot FastAPI against this disposable PostgreSQL DB and test invited registration + unverified login.
    clock = {"now": 1_760_500_000.0}
    monkeypatch.setattr("permission_monitor.identity.mfa.time.time", lambda: clock["now"])

    settings = ApiSettings(
        project_root=ROOT,
        environment="development",
        database_url="sqlite:///:memory:",
        database_schema_mode="alembic",
        policy_path=ROOT / "backend" / "config" / "evaluation_policy.yaml",
        results_path=tmp_path / "results",
        cors_origins=("http://127.0.0.1:5173",),
    )
    app = create_app(
        settings,
        rate_limit_backend=_MemoryRateLimitBackend(),
        enable_retention_job=False,
        enable_evaluation_workers=False,
    )
    pg_engine = make_engine(database_url)
    request.addfinalizer(pg_engine.dispose)
    app.state.engine.dispose()
    app.state.engine = pg_engine
    app.state.session_factory = make_session_factory(pg_engine)
    sender = _RecordingEmailSender()
    app.state.email_sender = sender

    def _db():
        return app.state.session_factory()

    with _db() as db:
        assert db.get_bind().dialect.name == "postgresql"
        assert db.execute(text("SELECT current_database()")).scalar() == parsed.database

    with TestClient(app) as client:
        # Invited bootstrap registration writes outcome="pending_email_verification" (26 chars).
        with _db() as db:
            invitation = issue_admin_invitation(
                db, email="invited.pg.admin@gmail.com", issued_by_operator="pg-task3a"
            )
        reg_invited = client.post("/api/v1/auth/register", json={
            "email": "invited.pg.admin@gmail.com",
            "password": PASSWORD,
            "admin_invitation": invitation,
        })
        assert reg_invited.status_code == 202

        verified = client.post("/api/v1/auth/verify-email", json={"token": sender.verification[-1][1]})
        assert verified.status_code == 200
        enrollment = verified.json()["admin_mfa_enrollment_token"]
        setup = client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": enrollment})
        assert setup.status_code == 200
        secret = setup.json()["totp_secret"]
        assert client.post("/api/v1/auth/admin/mfa/confirm", json={
            "enrollment_token": enrollment,
            "totp_code": totp_at(secret, int(clock["now"]) // 30),
        }).status_code == 200

        # Unverified normal user registration & login attempt writes outcome="pending_email_verification" (26 chars)
        # and returns 403 email_verification_required instead of PostgreSQL truncation error / 500.
        reg_user = client.post("/api/v1/auth/register", json={
            "email": "unverified.pg.user@gmail.com",
            "password": PASSWORD,
        })
        assert reg_user.status_code == 202

        unverified_login = client.post("/api/v1/auth/login", json={
            "email": "unverified.pg.user@gmail.com",
            "password": PASSWORD,
        })
        assert unverified_login.status_code == 403
        assert unverified_login.json()["detail"] == {
            "code": "email_verification_required",
            "message": "Verify your email before signing in",
        }

        with _db() as db:
            consumed_event = db.scalar(select(AuthSecurityEvent).where(
                AuthSecurityEvent.event_type == "admin_bootstrap_invitation_consumed"
            ))
            assert consumed_event is not None
            assert consumed_event.outcome == "pending_email_verification"

            unverified_user = db.scalar(select(User).where(User.email == "unverifiedpguser@gmail.com"))
            assert unverified_user is not None
            login_event = db.scalar(select(AuthSecurityEvent).where(
                AuthSecurityEvent.event_type == "login",
                AuthSecurityEvent.subject_user_id == unverified_user.id,
            ))
            assert login_event is not None
            assert login_event.outcome == "pending_email_verification"

        # Downgrade must refuse while outcomes exceeding 24 chars exist.
        with pytest.raises(RuntimeError, match="exceed 24 characters"):
            command.downgrade(cfg, "c8e2a1f4b903")
