from contextlib import ExitStack
import json
import os
import threading
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, inspect, select

from permission_monitor.api.main import create_app
from permission_monitor.api.rate_limits import RateLimitUnavailable
from permission_monitor.api.settings import ApiSettings
from permission_monitor.identity.mfa import totp_at
from permission_monitor.identity.service import (
    bootstrap_existing_admin,
    reissue_admin_enrollment,
    revoke_user_role,
    update_account_status,
)
from permission_monitor.storage.db import make_engine, make_session_factory
from permission_monitor.storage.migration_safety import validate_migration_target
from permission_monitor.storage.models import (
    AdminAccountDecision,
    AuthSecurityEvent,
    RefreshTokenFamily,
    Session,
    User,
)
from sqlalchemy import text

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


def _csrf(client: TestClient) -> str:
    token = client.cookies.get("p072_csrf", "")
    client.headers.update({"X-CSRF-Token": token})
    return token


def test_task2b_suspension_reactivation_roles_sessions_and_audit_on_postgres(tmp_path, monkeypatch, request):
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
    command.upgrade(cfg, "head")

    clock = {"now": 1_760_400_000.0}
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
    rate_limiter = _MemoryRateLimitBackend()
    app = create_app(
        settings,
        rate_limit_backend=rate_limiter,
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
        assert db.execute(text("SELECT current_user")).scalar() == parsed.username
        assert pg_engine.url.port == parsed.port

    with TestClient(app) as admin_client:
        # 1. Bootstrap First Admin inside the disposable PostgreSQL database only
        #    (normal Gmail registration -> email verification -> bootstrap_existing_admin -> MFA enrollment).
        assert admin_client.post("/api/v1/auth/register", json={
            "email": "pg.root.admin@gmail.com", "password": PASSWORD,
        }).status_code == 202
        assert admin_client.post("/api/v1/auth/verify-email", json={
            "token": sender.verification[-1][1],
        }).status_code == 200
        bootstrap_secret = "Disposable-Postgres-Bootstrap-Operator-Secret-43-Chars"
        with _db() as db:
            bootstrap_existing_admin(
                db,
                email="pg.root.admin@gmail.com",
                secret=bootstrap_secret,
                issued_by_operator="pg-test-operator",
            )
            enrollment = reissue_admin_enrollment(
                db,
                settings=app.state.settings,
                private_key=app.state.jwt_private_key,
                email="pg.root.admin@gmail.com",
                secret=bootstrap_secret,
                issued_by_operator="pg-test-operator",
            )
        setup = admin_client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": enrollment})
        root_secret = setup.json()["totp_secret"]
        assert admin_client.post("/api/v1/auth/admin/mfa/confirm", json={
            "enrollment_token": enrollment, "totp_code": totp_at(root_secret, int(clock["now"]) // 30),
        }).status_code == 200
        clock["now"] += 30
        assert admin_client.post("/api/v1/auth/login", json={
            "email": "pg.root.admin@gmail.com", "password": PASSWORD,
            "totp_code": totp_at(root_secret, int(clock["now"]) // 30),
        }).status_code == 200
        _csrf(admin_client)
        root_id = admin_client.get("/api/v1/auth/me").json()["id"]

        # 2. Register, verify, and approve a target user -> verify AdminAccountDecision + AuthSecurityEvent.
        assert admin_client.post("/api/v1/auth/register", json={
            "email": "pg.target.user@gmail.com", "password": PASSWORD,
        }).status_code == 202
        assert admin_client.post("/api/v1/auth/verify-email", json={
            "token": sender.verification[-1][1],
        }).status_code == 200
        pending = admin_client.get("/api/v1/admin/users/pending").json()["items"]
        target_id = next(u["id"] for u in pending if u["email"] == "pgtargetuser@gmail.com")
        assert admin_client.post(f"/api/v1/admin/users/{target_id}/approve", json={
            "reason": "PostgreSQL Task 2B verification",
        }).status_code == 200

        # 3. Single & bulk session revocation + audit events on PostgreSQL.
        with TestClient(app) as c1, TestClient(app) as c2, TestClient(app) as c3:
            assert c1.post("/api/v1/auth/login", json={"email": "pg.target.user@gmail.com", "password": PASSWORD}).status_code == 200
            assert c2.post("/api/v1/auth/login", json={"email": "pg.target.user@gmail.com", "password": PASSWORD}).status_code == 200
            assert c3.post("/api/v1/auth/login", json={"email": "pg.target.user@gmail.com", "password": PASSWORD}).status_code == 200
            c1_csrf = _csrf(c1)
            _csrf(c2)
            _csrf(c3)

            listed = admin_client.get(f"/api/v1/admin/users/{target_id}/sessions").json()["items"]
            assert len(listed) == 3
            oldest_id = listed[-1]["session_id"]
            assert admin_client.post(f"/api/v1/admin/users/{target_id}/sessions/{oldest_id}/revoke").status_code == 200
            assert c1.get("/api/v1/auth/me").status_code == 401
            assert c1.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": c1_csrf}).status_code == 401
            assert c2.get("/api/v1/auth/me").status_code == 200

            revoke_all = admin_client.post(f"/api/v1/admin/users/{target_id}/sessions/revoke-all")
            assert revoke_all.status_code == 200
            assert revoke_all.json()["revoked_sessions"] == 2
            assert c2.get("/api/v1/auth/me").status_code == 401
            assert c3.get("/api/v1/auth/me").status_code == 401

        # 4. Suspension revokes all sessions + refresh families; reactivation never restores old sessions;
        #    both status transitions persist AdminAccountDecision and AuthSecurityEvent records.
        with TestClient(app) as pre_susp_client:
            assert pre_susp_client.post("/api/v1/auth/login", json={
                "email": "pg.target.user@gmail.com", "password": PASSWORD,
            }).status_code == 200
            saved_csrf = _csrf(pre_susp_client)
            saved_refresh = pre_susp_client.cookies.get("p072_refresh")

            susp = admin_client.patch(
                f"/api/v1/admin/users/{target_id}/status",
                json={"status": "suspended", "reason": "PostgreSQL suspension check"},
            )
            assert susp.status_code == 200
            assert susp.json()["revoked_sessions"] == 1
            assert pre_susp_client.get("/api/v1/auth/me").status_code == 401

            with _db() as db:
                assert db.scalar(select(func.count()).select_from(Session).where(
                    Session.user_id == target_id, Session.revoked.is_(False)
                )) == 0
                assert db.scalar(select(func.count()).select_from(RefreshTokenFamily).where(
                    RefreshTokenFamily.user_id == target_id, RefreshTokenFamily.revoked_at.is_(None)
                )) == 0

            reactivated = admin_client.patch(
                f"/api/v1/admin/users/{target_id}/status",
                json={"status": "active", "reason": "PostgreSQL reactivation check"},
            )
            assert reactivated.status_code == 200
            assert pre_susp_client.get("/api/v1/auth/me").status_code == 401
            assert pre_susp_client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": saved_csrf, "Cookie": f"p072_refresh={saved_refresh}; p072_csrf={saved_csrf}"},
            ).status_code == 401

            with TestClient(app) as post_react_client:
                assert post_react_client.post("/api/v1/auth/login", json={
                    "email": "pg.target.user@gmail.com", "password": PASSWORD,
                }).status_code == 200
                assert post_react_client.get("/api/v1/auth/me").status_code == 200

        # 5. Role grant/revoke + last-active-Admin protections + promotion MFA flow.
        assert admin_client.post(f"/api/v1/admin/users/{target_id}/roles", json={"role": "approver"}).status_code == 200
        assert admin_client.delete(f"/api/v1/admin/users/{target_id}/roles/approver").status_code == 200

        # Last-active-Admin protection before a second active Admin exists.
        assert admin_client.patch(f"/api/v1/admin/users/{root_id}/status", json={"status": "suspended"}).status_code == 403
        assert admin_client.delete(f"/api/v1/admin/users/{root_id}/roles/admin").status_code == 403
        with _db() as db:
            target_actor = db.get(User, target_id)
            with pytest.raises(ValueError, match="last active Administrator"):
                update_account_status(db, target_id=root_id, actor=target_actor, status="suspended")
            with pytest.raises(ValueError, match="last active Administrator"):
                update_account_status(db, target_id=root_id, actor=target_actor, status="disabled")
            with pytest.raises(ValueError, match="last active Administrator"):
                revoke_user_role(db, target_id=root_id, actor=target_actor, role_name="admin")

        # Promote target to admin -> pending_admin_mfa -> enroll MFA -> now two active Admins -> remove admin cleanly.
        prom = admin_client.post(f"/api/v1/admin/users/{target_id}/roles", json={"role": "admin"})
        assert prom.status_code == 200
        assert prom.json()["account_status"] == "pending_admin_mfa"
        assert prom.json()["revoked_sessions"] == 1
        prom_token = prom.json()["admin_mfa_enrollment_token"]

        prom_setup = admin_client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": prom_token})
        assert prom_setup.status_code == 200
        prom_secret = prom_setup.json()["totp_secret"]
        assert admin_client.post("/api/v1/auth/admin/mfa/confirm", json={
            "enrollment_token": prom_token, "totp_code": totp_at(prom_secret, int(clock["now"]) // 30),
        }).status_code == 200

        # With 2 active Admins, revoking admin from target succeeds cleanly.
        assert admin_client.delete(f"/api/v1/admin/users/{target_id}/roles/admin").status_code == 200

        # 6. Verify all PostgreSQL AdminAccountDecision & AuthSecurityEvent audit rows and metadata.
        with _db() as db:
            decisions = db.scalars(
                select(AdminAccountDecision)
                .where(AdminAccountDecision.target_user_id == target_id)
                .order_by(AdminAccountDecision.decided_at.asc())
            ).all()
            assert [d.decision for d in decisions] == ["approve", "suspended", "active"]
            assert all(d.admin_user_id == root_id for d in decisions)

            events = db.scalars(
                select(AuthSecurityEvent)
                .where(AuthSecurityEvent.subject_user_id == target_id)
                .order_by(AuthSecurityEvent.occurred_at.asc())
            ).all()
            event_pairs = [(e.event_type, e.outcome) for e in events]
            assert ("admin_account_status", "suspended") in event_pairs
            assert ("admin_account_status", "active") in event_pairs
            assert ("admin_role_granted", "success") in event_pairs
            assert ("admin_role_revoked", "success") in event_pairs
            assert ("admin_session_revoked", "success") in event_pairs
            assert ("admin_sessions_revoked_all", "success") in event_pairs

            granted_roles = [
                json.loads(e.metadata_redacted).get("role")
                for e in events
                if e.event_type == "admin_role_granted"
            ]
            revoked_roles = [
                json.loads(e.metadata_redacted).get("role")
                for e in events
                if e.event_type == "admin_role_revoked"
            ]
            assert granted_roles == ["approver", "admin"]
            assert revoked_roles == ["approver", "admin"]

            all_meta = " ".join(e.metadata_redacted for e in events)
            assert PASSWORD not in all_meta
            assert prom_token not in all_meta
            assert prom_secret not in all_meta
