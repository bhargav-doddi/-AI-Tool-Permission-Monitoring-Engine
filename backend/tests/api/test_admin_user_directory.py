from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from permission_monitor.api.main import create_app
from permission_monitor.api.settings import ApiSettings
from permission_monitor.identity.mfa import totp_at
from permission_monitor.identity.service import (
    issue_admin_invitation,
    revoke_user_role,
    update_account_status,
)
from permission_monitor.storage.db import make_session_factory
from permission_monitor.storage.models import (
    AdminBootstrapState,
    AdminMfaEnrollmentToken,
    AuthSecurityEvent,
    RefreshTokenFamily,
    Session,
    User,
)

ROOT = Path(__file__).resolve().parents[3]
PASSWORD = "Correct Horse Battery Staple 42!"


class RecordingEmailSender:
    def __init__(self):
        self.verification = []
        self.reset = []

    def send_verification(self, recipient, token):
        self.verification.append((recipient, token))

    def send_password_reset(self, recipient, token):
        self.reset.append((recipient, token))


@pytest.fixture
def directory_system(tmp_path, rate_limit_backend):
    settings = ApiSettings(
        project_root=ROOT,
        environment="development",
        database_url=f"sqlite:///{(tmp_path / 'directory.sqlite3').as_posix()}",
        policy_path=ROOT / "backend" / "config" / "evaluation_policy.yaml",
        results_path=tmp_path / "results",
        cors_origins=("http://127.0.0.1:5173",),
    )
    app = create_app(settings, rate_limit_backend=rate_limit_backend, enable_retention_job=False)
    sender = RecordingEmailSender()
    app.state.email_sender = sender
    with TestClient(app) as client:
        yield app, client, sender


def _db(app):
    return make_session_factory(app.state.engine)()


def _csrf(client: TestClient) -> str:
    token = client.cookies.get("p072_csrf", "")
    client.headers.update({"X-CSRF-Token": token})
    return token


def _bootstrap_admin(app, client: TestClient, sender: RecordingEmailSender, clock: dict,
                     email: str = "root.admin@gmail.com"):
    with _db(app) as db:
        invitation = issue_admin_invitation(db, email=email, issued_by_operator="test-operator")
    assert client.post("/api/v1/auth/register", json={
        "email": email, "password": PASSWORD, "admin_invitation": invitation,
    }).status_code == 202
    verified = client.post("/api/v1/auth/verify-email", json={"token": sender.verification[-1][1]})
    enrollment = verified.json()["admin_mfa_enrollment_token"]
    setup = client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": enrollment})
    totp_secret = setup.json()["totp_secret"]
    assert client.post("/api/v1/auth/admin/mfa/confirm", json={
        "enrollment_token": enrollment, "totp_code": totp_at(totp_secret, int(clock["now"]) // 30),
    }).status_code == 200
    clock["now"] += 30
    login = client.post("/api/v1/auth/login", json={
        "email": email, "password": PASSWORD, "totp_code": totp_at(totp_secret, int(clock["now"]) // 30),
    })
    assert login.status_code == 200
    _csrf(client)
    return login.json()["user"]["id"], totp_secret


def _register_and_verify(client: TestClient, sender: RecordingEmailSender, email: str):
    assert client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD}).status_code == 202
    assert client.post("/api/v1/auth/verify-email", json={"token": sender.verification[-1][1]}).status_code == 200


def _create_user_client(app) -> TestClient:
    return TestClient(app)


def test_directory_rbac_search_filter_pagination_and_last_login(directory_system, monkeypatch):
    app, admin_client, sender = directory_system
    clock = {"now": 1_760_100_000.0}
    monkeypatch.setattr("permission_monitor.identity.mfa.time.time", lambda: clock["now"])
    admin_id, _ = _bootstrap_admin(app, admin_client, sender, clock)

    # Create users in distinct lifecycle states and roles.
    for email in ("alpha.user@gmail.com", "beta.user@gmail.com", "pending.user@gmail.com"):
        _register_and_verify(admin_client, sender, email)
    assert admin_client.post("/api/v1/auth/register", json={
        "email": "unverified.user@gmail.com", "password": PASSWORD,
    }).status_code == 202

    pending = admin_client.get("/api/v1/admin/users/pending").json()["items"]
    by_email = {item["email"]: item["id"] for item in pending}
    assert admin_client.post(f"/api/v1/admin/users/{by_email['alphauser@gmail.com']}/approve", json={}).status_code == 200
    assert admin_client.post(f"/api/v1/admin/users/{by_email['betauser@gmail.com']}/approve", json={}).status_code == 200
    assert admin_client.post(f"/api/v1/admin/users/{by_email['betauser@gmail.com']}/roles", json={"role": "approver"}).status_code == 200

    # Non-admin user (alpha) logs in to record last_login_at, then cannot access admin directory APIs.
    with _create_user_client(app) as user_client:
        login = user_client.post("/api/v1/auth/login", json={"email": "alpha.user@gmail.com", "password": PASSWORD})
        assert login.status_code == 200
        _csrf(user_client)
        assert user_client.get("/api/v1/admin/users").status_code == 403
        assert user_client.get(f"/api/v1/admin/users/{admin_id}").status_code == 403
        assert user_client.patch(f"/api/v1/admin/users/{by_email['betauser@gmail.com']}/status", json={"status": "suspended"}).status_code == 403
        assert user_client.post(f"/api/v1/admin/users/{by_email['betauser@gmail.com']}/roles", json={"role": "admin"}).status_code == 403
        assert user_client.delete(f"/api/v1/admin/users/{by_email['betauser@gmail.com']}/roles/approver").status_code == 403
        assert user_client.get(f"/api/v1/admin/users/{admin_id}/sessions").status_code == 403
        assert user_client.post(f"/api/v1/admin/users/{admin_id}/sessions/revoke-all").status_code == 403

    # Also verify approver (beta) cannot access admin directory or CSRF bypass.
    with _create_user_client(app) as approver_client:
        assert approver_client.post("/api/v1/auth/login", json={"email": "beta.user@gmail.com", "password": PASSWORD}).status_code == 200
        assert approver_client.post(
            f"/api/v1/admin/users/{by_email['alphauser@gmail.com']}/roles",
            json={"role": "admin"},
        ).status_code == 403  # CSRF check blocks before mutation
        _csrf(approver_client)
        assert approver_client.post(
            f"/api/v1/admin/users/{by_email['alphauser@gmail.com']}/roles",
            json={"role": "admin"},
        ).status_code == 403  # RBAC blocks even with valid CSRF

    # Pagination check: 5 total users, page_size=2 -> 3 pages.
    page1 = admin_client.get("/api/v1/admin/users?page=1&page_size=2")
    assert page1.status_code == 200
    body1 = page1.json()
    assert body1["total"] == 5
    assert body1["total_pages"] == 3
    assert len(body1["items"]) == 2
    page3 = admin_client.get("/api/v1/admin/users?page=3&page_size=2")
    assert len(page3.json()["items"]) == 1

    # Search by registered email.
    searched = admin_client.get("/api/v1/admin/users?search=alphauser")
    assert searched.status_code == 200
    assert [u["email"] for u in searched.json()["items"]] == ["alphauser@gmail.com"]
    alpha_entry = searched.json()["items"][0]
    assert alpha_entry["email_verified"] is True
    assert alpha_entry["admin_approved"] is True
    assert alpha_entry["mfa_enabled"] is False
    assert alpha_entry["created_at"] is not None
    assert alpha_entry["last_login_at"] is not None

    # Filter by status and role.
    filtered_status = admin_client.get("/api/v1/admin/users?status=pending_admin_approval")
    assert [u["email"] for u in filtered_status.json()["items"]] == ["pendinguser@gmail.com"]
    filtered_role = admin_client.get("/api/v1/admin/users?role=approver")
    assert [u["email"] for u in filtered_role.json()["items"]] == ["betauser@gmail.com"]


def test_last_admin_protection_promotion_mfa_enrollment_and_role_audit(directory_system, monkeypatch):
    app, admin_client, sender = directory_system
    clock = {"now": 1_760_200_000.0}
    monkeypatch.setattr("permission_monitor.identity.mfa.time.time", lambda: clock["now"])
    admin_id, root_secret = _bootstrap_admin(app, admin_client, sender, clock)

    # Last active Admin cannot self-suspend, self-revoke admin, or be demoted.
    assert admin_client.patch(f"/api/v1/admin/users/{admin_id}/status", json={"status": "suspended"}).status_code == 403
    assert admin_client.delete(f"/api/v1/admin/users/{admin_id}/roles/admin").status_code == 403

    # Existing active Admin retains active status and MFA config when granted another role.
    grant_auditor = admin_client.post(f"/api/v1/admin/users/{admin_id}/roles", json={"role": "auditor"})
    assert grant_auditor.status_code == 200
    assert grant_auditor.json()["account_status"] == "active"
    assert grant_auditor.json()["pending_admin_mfa"] is False
    assert "admin_mfa_enrollment_token" not in grant_auditor.json()
    assert admin_client.get("/api/v1/auth/me").status_code == 200

    # Approve a normal analyst and establish an active non-Admin session.
    _register_and_verify(admin_client, sender, "promoted.admin@gmail.com")
    candidate_id = admin_client.get("/api/v1/admin/users/pending").json()["items"][0]["id"]
    assert admin_client.post(f"/api/v1/admin/users/{candidate_id}/approve", json={"reason": "Promote candidate"}).status_code == 200

    with _create_user_client(app) as promoted_client:
        assert promoted_client.post("/api/v1/auth/login", json={
            "email": "promoted.admin@gmail.com", "password": PASSWORD,
        }).status_code == 200
        _csrf(promoted_client)
        assert promoted_client.get("/api/v1/auth/me").status_code == 200

        # Promoting non-MFA analyst to admin moves them to pending_admin_mfa and revokes active sessions.
        promoted = admin_client.post(f"/api/v1/admin/users/{candidate_id}/roles", json={"role": "admin"})
        assert promoted.status_code == 200
        assert promoted.headers.get("cache-control") == "no-store"
        prom_body = promoted.json()
        assert prom_body["account_status"] == "pending_admin_mfa"
        assert prom_body["pending_admin_mfa"] is True
        assert prom_body["revoked_sessions"] == 1
        enrollment_token = prom_body["admin_mfa_enrollment_token"]

        # Existing pre-promotion session & refresh token immediately fail; cannot activate via status PATCH; cannot log in without MFA.
        assert promoted_client.get("/api/v1/auth/me").status_code == 401
        assert promoted_client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": promoted_client.cookies.get("p072_csrf")}).status_code == 401
        assert admin_client.patch(f"/api/v1/admin/users/{candidate_id}/status", json={"status": "active"}).status_code == 409
        assert promoted_client.post("/api/v1/auth/login", json={
            "email": "promoted.admin@gmail.com", "password": PASSWORD,
        }).status_code == 403

        # Issuing a fresh enrollment token invalidates the earlier one, and completes MFA cleanly.
        reissued = admin_client.post(f"/api/v1/admin/users/{candidate_id}/mfa-enrollment")
        assert reissued.status_code == 200
        assert reissued.headers.get("cache-control") == "no-store"
        fresh_enrollment = reissued.json()["admin_mfa_enrollment_token"]
        assert promoted_client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": enrollment_token}).status_code == 400

        setup = promoted_client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": fresh_enrollment})
        assert setup.status_code == 200
        promoted_secret = setup.json()["totp_secret"]
        assert promoted_client.post("/api/v1/auth/admin/mfa/confirm", json={
            "enrollment_token": fresh_enrollment, "totp_code": totp_at(promoted_secret, int(clock["now"]) // 30),
        }).status_code == 200

        # Original bootstrap owner remains unchanged; promoted admin can now log in only with TOTP.
        with _db(app) as db:
            bootstrap = db.get(AdminBootstrapState, 1)
            assert bootstrap.completed_by_user_id == admin_id

        clock["now"] += 30
        assert promoted_client.post("/api/v1/auth/login", json={
            "email": "promoted.admin@gmail.com", "password": PASSWORD,
        }).status_code == 401
        ok_login = promoted_client.post("/api/v1/auth/login", json={
            "email": "promoted.admin@gmail.com", "password": PASSWORD,
            "totp_code": totp_at(promoted_secret, int(clock["now"]) // 30),
        })
        assert ok_login.status_code == 200
        assert "admin" in ok_login.json()["user"]["roles"]
        _csrf(promoted_client)

        # With 2 active Admins, promoted admin CANNOT protect against removing admin or suspending root ONLY when 1 remains:
        # First, promoted admin removes admin role from root -> succeeds because promoted admin remains active.
        app.state.rate_limit_backend.now += 120
        demote_root = promoted_client.delete(f"/api/v1/admin/users/{admin_id}/roles/admin")
        assert demote_root.status_code == 200
        assert "admin" not in demote_root.json()["roles"]
        assert admin_client.get("/api/v1/admin/users").status_code == 401

        # Re-grant admin to root: root already has MFA enabled, retains MFA credentials, and logs back in with TOTP.
        regrant_root = promoted_client.post(f"/api/v1/admin/users/{admin_id}/roles", json={"role": "admin"})
        assert regrant_root.status_code == 200
        assert regrant_root.json()["account_status"] == "active"
        assert "admin_mfa_enrollment_token" not in regrant_root.json()
        clock["now"] += 30
        assert admin_client.post("/api/v1/auth/login", json={
            "email": "root.admin@gmail.com", "password": PASSWORD,
            "totp_code": totp_at(root_secret, int(clock["now"]) // 30),
        }).status_code == 200
        _csrf(admin_client)
        assert admin_client.get("/api/v1/admin/users").status_code == 200

        # Suspend promoted admin, bringing active Admins back to 1 (root).
        assert admin_client.patch(f"/api/v1/admin/users/{candidate_id}/status", json={"status": "suspended"}).status_code == 200
        assert promoted_client.get("/api/v1/auth/me").status_code == 401

        # Granting a second analyst 'admin' without finishing MFA leaves active Admins == 1.
        _register_and_verify(admin_client, sender, "another.user@gmail.com")
        another_id = admin_client.get("/api/v1/admin/users/pending").json()["items"][0]["id"]
        assert admin_client.post(f"/api/v1/admin/users/{another_id}/approve", json={}).status_code == 200
        assert admin_client.post(f"/api/v1/admin/users/{another_id}/roles", json={"role": "admin"}).status_code == 200

        # Even if called on behalf of another actor, the sole remaining active Admin cannot be suspended, disabled, or stripped of admin.
        with _db(app) as db:
            other_actor = db.get(User, candidate_id)
            with pytest.raises(ValueError, match="last active Administrator"):
                update_account_status(db, target_id=admin_id, actor=other_actor, status="suspended")
            with pytest.raises(ValueError, match="last active Administrator"):
                update_account_status(db, target_id=admin_id, actor=other_actor, status="disabled")
            with pytest.raises(ValueError, match="last active Administrator"):
                revoke_user_role(db, target_id=admin_id, actor=other_actor, role_name="admin")

        # Revoking admin from 'another' while pending_admin_mfa revokes its enrollment tokens too.
        revoke_pending = admin_client.delete(f"/api/v1/admin/users/{another_id}/roles/admin")
        assert revoke_pending.status_code == 200
        with _db(app) as db:
            tokens = db.scalars(select(AdminMfaEnrollmentToken).where(AdminMfaEnrollmentToken.user_id == another_id)).all()
            assert all(t.revoked_at is not None for t in tokens)

    # Confirm root still accesses admin directory with retained MFA login.
    detail = admin_client.get(f"/api/v1/admin/users/{candidate_id}").json()
    event_types = {ev["event_type"] for ev in detail["recent_events"]}
    assert {"admin_role_granted", "admin_mfa_enrollment_issued", "admin_account_status"}.issubset(event_types)


def test_suspension_reactivation_and_session_revocation_do_not_restore_old_sessions(directory_system, monkeypatch):
    app, admin_client, sender = directory_system
    clock = {"now": 1_760_300_000.0}
    monkeypatch.setattr("permission_monitor.identity.mfa.time.time", lambda: clock["now"])
    admin_id, root_secret = _bootstrap_admin(app, admin_client, sender, clock)

    # Also test last-active-Admin protection against a suspended secondary Admin vs active Admin using service guard.
    _register_and_verify(admin_client, sender, "sessions.user@gmail.com")
    user_id = admin_client.get("/api/v1/admin/users/pending").json()["items"][0]["id"]
    assert admin_client.post(f"/api/v1/admin/users/{user_id}/approve", json={}).status_code == 200

    # Open two distinct sessions (client A and client B) for the same user.
    client_a = _create_user_client(app)
    client_b = _create_user_client(app)
    assert client_a.post("/api/v1/auth/login", json={"email": "sessions.user@gmail.com", "password": PASSWORD}).status_code == 200
    assert client_b.post("/api/v1/auth/login", json={"email": "sessions.user@gmail.com", "password": PASSWORD}).status_code == 200
    _csrf(client_a)
    _csrf(client_b)

    sessions_resp = admin_client.get(f"/api/v1/admin/users/{user_id}/sessions")
    assert sessions_resp.status_code == 200
    sessions = sessions_resp.json()["items"]
    assert len(sessions) == 2
    assert all(s["active"] is True for s in sessions)
    assert "token_digest" not in str(sessions)

    # Revoke single older session cleanly (sessions are ordered newest first -> index 1 is client_a).
    older_session_id = sessions[1]["session_id"]
    rev_single = admin_client.post(f"/api/v1/admin/users/{user_id}/sessions/{older_session_id}/revoke")
    assert rev_single.status_code == 200
    assert client_a.get("/api/v1/auth/me").status_code == 401
    assert client_a.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": client_a.cookies.get("p072_csrf")}).status_code == 401
    assert client_b.get("/api/v1/auth/me").status_code == 200

    # Open a 3rd session client_c, then test revoke-all.
    client_c = _create_user_client(app)
    assert client_c.post("/api/v1/auth/login", json={"email": "sessions.user@gmail.com", "password": PASSWORD}).status_code == 200
    _csrf(client_c)
    rev_all = admin_client.post(f"/api/v1/admin/users/{user_id}/sessions/revoke-all")
    assert rev_all.status_code == 200
    assert rev_all.json()["revoked_sessions"] == 2
    assert client_b.get("/api/v1/auth/me").status_code == 401
    assert client_c.get("/api/v1/auth/me").status_code == 401

    # Open session client_d, then suspend user -> revokes Session.revoked=True AND RefreshTokenFamily!
    client_d = _create_user_client(app)
    assert client_d.post("/api/v1/auth/login", json={"email": "sessions.user@gmail.com", "password": PASSWORD}).status_code == 200
    saved_csrf = _csrf(client_d)
    saved_refresh = client_d.cookies.get("p072_refresh")
    suspended = admin_client.patch(
        f"/api/v1/admin/users/{user_id}/status",
        json={"status": "suspended", "reason": "Policy review"},
    )
    assert suspended.status_code == 200
    assert suspended.json()["revoked_sessions"] == 1
    assert client_d.get("/api/v1/auth/me").status_code == 401
    assert client_d.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": saved_csrf}).status_code == 401
    with _db(app) as db:
        assert db.scalar(select(func.count()).select_from(Session).where(Session.user_id == user_id, Session.revoked.is_(False))) == 0
        assert db.scalar(select(func.count()).select_from(RefreshTokenFamily).where(RefreshTokenFamily.user_id == user_id, RefreshTokenFamily.revoked_at.is_(None))) == 0

    # Reactivate user -> old sessions stay revoked, never restored! Fresh login creates a new valid session.
    reactivated = admin_client.patch(f"/api/v1/admin/users/{user_id}/status", json={"status": "active"})
    assert reactivated.status_code == 200
    assert client_d.get("/api/v1/auth/me").status_code == 401
    assert client_d.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": saved_csrf, "Cookie": f"p072_refresh={saved_refresh}; p072_csrf={saved_csrf}"},
    ).status_code == 401
    with _create_user_client(app) as client_e:
        assert client_e.post("/api/v1/auth/login", json={"email": "sessions.user@gmail.com", "password": PASSWORD}).status_code == 200
        assert client_e.get("/api/v1/auth/me").status_code == 200

    # Verify all admin audit events were recorded without secrets/tokens.
    with _db(app) as db:
        event_types = set(db.scalars(select(AuthSecurityEvent.event_type)).all())
        assert {
            "admin_account_status",
            "admin_session_revoked",
            "admin_sessions_revoked_all",
        }.issubset(event_types)
        events_blob = " ".join(
            db.scalars(select(AuthSecurityEvent.metadata_redacted)).all()
        )
        assert PASSWORD not in events_blob
        assert root_secret not in events_blob
    client_a.close()
    client_b.close()
    client_c.close()
    client_d.close()
def test_admin_directory_fails_closed_when_rate_limit_backend_unavailable(
    directory_system, rate_limit_backend, monkeypatch
):
    app, admin_client, sender = directory_system
    clock = {"now": 1_760_100_000.0}

    monkeypatch.setattr(
        "permission_monitor.identity.mfa.time.time",
        lambda: clock["now"],
    )

    _bootstrap_admin(app, admin_client, sender, clock)

    rate_limit_backend.available = False
    unavailable = admin_client.get("/api/v1/admin/users")

    assert unavailable.status_code == 503
    assert unavailable.json() == {
        "detail": {
            "code": "rate_limit_unavailable",
            "message": "Service temporarily unavailable",
        },
    }

    rate_limit_backend.available = True
    recovered = admin_client.get("/api/v1/admin/users")
    assert recovered.status_code == 200