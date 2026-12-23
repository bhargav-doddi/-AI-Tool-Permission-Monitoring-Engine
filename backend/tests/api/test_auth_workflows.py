from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from permission_monitor.api.main import create_app
from permission_monitor.api.settings import ApiSettings
from permission_monitor.identity.mfa import totp_at
from permission_monitor.identity.service import (
    bootstrap_existing_admin,
    issue_admin_invitation,
    reissue_admin_enrollment,
)
from permission_monitor.storage.db import make_session_factory
from permission_monitor.storage.models import (
    AdminAccountDecision, AdminMfaEnrollmentToken, AuthSecurityEvent,
    EmailVerificationToken, MfaCredential, MfaRecoveryCode, PasswordResetToken, RefreshToken,
    RefreshTokenFamily, Session, User, UserRole,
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
def auth_system(tmp_path, rate_limit_backend):
    settings = ApiSettings(
        project_root=ROOT,
        environment="development",
        database_url=f"sqlite:///{(tmp_path / 'auth.sqlite3').as_posix()}",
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


def _csrf(client):
    token = client.cookies.get("p072_csrf", "")
    client.headers.update({"X-CSRF-Token": token})
    return token


def _bootstrap_admin(app, client, sender, email="root.user@gmail.com"):
    with _db(app) as db:
        invitation = issue_admin_invitation(db, email=email, issued_by_operator="test-operator")
    registered = client.post("/api/v1/auth/register", json={
        "email": email, "password": PASSWORD, "admin_invitation": invitation,
    })
    assert registered.status_code == 202
    verification = sender.verification[-1][1]
    verified = client.post("/api/v1/auth/verify-email", json={"token": verification})
    assert verified.status_code == 200
    enrollment = verified.json()["admin_mfa_enrollment_token"]
    setup = client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": enrollment})
    assert setup.status_code == 200
    secret = setup.json()["totp_secret"]
    counter = int(datetime.now(timezone.utc).timestamp()) // 30
    confirmed = client.post("/api/v1/auth/admin/mfa/confirm", json={
        "enrollment_token": enrollment, "totp_code": totp_at(secret, counter),
    })
    assert confirmed.status_code == 200
    current = int(datetime.now(timezone.utc).timestamp()) // 30
    next_counter = max(counter + 1, current)
    logged_in = client.post("/api/v1/auth/login", json={
        "email": email, "password": PASSWORD, "totp_code": totp_at(secret, next_counter),
    })
    assert logged_in.status_code == 200, logged_in.text
    assert logged_in.json()["csrf_token"] == client.cookies.get("p072_csrf")
    replayed_code = client.post("/api/v1/auth/login", json={
        "email": email, "password": PASSWORD, "totp_code": totp_at(secret, next_counter),
    })
    assert replayed_code.status_code == 401
    _csrf(client)
    return logged_in.json()["user"]["id"]


def _register_and_verify(client, sender, email="analyst.user@gmail.com", password=PASSWORD):
    response = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert response.status_code == 202
    canonical = email.lower().split("@", 1)[0].split("+", 1)[0].replace(".", "") + "@gmail.com"
    token = next(token for address, token in reversed(sender.verification) if address == canonical)
    verified = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert verified.status_code == 200
    return verified


def _activate_user_through_admin(app, client, sender, email):
    _register_and_verify(client, sender, email=email)
    pending = client.get("/api/v1/admin/users/pending")
    canonical = email.lower().split("@", 1)[0].split("+", 1)[0].replace(".", "") + "@gmail.com"
    candidate = next(item for item in pending.json()["items"] if item["email"] == canonical)
    approved = client.post(f"/api/v1/admin/users/{candidate['id']}/approve", json={})
    assert approved.status_code == 200
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": _csrf(client)})
    login = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert login.status_code == 200
    _csrf(client)


def test_registration_duplicate_gmail_alias_argon_hash_and_role_is_server_controlled(auth_system):
    app, client, sender = auth_system
    payload = {"email": "Example.User+one@gmail.com", "password": PASSWORD}
    first = client.post("/api/v1/auth/register", json=payload)
    second = client.post("/api/v1/auth/register", json={
        "email": "exampleuser@googlemail.com", "password": PASSWORD,
    })
    assert first.status_code == second.status_code == 202
    assert len(sender.verification) == 1
    with _db(app) as db:
        user = db.scalar(select(User).where(User.email == "exampleuser@gmail.com"))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert PASSWORD not in user.password_hash
        assert user.account_status == "pending_email_verification"
        assert user.active is False
        assert [link.role.name for link in user.role_links] == ["analyst"]
    escalation = client.post("/api/v1/auth/register", json={
        "email": "attacker@gmail.com", "password": PASSWORD, "roles": ["admin"],
    })
    assert escalation.status_code == 422


def test_registration_requires_configured_email_provider(auth_system):
    app, client, _sender = auth_system
    app.state.email_sender = None
    response = client.post("/api/v1/auth/register", json={"email": "nobody@gmail.com", "password": PASSWORD})
    assert response.status_code == 503
    with _db(app) as db:
        assert db.scalar(select(func.count()).select_from(User)) == 0


def test_verification_expiry_and_login_state_rejections(auth_system):
    app, client, sender = auth_system
    response = client.post("/api/v1/auth/register", json={"email": "unverified@gmail.com", "password": PASSWORD})
    assert response.status_code == 202
    token = sender.verification[-1][1]
    login = client.post("/api/v1/auth/login", json={"email": "unverified@gmail.com", "password": PASSWORD})
    assert login.status_code == 403
    assert login.json()["detail"]["code"] == "email_verification_required"
    with _db(app) as db:
        login_ev = db.scalar(select(AuthSecurityEvent).where(AuthSecurityEvent.event_type == "login"))
        assert login_ev is not None
        assert login_ev.outcome == "pending_email_verification"
        record = db.scalar(select(EmailVerificationToken))
        record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    expired = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert expired.status_code == 400

    _register_and_verify(client, sender, email="pending@gmail.com")
    pending_login = client.post("/api/v1/auth/login", json={"email": "pending@gmail.com", "password": PASSWORD})
    assert pending_login.status_code == 403
    assert pending_login.json()["detail"]["code"] == "admin_approval_pending"
    assert client.post("/api/v1/auth/login", json={"email": "pending@gmail.com", "password": "incorrect-password"}).status_code == 401


def test_bootstrap_admin_totp_approves_independent_account_and_protected_roles(auth_system):
    app, client, sender = auth_system
    admin_id = _bootstrap_admin(app, client, sender)
    self_approve = client.post(f"/api/v1/admin/users/{admin_id}/approve", json={})
    assert self_approve.status_code == 403

    _register_and_verify(client, sender, email="analyst@gmail.com")
    pending_login = client.post("/api/v1/auth/login", json={"email": "analyst@gmail.com", "password": PASSWORD})
    assert pending_login.status_code == 403
    assert pending_login.json()["detail"]["code"] == "admin_approval_pending"
    pending = client.get("/api/v1/admin/users/pending")
    assert pending.status_code == 200
    candidate = next(item for item in pending.json()["items"] if item["email"] == "analyst@gmail.com")
    approved = client.post(f"/api/v1/admin/users/{candidate['id']}/approve", json={"reason": "Verified onboarding"})
    assert approved.status_code == 200
    with _db(app) as db:
        decision = db.scalar(select(AdminAccountDecision).where(AdminAccountDecision.target_user_id == candidate["id"]))
        assert decision.admin_user_id == admin_id
        assert decision.decision == "approve"

    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": _csrf(client)})
    login = client.post("/api/v1/auth/login", json={"email": "analyst@gmail.com", "password": PASSWORD})
    assert login.status_code == 200
    assert login.json()["user"]["roles"] == ["analyst"]
    _csrf(client)
    assert client.get("/api/v1/auth/me").status_code == 200
    assert client.get("/api/v1/approvals").status_code == 403
    assert client.post("/api/v1/tasks", json={"task": "x", "proposal": {"tool_name": "search_docs", "arguments": {"query": "access"}}},
                       headers={"X-CSRF-Token": client.cookies.get("p072_csrf")}).status_code in {201, 422}


def test_refresh_rotation_replay_revokes_family_logout_and_expired_access(auth_system):
    app, client, sender = auth_system
    _bootstrap_admin(app, client, sender)
    csrf_context = client.get("/api/v1/auth/csrf")
    assert csrf_context.status_code == 200
    assert csrf_context.json()["csrf_token"] == client.cookies.get("p072_csrf")
    client.headers.update({"X-CSRF-Token": csrf_context.json()["csrf_token"]})
    _activate_user_through_admin(app, client, sender, "session.user@gmail.com")
    csrf = _csrf(client)
    who_am_i = client.get("/api/v1/auth/me")
    assert who_am_i.status_code == 200
    assert who_am_i.json()["csrf_token"] == client.cookies.get("p072_csrf")
    old_refresh = client.cookies.get("p072_refresh")
    rotated = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert rotated.status_code == 200
    assert rotated.json()["csrf_token"] == client.cookies.get("p072_csrf")
    new_refresh = client.cookies.get("p072_refresh")
    assert new_refresh and new_refresh != old_refresh
    replay = client.post("/api/v1/auth/refresh", headers={
        "X-CSRF-Token": client.cookies.get("p072_csrf"),
        "Cookie": f"p072_refresh={old_refresh}; p072_csrf={client.cookies.get('p072_csrf')}",
    })
    assert replay.status_code == 401
    with _db(app) as db:
        family = db.scalar(select(RefreshTokenFamily))
        session = db.get(Session, family.session_id)
        assert family.revoked_at is not None
        assert session.revoked is True


def test_logout_revokes_session_and_access_token_expiry_is_enforced(auth_system):
    app, client, sender = auth_system
    _bootstrap_admin(app, client, sender)
    _activate_user_through_admin(app, client, sender, "logout.user@gmail.com")
    csrf = _csrf(client)
    token = client.cookies.get("p072_access")
    claims = {"sub": "none", "sid": "none", "jti": "expired", "iss": app.state.settings.jwt_issuer,
              "aud": app.state.settings.jwt_audience,
              "iat": datetime.now(timezone.utc) - timedelta(minutes=30),
              "nbf": datetime.now(timezone.utc) - timedelta(minutes=30),
              "exp": datetime.now(timezone.utc) - timedelta(minutes=1)}
    expired = jwt.encode(claims, app.state.jwt_private_key, algorithm="RS256",
                         headers={"kid": app.state.settings.jwt_key_id})
    assert client.get("/api/v1/auth/me", cookies={"p072_access": expired}).status_code == 401
    logout = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout.status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401
    assert token


def test_password_reset_single_use_and_revokes_active_sessions(auth_system):
    app, client, sender = auth_system
    _bootstrap_admin(app, client, sender)
    _activate_user_through_admin(app, client, sender, "reset.user@gmail.com")
    _csrf(client)
    assert client.post("/api/v1/auth/forgot-password", json={"email": "reset.user@gmail.com"}).status_code == 202
    reset_token = sender.reset[-1][1]
    result = client.post("/api/v1/auth/reset-password", json={"token": reset_token, "password": "Another Correct Horse 43!"})
    assert result.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.post("/api/v1/auth/reset-password", json={"token": reset_token, "password": "Third Correct Horse 44!"}).status_code == 400
    assert client.post("/api/v1/auth/login", json={"email": "reset.user@gmail.com", "password": PASSWORD}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": "reset.user@gmail.com", "password": "Another Correct Horse 43!"}).status_code == 200
    with _db(app) as db:
        assert db.scalar(select(func.count()).select_from(PasswordResetToken)) == 1
        assert db.scalar(select(func.count()).select_from(RefreshToken)) >= 1


def test_reissued_enrollment_completes_mfa_single_use_expiry_key_mismatch_and_admin_login(
    auth_system, tmp_path
):
    app, client, sender = auth_system
    admin_email = "first.admin@gmail.com"
    bootstrap_secret = "Bootstrap-Operator-Secret-Value-At-Least-43-Chars"

    # 1. Ordinary user registers, verifies email, lands in pending_admin_approval, then promoted.
    _register_and_verify(client, sender, email=admin_email)
    with _db(app) as db:
        promoted = bootstrap_existing_admin(
            db, email=admin_email, secret=bootstrap_secret, issued_by_operator="op-bootstrap"
        )
        assert promoted.account_status == "pending_admin_mfa"

    # 2. Issue token 1, then reissue token 2 (invalidating token 1).
    with _db(app) as db:
        token1 = reissue_admin_enrollment(
            db,
            settings=app.state.settings,
            private_key=app.state.jwt_private_key,
            email=admin_email,
            secret=bootstrap_secret,
            issued_by_operator="op-1",
        )
        token2 = reissue_admin_enrollment(
            db,
            settings=app.state.settings,
            private_key=app.state.jwt_private_key,
            email=admin_email,
            secret=bootstrap_secret,
            issued_by_operator="op-2",
        )

    assert client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": token1}).status_code == 400

    # Key mismatch / wrong kid rejected.
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    wrong_token = jwt.encode(
        {
            "sub": promoted.id, "purpose": "admin_mfa_enrollment", "jti": "wrong-key-jti",
            "iss": app.state.settings.jwt_issuer, "aud": app.state.settings.jwt_audience,
            "iat": now, "nbf": now, "exp": now + timedelta(minutes=10),
        },
        wrong_key, algorithm="RS256", headers={"kid": app.state.settings.jwt_key_id},
    )
    assert client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": wrong_token}).status_code == 400

    # Expired enrollment token rejected.
    expired_token = jwt.encode(
        {
            "sub": promoted.id, "purpose": "admin_mfa_enrollment", "jti": "expired-jti",
            "iss": app.state.settings.jwt_issuer, "aud": app.state.settings.jwt_audience,
            "iat": now - timedelta(minutes=20), "nbf": now - timedelta(minutes=20),
            "exp": now - timedelta(minutes=1),
        },
        app.state.jwt_private_key, algorithm="RS256",
        headers={"kid": app.state.settings.jwt_key_id},
    )
    assert client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": expired_token}).status_code == 400

    # 3. Valid token2 completes setup and confirmation; invalid TOTP is rejected first.
    setup = client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": token2})
    assert setup.status_code == 200
    secret = setup.json()["totp_secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")

    bad_confirm = client.post("/api/v1/auth/admin/mfa/confirm", json={
        "enrollment_token": token2, "totp_code": "000000",
    })
    if totp_at(secret, int(datetime.now(timezone.utc).timestamp()) // 30) != "000000":
        assert bad_confirm.status_code == 400

    counter = int(datetime.now(timezone.utc).timestamp()) // 30
    confirmed = client.post("/api/v1/auth/admin/mfa/confirm", json={
        "enrollment_token": token2, "totp_code": totp_at(secret, counter),
    })
    assert confirmed.status_code == 200
    assert confirmed.json()["status"] == "active"

    # Single-use: token2 cannot be reused for setup or confirm.
    assert client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": token2}).status_code == 400
    assert client.post("/api/v1/auth/admin/mfa/confirm", json={
        "enrollment_token": token2, "totp_code": totp_at(secret, counter + 1),
    }).status_code == 400

    with _db(app) as db:
        refreshed = db.get(User, promoted.id)
        cred = db.get(MfaCredential, promoted.id)
        assert refreshed.account_status == "active" and refreshed.active is True
        assert cred is not None and cred.enabled_at is not None
        assert db.scalar(select(func.count()).select_from(AdminMfaEnrollmentToken).where(
            AdminMfaEnrollmentToken.consumed_at.is_not(None)
        )) == 1
        assert db.scalar(select(func.count()).select_from(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "admin_mfa_enrollment_reissue",
            AuthSecurityEvent.outcome == "issued",
        )) == 2

    # 4. Admin login requires TOTP, rejects replayed TOTP, succeeds with fresh TOTP.
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD,
    }).status_code == 401
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "totp_code": totp_at(secret, counter),
    }).status_code == 401
    fresh_counter = max(counter + 1, int(datetime.now(timezone.utc).timestamp()) // 30)
    logged_in = client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "totp_code": totp_at(secret, fresh_counter),
    })
    assert logged_in.status_code == 200
    assert "admin" in logged_in.json()["user"]["roles"]
    assert client.get("/api/v1/auth/me").status_code == 200

    # Non-admin login remains password-only without TOTP.
    _csrf(client)
    _activate_user_through_admin(app, client, sender, "ordinary.analyst@gmail.com")
    assert client.get("/api/v1/auth/me").json()["roles"] == ["analyst"]

    # 5. CLI reissue script rejects unauthorized secret on isolated SQLite file.
    cli_db = tmp_path / "cli_reissue.sqlite3"
    priv_file = tmp_path / "jwt_priv.pem"
    pub_file = tmp_path / "jwt_pub.pem"
    secret_file = tmp_path / "bad_secret.txt"
    priv_file.write_bytes(app.state.jwt_private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    pub_file.write_bytes(app.state.jwt_public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    secret_file.write_text("Z" * 43, encoding="ascii")
    cli_db.write_bytes((tmp_path / "auth.sqlite3").read_bytes())
    cli_env = {
        "PATH": "",
        "SYSTEMROOT": str(Path("C:/Windows")),
        "P072_DATABASE_URL": f"sqlite:///{cli_db.as_posix()}",
        "P072_JWT_PRIVATE_KEY_FILE": str(priv_file),
        "P072_JWT_PUBLIC_KEY_FILE": str(pub_file),
        "P072_FIRST_ADMIN_BOOTSTRAP_SECRET_FILE": str(secret_file),
    }
    proc = subprocess.run(
        [sys.executable, str(ROOT / "backend" / "scripts" / "reissue_admin_mfa_enrollment.py"),
         "--email", admin_email, "--operator", "cli-test"],
        cwd=str(ROOT / "backend"),
        env=cli_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 1


def test_mfa_recovery_codes_lifecycle_regeneration_exhaustion_and_status_guards(
    auth_system, monkeypatch
):
    app, client, sender = auth_system
    clock = {"now": 1_760_000_000.0}
    monkeypatch.setattr("permission_monitor.identity.mfa.time.time", lambda: clock["now"])
    admin_email = "recovery.admin@gmail.com"
    with _db(app) as db:
        invitation = issue_admin_invitation(db, email=admin_email, issued_by_operator="test-operator")
    assert client.post("/api/v1/auth/register", json={
        "email": admin_email, "password": PASSWORD, "admin_invitation": invitation,
    }).status_code == 202
    verified = client.post("/api/v1/auth/verify-email", json={"token": sender.verification[-1][1]})
    enrollment = verified.json()["admin_mfa_enrollment_token"]
    setup = client.post("/api/v1/auth/admin/mfa/setup", json={"enrollment_token": enrollment})
    totp_secret = setup.json()["totp_secret"]
    confirm_counter = int(clock["now"]) // 30
    assert client.post("/api/v1/auth/admin/mfa/confirm", json={
        "enrollment_token": enrollment, "totp_code": totp_at(totp_secret, confirm_counter),
    }).status_code == 200

    # Unauthenticated / missing-CSRF cannot access recovery code endpoints.
    assert client.get("/api/v1/auth/mfa/recovery-codes").status_code == 401
    assert client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": PASSWORD, "totp_code": "123456",
    }).status_code == 403
    assert client.post(
        "/api/v1/auth/mfa/recovery-codes",
        headers={"Authorization": "Bearer invalid-token"},
        json={"password": PASSWORD, "totp_code": "123456"},
    ).status_code == 401

    clock["now"] += 30
    login_counter = int(clock["now"]) // 30
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "totp_code": totp_at(totp_secret, login_counter),
    }).status_code == 200

    # Missing CSRF is rejected.
    assert client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": PASSWORD, "totp_code": totp_at(totp_secret, login_counter + 1),
    }).status_code == 403

    csrf = _csrf(client)
    status_before = client.get("/api/v1/auth/mfa/recovery-codes")
    assert status_before.status_code == 200
    assert status_before.json() == {
        "mfa_enabled": True, "total_codes": 0, "remaining_codes": 0, "last_generated_at": None,
    }

    # Reauthentication rejects wrong password and replayed/invalid TOTP.
    assert client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": "Wrong-Password-Value-42!", "totp_code": totp_at(totp_secret, login_counter + 1),
    }).status_code == 401
    assert client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": PASSWORD, "totp_code": totp_at(totp_secret, login_counter),
    }).status_code == 401

    # Generate 10 recovery codes with valid password + fresh TOTP.
    clock["now"] += 30
    gen_counter = int(clock["now"]) // 30
    generated = client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": PASSWORD, "totp_code": totp_at(totp_secret, gen_counter),
    })
    assert generated.status_code == 200
    assert generated.headers.get("cache-control") == "no-store"
    gen_body = generated.json()
    first_batch = gen_body["recovery_codes"]
    assert len(first_batch) == 10
    assert gen_body["regenerated"] is False
    assert gen_body["total_codes"] == 10 and gen_body["remaining_codes"] == 10

    # Plaintext codes are never stored in DB or audit events.
    with _db(app) as db:
        digests = [row.code_digest for row in db.scalars(select(MfaRecoveryCode)).all()]
        events_text = " ".join(e.metadata_redacted for e in db.scalars(select(AuthSecurityEvent)).all())
        for code in first_batch:
            assert code not in digests
            assert code not in events_text

    # Replaying the TOTP used for generation fails.
    assert client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": PASSWORD, "totp_code": totp_at(totp_secret, gen_counter),
    }).status_code == 401

    # Status never leaks plaintext codes.
    status_after = client.get("/api/v1/auth/mfa/recovery-codes")
    assert status_after.status_code == 200
    assert "recovery_codes" not in status_after.json()
    assert status_after.json()["remaining_codes"] == 10

    # Create a normal analyst without MFA; verify cannot generate recovery codes.
    _activate_user_through_admin(app, client, sender, "no.mfa.analyst@gmail.com")
    assert client.get("/api/v1/auth/mfa/recovery-codes").json()["mfa_enabled"] is False
    assert client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": PASSWORD, "totp_code": "123456",
    }).status_code == 409
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": _csrf(client)}).status_code == 204

    # Both totp_code and recovery_code rejected together.
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD,
        "totp_code": "123456", "recovery_code": first_batch[0],
    }).status_code == 422

    # Use first recovery code (lowercase without hyphens) to log in.
    code0_variant = first_batch[0].replace("-", "").lower()
    rec_login = client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "recovery_code": code0_variant,
    })
    assert rec_login.status_code == 200
    assert "admin" in rec_login.json()["user"]["roles"]
    _csrf(client)
    assert client.get("/api/v1/auth/mfa/recovery-codes").json()["remaining_codes"] == 9
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": _csrf(client)}).status_code == 204

    # Reuse of consumed recovery code is rejected.
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "recovery_code": first_batch[0],
    }).status_code == 401

    # Regeneration invalidates all remaining codes from first_batch.
    clock["now"] += 30
    regen_counter = int(clock["now"]) // 30
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "totp_code": totp_at(totp_secret, regen_counter),
    }).status_code == 200
    _csrf(client)
    clock["now"] += 30
    regen = client.post("/api/v1/auth/mfa/recovery-codes", json={
        "password": PASSWORD, "totp_code": totp_at(totp_secret, int(clock["now"]) // 30),
    })
    assert regen.status_code == 200
    assert regen.json()["regenerated"] is True
    second_batch = regen.json()["recovery_codes"]
    assert set(second_batch).isdisjoint(set(first_batch))
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": _csrf(client)}).status_code == 204

    # Unused code from first batch is invalidated.
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "recovery_code": first_batch[1],
    }).status_code == 401

    # Recovery code cannot bypass suspended account status and is not consumed while suspended.
    with _db(app) as db:
        admin_user = db.scalar(select(User).where(User.email == "recoveryadmin@gmail.com"))
        admin_user.account_status = "suspended"
        admin_user.active = False
        db.commit()
    suspended = client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "recovery_code": second_batch[0],
    })
    assert suspended.status_code == 403
    assert suspended.json()["detail"]["code"] == "account_suspended"
    with _db(app) as db:
        admin_user = db.scalar(select(User).where(User.email == "recoveryadmin@gmail.com"))
        admin_user.account_status = "active"
        admin_user.active = True
        db.commit()

    # Exhaust all 10 codes from second_batch (advancing mock rate-limit windows)
    # and verify exhaustion audit event + 11th rejection.
    for idx, code in enumerate(second_batch):
        if idx % 4 == 0:
            app.state.rate_limit_backend.now += 3600
        ok = client.post("/api/v1/auth/login", json={
            "email": admin_email, "password": PASSWORD, "recovery_code": code,
        })
        assert ok.status_code == 200
        _csrf(client)
        assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": _csrf(client)}).status_code == 204

    app.state.rate_limit_backend.now += 3600
    assert client.post("/api/v1/auth/login", json={
        "email": admin_email, "password": PASSWORD, "recovery_code": second_batch[-1],
    }).status_code == 401
    with _db(app) as db:
        assert db.scalar(select(func.count()).select_from(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "mfa_recovery_codes_exhausted",
            AuthSecurityEvent.outcome == "exhausted",
        )) == 1
        assert db.scalar(select(func.count()).select_from(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "mfa_recovery_codes_generated",
        )) == 1
        assert db.scalar(select(func.count()).select_from(AuthSecurityEvent).where(
            AuthSecurityEvent.event_type == "mfa_recovery_codes_regenerated",
        )) == 1


def test_login_and_verify_map_database_errors_to_safe_503(auth_system, monkeypatch):
    from sqlalchemy.exc import OperationalError

    _app, client, _sender = auth_system

    def _boom(*_args, **_kwargs):
        raise OperationalError("SELECT 1", {}, Exception("sensitive-db-string"))

    monkeypatch.setattr("permission_monitor.api.auth_routes.authenticate_password", _boom)
    login_resp = client.post("/api/v1/auth/login", json={"email": "user@gmail.com", "password": PASSWORD})
    assert login_resp.status_code == 503
    assert login_resp.json() == {"detail": "Authentication service unavailable"}
    assert "sensitive-db-string" not in login_resp.text

    monkeypatch.setattr("permission_monitor.api.auth_routes.verify_email", _boom)
    verify_resp = client.post("/api/v1/auth/verify-email", json={"token": "x" * 32})
    assert verify_resp.status_code == 503
    assert verify_resp.json() == {"detail": "Verification service unavailable"}
    assert "sensitive-db-string" not in verify_resp.text
