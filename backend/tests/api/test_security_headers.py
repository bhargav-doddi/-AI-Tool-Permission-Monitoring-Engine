import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from dataclasses import replace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from permission_monitor.api.main import create_app
from permission_monitor.api.settings import ApiSettings
from permission_monitor.storage.db import initialize_database


class NoopRateLimitBackend:
    def consume(self, _key, *, rule):
        return True, float(rule.window_seconds)

    def close(self):
        return None


def _production_settings(tmp_path):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = tmp_path / "jwt-private.pem"
    public_path = tmp_path / "jwt-public.pem"
    private_path.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public_path.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    cert_path = tmp_path / "tls-cert.pem"
    key_path = tmp_path / "tls-key.pem"
    tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    tls_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "console.example.test")])
    tls_cert = (
        x509.CertificateBuilder()
        .subject_name(tls_subject)
        .issuer_name(tls_subject)
        .public_key(tls_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("console.example.test")]), critical=False)
        .sign(tls_key, hashes.SHA256())
    )
    cert_path.write_bytes(tls_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(tls_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    mfa_key = base64.urlsafe_b64encode(b"t" * 32).decode("ascii").rstrip("=")
    checkpoint_directory = tmp_path / "audit-checkpoints"
    checkpoint_directory.mkdir()
    checkpoint_private = Ed25519PrivateKey.generate()
    checkpoint_private_path = tmp_path / "audit-checkpoint-private.pem"
    checkpoint_public_path = tmp_path / "audit-checkpoint-public.pem"
    checkpoint_private_path.write_bytes(checkpoint_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"synthetic-checkpoint-password"),
    ))
    checkpoint_public_pem = checkpoint_private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    checkpoint_key_id = hashlib.sha256(checkpoint_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )).hexdigest()
    checkpoint_public_path.write_text(json.dumps({
        "keys": {checkpoint_key_id: base64.b64encode(checkpoint_public_pem).decode("ascii")}
    }), encoding="utf-8")
    return ApiSettings(
        environment="production",
        database_url=f"sqlite:///{(tmp_path / 'production-config.sqlite3').as_posix()}",
        database_schema_mode="alembic",
        jwt_private_key_file=private_path,
        jwt_public_key_file=public_path,
        tls_cert_file=cert_path,
        tls_key_file=key_path,
        csrf_secret="test-csrf-secret-long-enough-for-production",
        mfa_encryption_key=mfa_key,
        redis_url="redis://127.0.0.1:16380/15",
        rate_limit_identity_secret="test-rate-limit-secret-long-enough-for-production",
        smtp_host="smtp.example.test",
        smtp_username="synthetic-user",
        smtp_password="synthetic-password",
        smtp_from_email="noreply@example.test",
        frontend_base_url="https://console.example.test",
        cors_origins=("https://console.example.test",),
        cookie_same_site="none",
        audit_checkpoint_directory=checkpoint_directory,
        audit_checkpoint_private_key_file=checkpoint_private_path,
        audit_checkpoint_trusted_keys_file=checkpoint_public_path,
        audit_checkpoint_private_key_password="synthetic-checkpoint-password",
    )


def test_development_api_responses_include_security_headers(api_client):
    response = api_client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Permissions-Policy"] == "camera=(), microphone=(), geolocation=()"
    assert response.headers["Content-Security-Policy"] == (
        "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
        "form-action 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:"
    )
    assert "Strict-Transport-Security" not in response.headers


def test_production_configuration_requires_tls_files_and_https_origins(tmp_path):
    settings = _production_settings(tmp_path)
    settings.validate()

    with pytest.raises(RuntimeError, match="P072_TLS_CERT_FILE and P072_TLS_KEY_FILE"):
        replace(settings, tls_key_file=None).validate()
    with pytest.raises(RuntimeError, match="HTTPS P072_FRONTEND_BASE_URL"):
        replace(settings, frontend_base_url="http://console.example.test").validate()
    with pytest.raises(RuntimeError, match="CORS origins must use HTTPS"):
        replace(settings, cors_origins=("http://console.example.test",)).validate()
    with pytest.raises(ValueError, match="non-empty absolute file"):
        replace(settings, tls_cert_file=tmp_path / "missing-cert.pem").validate()
    with pytest.raises(RuntimeError, match="external signed audit checkpoint"):
        replace(
            settings,
            audit_checkpoint_directory=None,
            audit_checkpoint_private_key_file=None,
            audit_checkpoint_trusted_keys_file=None,
            audit_checkpoint_private_key_password=None,
        ).validate()
    with pytest.raises(ValueError, match="between 365 and 3650"):
        replace(settings, audit_archive_retention_days=90).validate()


def test_production_rejects_http_and_emits_hsts_only_for_https(tmp_path):
    settings = _production_settings(tmp_path)
    app = create_app(settings, rate_limit_backend=NoopRateLimitBackend(), enable_retention_job=False)
    initialize_database(app.state.engine)

    with TestClient(app, base_url="http://console.example.test") as client:
        rejected = client.get("/api/v1/health")
        assert rejected.status_code == 426
        assert rejected.json() == {"detail": "HTTPS is required"}
        assert rejected.headers["X-Content-Type-Options"] == "nosniff"
        assert "Strict-Transport-Security" not in rejected.headers

    with TestClient(app, base_url="https://console.example.test") as client:
        secure = client.get("/api/v1/health")
        assert secure.status_code == 200
        assert secure.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"


def test_production_samesite_lax_strict_none_and_secure_cookie_flags(tmp_path):
    settings = _production_settings(tmp_path)
    for mode in ("lax", "strict", "none"):
        replace(settings, cookie_same_site=mode).validate()

    with pytest.raises(ValueError, match="SameSite=None"):
        ApiSettings(database_url=f"sqlite:///{(tmp_path / 'dev.db').as_posix()}", cookie_same_site="none").validate()
    with pytest.raises(ValueError, match="P072_COOKIE_SAMESITE"):
        replace(settings, cookie_same_site="bogus").validate()

    strict_settings = replace(settings, cookie_same_site="strict")
    app = create_app(strict_settings, rate_limit_backend=NoopRateLimitBackend(), enable_retention_job=False)
    initialize_database(app.state.engine)
    from datetime import datetime, timezone
    from permission_monitor.identity.passwords import hash_password
    from permission_monitor.storage.models import Role, User, UserRole

    with app.state.session_factory() as db:
        now = datetime.now(timezone.utc)
        role = Role(id="r-analyst", name="analyst")
        user = User(
            id="u-prod",
            username="prodanalyst@gmail.com",
            email="prodanalyst@gmail.com",
            password_hash=hash_password("Correct Horse Battery Staple 42!"),
            active=True,
            account_status="active",
            email_verified_at=now,
            admin_approved_at=now,
        )
        db.add_all([role, user, UserRole(user=user, role=role)])
        db.commit()

    with TestClient(app, base_url="https://console.example.test") as client:
        login = client.post("/api/v1/auth/login", json={
            "email": "prod.analyst@gmail.com",
            "password": "Correct Horse Battery Staple 42!",
        })
        assert login.status_code == 200
        set_cookies = login.headers.get_list("set-cookie")
        access_cookie = next(c for c in set_cookies if c.startswith("p072_access="))
        refresh_cookie = next(c for c in set_cookies if c.startswith("p072_refresh="))
        csrf_cookie = next(c for c in set_cookies if c.startswith("p072_csrf="))
        for raw in (access_cookie, refresh_cookie, csrf_cookie):
            assert "secure" in raw.lower()
            assert "samesite=strict" in raw.lower()
        assert "httponly" in access_cookie.lower()
        assert "httponly" in refresh_cookie.lower()


def test_csrf_binds_session_id_and_preserves_origin_and_bearer_rules(api_client, api_tokens, tmp_path):
    from datetime import datetime, timezone
    from permission_monitor.identity.passwords import hash_password
    from permission_monitor.identity.service import create_session
    from permission_monitor.identity.tokens import issue_access_token, issue_csrf_token
    from permission_monitor.storage.models import Role, User, UserRole

    # Legitimate Bearer token request on task endpoint works without CSRF cookies.
    bearer_ok = api_client.post(
        "/api/v1/tasks",
        headers={"Authorization": f"Bearer {api_tokens['analyst']}"},
        json={"task": "Read docs", "proposal": {"tool_name": "search_docs", "arguments": {"query": "policy"}}},
    )
    assert bearer_ok.status_code == 201

    # Invalid Origin is rejected even when Bearer or CSRF is supplied.
    for bad_origin in ("http://evil.example", "null", ""):
        bad = api_client.post(
            "/api/v1/tasks",
            headers={"Authorization": f"Bearer {api_tokens['analyst']}", "Origin": bad_origin},
            json={"task": "Read docs", "proposal": {"tool_name": "search_docs", "arguments": {"query": "policy"}}},
        )
        assert bad.status_code == 403
        assert bad.json() == {"detail": "Origin is not allowed"}

    # Cookie-only endpoints (/auth/refresh, /auth/logout) do not accept Bearer CSRF bypass.
    app = api_client.app
    with app.state.session_factory() as db:
        now = datetime.now(timezone.utc)
        user = db.query(User).filter(User.email == "test-analyst@gmail.com").one()
        sess_a, _fam_a, _ref_a = create_session(db, user=user, request_id="req-a")
        sess_b, _fam_b, _ref_b = create_session(db, user=user, request_id="req-b")
        sid_a, sid_b = sess_a.id, sess_b.id

    access_b = issue_access_token(
        settings=app.state.settings,
        private_key=app.state.jwt_private_key,
        user_id=user.id,
        session_id=sid_b,
    )
    csrf_a = issue_csrf_token(sid_a, app.state.csrf_secret)
    csrf_b = issue_csrf_token(sid_b, app.state.csrf_secret)

    # Cookie-only /auth/logout with Bearer but no CSRF fails with 403 (even if access/refresh cookies exist).
    with TestClient(app) as isolated_client:
        logout_bypass = isolated_client.post(
            "/api/v1/auth/logout",
            cookies={"p072_access": access_b, "p072_csrf": csrf_b},
            headers={"Authorization": f"Bearer {access_b}"},
        )
        assert logout_bypass.status_code == 403

        # Cross-session CSRF reuse: valid CSRF token from session A paired with access JWT from session B -> 403.
        cross_session = isolated_client.post(
            "/api/v1/tasks",
            cookies={"p072_access": access_b, "p072_csrf": csrf_a},
            headers={"X-CSRF-Token": csrf_a},
            json={"task": "Read docs", "proposal": {"tool_name": "search_docs", "arguments": {"query": "policy"}}},
        )
        assert cross_session.status_code == 403
        assert cross_session.json() == {"detail": "CSRF validation failed"}

        # Tampered p072_access cookie paired with valid p072_csrf -> 403.
        tampered = isolated_client.post(
            "/api/v1/tasks",
            cookies={"p072_access": "not.a.jwt", "p072_csrf": csrf_b},
            headers={"X-CSRF-Token": csrf_b},
            json={"task": "Read docs", "proposal": {"tool_name": "search_docs", "arguments": {"query": "policy"}}},
        )
        assert tampered.status_code == 403

        # Same-session p072_access + matching p072_csrf succeeds.
        same_session = isolated_client.post(
            "/api/v1/tasks",
            cookies={"p072_access": access_b, "p072_csrf": csrf_b},
            headers={"X-CSRF-Token": csrf_b, "Origin": "http://localhost:5173"},
            json={"task": "Read docs", "proposal": {"tool_name": "search_docs", "arguments": {"query": "policy"}}},
        )
        assert same_session.status_code == 201
