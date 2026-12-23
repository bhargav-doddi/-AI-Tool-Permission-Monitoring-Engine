"""Focused tests for Task 5D.11A trusted reverse-proxy, host validation, and production HTTPS hardening."""
from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
import httpx
import pytest

from permission_monitor.api.main import create_app
from permission_monitor.api.proxy import parse_trusted_proxy_networks, validate_allowed_hosts
from permission_monitor.api.settings import ApiSettings
from permission_monitor.storage.db import initialize_database


class _TrackingRateLimitBackend:
    def __init__(self):
        self.keys: list[str] = []

    def consume(self, key, *, rule):
        self.keys.append(key)
        return True, float(rule.window_seconds)

    def check_health(self):
        return True

    def close(self):
        return None


def _prod_settings(tmp_path, **overrides) -> ApiSettings:
    jwt_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwt_priv_path = tmp_path / "jwt-priv.pem"
    jwt_pub_path = tmp_path / "jwt-pub.pem"
    jwt_priv_path.write_bytes(
        jwt_priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    jwt_pub_path.write_bytes(
        jwt_priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "console.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(tls_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("console.example.test")]), critical=False)
        .sign(tls_key, hashes.SHA256())
    )
    cert_path = tmp_path / "tls.crt"
    key_path = tmp_path / "tls.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        tls_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )

    cp_dir = tmp_path / "cp_ledger"
    cp_dir.mkdir(exist_ok=True)
    cp_priv = Ed25519PrivateKey.generate()
    cp_priv_path = tmp_path / "cp-priv.pem"
    cp_trust_path = tmp_path / "cp-trust.json"
    cp_priv_path.write_bytes(
        cp_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"synthetic-checkpoint-password"),
        )
    )
    cp_pub_pem = cp_priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    cp_kid = hashlib.sha256(
        cp_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).hexdigest()
    cp_trust_path.write_text(
        json.dumps({"keys": {cp_kid: base64.b64encode(cp_pub_pem).decode("ascii")}}),
        encoding="utf-8",
    )

    base = ApiSettings(
        environment="production",
        database_url=f"sqlite:///{(tmp_path / 'proxy-test.sqlite3').as_posix()}",
        database_schema_mode="alembic",
        jwt_private_key_file=jwt_priv_path,
        jwt_public_key_file=jwt_pub_path,
        tls_cert_file=cert_path,
        tls_key_file=key_path,
        csrf_secret="test-csrf-secret-long-enough-for-production",
        mfa_encryption_key=base64.urlsafe_b64encode(b"p" * 32).decode("ascii").rstrip("="),
        redis_url="redis://127.0.0.1:16380/15",
        rate_limit_identity_secret="test-rate-limit-secret-long-enough-for-production",
        smtp_host="smtp.example.test",
        smtp_username="mailer",
        smtp_password="smtp-secret-value",
        smtp_from_email="noreply@example.test",
        frontend_base_url="https://console.example.test",
        cors_origins=("https://console.example.test",),
        cookie_same_site="none",
        audit_checkpoint_directory=cp_dir,
        audit_checkpoint_private_key_file=cp_priv_path,
        audit_checkpoint_trusted_keys_file=cp_trust_path,
        audit_checkpoint_private_key_password="synthetic-checkpoint-password",
    )
    return replace(base, **overrides)


async def _call_asgi(
    app,
    *,
    method: str = "GET",
    path: str = "/api/v1/health",
    scheme: str = "http",
    client_ip: str = "198.51.100.10",
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    json_body: dict | None = None,
):
    captured_scope: dict = {}

    async def _asgi_with_peer(scope, receive, send):
        patched = dict(scope)
        if patched.get("type") == "http":
            patched["client"] = (client_ip, 54321)
        await app(patched, receive, send)

    # Probe what resolved scope reaches inner routes by inspecting request on /api/v1/health or middleware
    transport = httpx.ASGITransport(app=_asgi_with_peer)
    base_url = f"{scheme}://console.example.test"
    async with httpx.AsyncClient(transport=transport, base_url=base_url) as client:
        req_headers = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        return await client.request(method, path, headers=req_headers, json=json_body)


def test_trusted_proxy_and_allowed_hosts_settings_validation(monkeypatch, tmp_path):
    # Valid private CIDRs and explicit hosts accepted from environment
    monkeypatch.setenv("P072_DATABASE_URL", f"sqlite:///{(tmp_path / 'cfg.sqlite3').as_posix()}")
    monkeypatch.setenv("P072_TRUSTED_PROXY_IPS", "127.0.0.1, 172.18.0.0/24, ::1")
    monkeypatch.setenv("P072_ALLOWED_HOSTS", "console.example.test, api.example.test")

    settings = ApiSettings.from_environment()
    settings.validate()
    assert settings.trusted_proxy_ips == ("127.0.0.1", "172.18.0.0/24", "::1")
    assert settings.allowed_hosts == ("console.example.test", "api.example.test")

    # Wildcard / all-network / unspecified / malformed trusted proxy rejected
    for bad_proxy in (("*",), ("0.0.0.0/0",), ("::/0",), ("10.0.0.1", "*"), ("0.0.0.0",), ("192.0.2.0/8",), ("not-an-ip",)):
        with pytest.raises(ValueError):
            parse_trusted_proxy_networks(bad_proxy)

    # Wildcard / scheme / port / malformed allowed host rejected
    for bad_host in (("*",), ("*.example.test",), ("https://console.example.test",), ("console.example.test:443",), ("bad host",)):
        with pytest.raises(ValueError):
            validate_allowed_hosts(bad_host)


@pytest.mark.anyio
async def test_untrusted_client_forwarded_headers_rejected_and_http_blocked(tmp_path, caplog):
    settings = _prod_settings(
        tmp_path,
        trusted_proxy_ips=("172.18.0.10",),
        allowed_hosts=("console.example.test",),
    )
    app = create_app(
        settings,
        rate_limit_backend=_TrackingRateLimitBackend(),
        enable_retention_job=False,
        enable_evaluation_workers=False,
    )
    initialize_database(app.state.engine)

    with caplog.at_level(logging.WARNING):
        # Untrusted peer spoofing X-Forwarded-Proto, X-Forwarded-For, or Forwarded gets 400 (never 200 or HSTS)
        for hdrs in (
            {"X-Forwarded-Proto": "https", "Cookie": "p072_access=SENSITIVE_JWT_COOKIE"},
            {"X-Forwarded-For": "127.0.0.1"},
            {"Forwarded": "for=127.0.0.1;proto=https"},
            {"X-Forwarded-Host": "evil.example"},
            {"X-Real-IP": "10.0.0.1"},
        ):
            res = await _call_asgi(
                app,
                scheme="http",
                client_ip="203.0.113.99",
                headers=hdrs,
            )
            assert res.status_code == 400
            assert "Forwarded headers are not allowed" in res.json()["detail"]
            assert "Strict-Transport-Security" not in res.headers

        # Direct HTTP without forwarded headers fails closed with 426
        http_direct = await _call_asgi(app, scheme="http", client_ip="203.0.113.99")
        assert http_direct.status_code == 426
        assert "Strict-Transport-Security" not in http_direct.headers

        # Direct HTTPS without forwarded headers succeeds with HSTS
        https_direct = await _call_asgi(app, scheme="https", client_ip="203.0.113.99")
        assert https_direct.status_code == 200
        assert https_direct.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"

    assert "SENSITIVE_JWT_COOKIE" not in caplog.text
    assert "203.0.113.99" not in caplog.text
    app.state.engine.dispose()


@pytest.mark.anyio
async def test_trusted_proxy_resolves_https_and_rightmost_client_ip_and_rejects_conflicts(tmp_path):
    rl = _TrackingRateLimitBackend()
    settings = _prod_settings(
        tmp_path,
        trusted_proxy_ips=("172.18.0.0/24",),
        allowed_hosts=("console.example.test",),
    )
    app = create_app(
        settings,
        rate_limit_backend=rl,
        enable_retention_job=False,
        enable_evaluation_workers=False,
    )
    initialize_database(app.state.engine)

    # 1. Trusted proxy forwards client traffic over internal HTTP with X-Forwarded-Proto=https
    #    Right-to-left walk ignores spoofed left IP (127.0.0.1) and picks real client 198.51.100.77.
    res = await _call_asgi(
        app,
        path="/api/v1/auth/login",
        method="POST",
        scheme="http",
        client_ip="172.18.0.5",
        headers={
            "Origin": "https://console.example.test",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": "127.0.0.1, 198.51.100.77, 172.18.0.4",
        },
        json_body={"email": "nobody@gmail.com", "password": "NotARealPassword123!"},
    )
    assert res.status_code == 401
    assert res.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"
    # Rate-limit bucket key for api_ip used resolved client IP (198.51.100.77), NOT proxy IP or spoofed 127.0.0.1
    from permission_monitor.api.rate_limits import RateLimitBucket, build_rate_limit_key
    expected_real = build_rate_limit_key(
        app.state.rate_limit_secret, "api", RateLimitBucket("ip", "198.51.100.77", settings.rate_limits.api_ip)
    )
    spoofed_127 = build_rate_limit_key(
        app.state.rate_limit_secret, "api", RateLimitBucket("ip", "127.0.0.1", settings.rate_limits.api_ip)
    )
    proxy_ip_key = build_rate_limit_key(
        app.state.rate_limit_secret, "api", RateLimitBucket("ip", "172.18.0.5", settings.rate_limits.api_ip)
    )
    assert expected_real in rl.keys
    assert spoofed_127 not in rl.keys
    assert proxy_ip_key not in rl.keys

    # 2. Trusted proxy forwarding plain HTTP external request (X-Forwarded-Proto: http) must fail closed with 426
    downgraded = await _call_asgi(
        app,
        scheme="https",
        client_ip="172.18.0.5",
        headers={"X-Forwarded-Proto": "http", "X-Forwarded-For": "198.51.100.77"},
    )
    assert downgraded.status_code == 426
    assert "Strict-Transport-Security" not in downgraded.headers

    # 3. Conflicting/malformed forwarded headers from proxy fail closed with 400
    for bad_headers in (
        {"X-Forwarded-Proto": "https, http"},
        {"X-Forwarded-Proto": "https", "Forwarded": "proto=http;for=198.51.100.77"},
        {"X-Forwarded-For": "not-an-ip, 198.51.100.77"},
        {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.example"},
        {"X-Forwarded-For": "198.51.100.77", "X-Real-IP": "198.51.100.88"},
    ):
        bad = await _call_asgi(app, scheme="http", client_ip="172.18.0.5", headers=bad_headers)
        assert bad.status_code == 400

    # 4. Spoofed Host header rejected even via trusted proxy
    bad_host = await _call_asgi(
        app,
        scheme="http",
        client_ip="172.18.0.5",
        headers={"Host": "evil.attacker.test", "X-Forwarded-Proto": "https"},
    )
    assert bad_host.status_code == 400
    assert bad_host.json() == {"detail": "Invalid host header"}

    app.state.engine.dispose()
