import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from permission_monitor.api.rate_limits import UnavailableRateLimitBackend
from permission_monitor.api.settings import ApiSettings
from permission_monitor.storage.db import initialize_database


_CSP = (
    "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
    "form-action 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:"
)


def _write_self_signed_certificate(certificate_path: Path, key_path: Path) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
    ])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(days=1)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ip_address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))


def _settings_with_live_certificate(temp_root: Path) -> ApiSettings:
    certificate_path = temp_root / "tls-cert.pem"
    key_path = temp_root / "tls-key.pem"
    _write_self_signed_certificate(certificate_path, key_path)
    jwt_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwt_private_path = temp_root / "jwt-private.pem"
    jwt_public_path = temp_root / "jwt-public.pem"
    jwt_private_path.write_bytes(jwt_private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    jwt_public_path.write_bytes(jwt_private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    checkpoint_directory = temp_root / "audit-checkpoints"
    checkpoint_directory.mkdir()
    checkpoint_key = Ed25519PrivateKey.generate()
    checkpoint_private_path = temp_root / "audit-checkpoint-private.pem"
    checkpoint_trust_path = temp_root / "audit-checkpoint-trusted.json"
    checkpoint_private_path.write_bytes(checkpoint_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"synthetic-checkpoint-password"),
    ))
    public_key_pem = checkpoint_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = hashlib.sha256(checkpoint_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )).hexdigest()
    checkpoint_trust_path.write_text(json.dumps({
        "keys": {key_id: base64.b64encode(public_key_pem).decode("ascii")}
    }), encoding="utf-8")
    settings = ApiSettings(
        environment="production",
        database_url=f"sqlite:///{(temp_root / 'live-tls.sqlite3').as_posix()}",
        database_schema_mode="alembic",
        results_path=temp_root / "results",
        jwt_private_key_file=jwt_private_path,
        jwt_public_key_file=jwt_public_path,
        tls_cert_file=certificate_path,
        tls_key_file=key_path,
        csrf_secret="test-csrf-secret-long-enough-for-production",
        mfa_encryption_key=base64.urlsafe_b64encode(b"t" * 32).decode("ascii").rstrip("="),
        redis_url="redis://127.0.0.1:16380/15",
        rate_limit_identity_secret="test-rate-limit-secret-long-enough-for-production",
        smtp_host="smtp.invalid",
        smtp_username="synthetic-user",
        smtp_password="synthetic-password",
        smtp_from_email="noreply@example.invalid",
        frontend_base_url="https://console.example.test",
        cors_origins=("https://console.example.test",),
        cookie_same_site="none",
        audit_checkpoint_directory=checkpoint_directory,
        audit_checkpoint_private_key_file=checkpoint_private_path,
        audit_checkpoint_trusted_keys_file=checkpoint_trust_path,
        audit_checkpoint_private_key_password="synthetic-checkpoint-password",
    )
    settings.validate()
    return settings


def test_live_production_tls_handshake_headers_and_shutdown(monkeypatch):
    monkeypatch.setenv("P072_DATABASE_URL", "sqlite:///:memory:")
    from permission_monitor.api.main import create_app

    temporary_root = None
    with tempfile.TemporaryDirectory(prefix="p072-live-tls-") as directory:
        temporary_root = Path(directory)
        settings = _settings_with_live_certificate(temporary_root)
        app = create_app(
            settings,
            rate_limit_backend=UnavailableRateLimitBackend(),
            enable_retention_job=False,
            enable_evaluation_workers=False,
        )
        initialize_database(app.state.engine)

        with TestClient(app, base_url="http://console.example.test") as http_client:
            response = http_client.get("/api/v1/health")
            assert response.status_code == 426
            assert response.json() == {"detail": "HTTPS is required"}
            assert response.headers["Upgrade"] == "TLS/1.2"
            assert response.headers["Content-Security-Policy"] == _CSP
            assert "Strict-Transport-Security" not in response.headers

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(socket.SOMAXCONN)
        port = listener.getsockname()[1]
        assert listener.getsockname()[0] == "127.0.0.1"
        assert port != 6379
        server = uvicorn.Server(uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(settings.tls_cert_file),
            ssl_keyfile=str(settings.tls_key_file),
            log_level="error",
            access_log=False,
        ))
        server_errors: list[Exception] = []

        def run_server() -> None:
            try:
                server.run(sockets=[listener])
            except Exception as exc:
                server_errors.append(exc)

        thread = threading.Thread(target=run_server, name="p072-live-tls", daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 15
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started, f"Uvicorn TLS startup failed: {server_errors!r}"

            with httpx.Client(
                verify=ssl.create_default_context(cafile=str(settings.tls_cert_file)),
                trust_env=False,
                timeout=5,
            ) as https_client:
                secure_response = https_client.get(f"https://127.0.0.1:{port}/api/v1/health")

            assert secure_response.status_code == 200
            assert secure_response.headers["Strict-Transport-Security"] == (
                "max-age=31536000; includeSubDomains")
            assert secure_response.headers["Content-Security-Policy"] == _CSP
            assert secure_response.headers["X-Content-Type-Options"] == "nosniff"
            assert secure_response.headers["X-Frame-Options"] == "DENY"
            assert secure_response.headers["Referrer-Policy"] == "no-referrer"
            assert secure_response.headers["Permissions-Policy"] == (
                "camera=(), microphone=(), geolocation=()")
            assert secure_response.headers["Cross-Origin-Opener-Policy"] == "same-origin"
            assert secure_response.headers["X-Permitted-Cross-Domain-Policies"] == "none"
        finally:
            server.should_exit = True
            thread.join(timeout=15)
            listener.close()

        assert not thread.is_alive(), "Uvicorn did not stop after shutdown was requested"
        assert not server_errors, f"Uvicorn failed: {server_errors!r}"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            assert probe.connect_ex(("127.0.0.1", port)) != 0
        app.state.engine.dispose()

    assert temporary_root is not None
    assert not temporary_root.exists()


def test_uvicorn_rejects_malformed_tls_certificate(tmp_path):
    bad_certificate = tmp_path / "invalid-cert.pem"
    bad_key = tmp_path / "invalid-key.pem"
    bad_certificate.write_text("invalid certificate", encoding="ascii")
    bad_key.write_text("invalid private key", encoding="ascii")
    config = uvicorn.Config(
        FastAPI(),
        host="127.0.0.1",
        port=0,
        ssl_certfile=str(bad_certificate),
        ssl_keyfile=str(bad_key),
    )

    with pytest.raises(ssl.SSLError):
        config.load()
