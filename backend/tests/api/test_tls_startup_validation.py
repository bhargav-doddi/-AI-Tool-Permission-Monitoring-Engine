"""Focused tests for Task 5D.1 production TLS certificate startup validation."""
from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from permission_monitor.api.main import create_app
from permission_monitor.api.settings import ApiSettings


class _NoopRateLimitBackend:
    def consume(self, _key, *, rule):
        return True, float(rule.window_seconds)

    def close(self):
        return None


def _write_test_cert_pair(
    cert_path: Path,
    key_path: Path,
    *,
    not_before_offset: timedelta = timedelta(minutes=-5),
    not_after_offset: timedelta = timedelta(days=1),
    include_san: bool = True,
    san_names: list[x509.GeneralName] | None = None,
    mismatched_key: bool = False,
) -> None:
    cert_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    output_key = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if mismatched_key
        else cert_key
    )
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "console.example.test")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(cert_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + not_before_offset)
        .not_valid_after(now + not_after_offset)
    )
    if include_san:
        names = san_names if san_names is not None else [x509.DNSName("console.example.test")]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    certificate = builder.sign(cert_key, hashes.SHA256())
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(output_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))


def _base_production_settings(tmp_path: Path, cert_path: Path, key_path: Path) -> ApiSettings:
    jwt_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwt_priv_path = tmp_path / "jwt-private.pem"
    jwt_pub_path = tmp_path / "jwt-public.pem"
    jwt_priv_path.write_bytes(jwt_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    jwt_pub_path.write_bytes(jwt_private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    checkpoint_dir = tmp_path / "audit-checkpoints"
    checkpoint_dir.mkdir(exist_ok=True)
    cp_priv = Ed25519PrivateKey.generate()
    cp_priv_path = tmp_path / "cp-private.pem"
    cp_trust_path = tmp_path / "cp-trusted.json"
    cp_priv_path.write_bytes(cp_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"synthetic-checkpoint-password"),
    ))
    cp_pub_pem = cp_priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    cp_key_id = hashlib.sha256(cp_priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )).hexdigest()
    cp_trust_path.write_text(
        json.dumps({"keys": {cp_key_id: base64.b64encode(cp_pub_pem).decode("ascii")}}),
        encoding="utf-8",
    )
    return ApiSettings(
        environment="production",
        database_url=f"sqlite:///{(tmp_path / 'tls-validation.sqlite3').as_posix()}",
        database_schema_mode="alembic",
        jwt_private_key_file=jwt_priv_path,
        jwt_public_key_file=jwt_pub_path,
        tls_cert_file=cert_path,
        tls_key_file=key_path,
        csrf_secret="test-csrf-secret-long-enough-for-production",
        mfa_encryption_key=base64.urlsafe_b64encode(b"t" * 32).decode("ascii").rstrip("="),
        redis_url="redis://127.0.0.1:16380/15",
        rate_limit_identity_secret="test-rate-limit-secret-long-enough-for-production",
        smtp_host="smtp.example.test",
        smtp_username="synthetic-user",
        smtp_password="synthetic-password",
        smtp_from_email="noreply@example.test",
        frontend_base_url="https://console.example.test",
        cors_origins=("https://console.example.test",),
        cookie_same_site="none",
        audit_checkpoint_directory=checkpoint_dir,
        audit_checkpoint_private_key_file=cp_priv_path,
        audit_checkpoint_trusted_keys_file=cp_trust_path,
        audit_checkpoint_private_key_password="synthetic-checkpoint-password",
    )


def test_production_accepts_valid_matching_certificate_and_key(tmp_path):
    cert_path = tmp_path / "valid-cert.pem"
    key_path = tmp_path / "valid-key.pem"
    _write_test_cert_pair(cert_path, key_path)
    settings = _base_production_settings(tmp_path, cert_path, key_path)

    settings.validate()
    app = create_app(
        settings,
        rate_limit_backend=_NoopRateLimitBackend(),
        enable_retention_job=False,
        enable_evaluation_workers=False,
    )
    app.state.engine.dispose()


def test_production_rejects_mismatched_private_key(tmp_path):
    cert_path = tmp_path / "mismatch-cert.pem"
    key_path = tmp_path / "mismatch-key.pem"
    _write_test_cert_pair(cert_path, key_path, mismatched_key=True)
    settings = _base_production_settings(tmp_path, cert_path, key_path)

    with pytest.raises(ValueError, match="do not match"):
        settings.validate()
    with pytest.raises(ValueError, match="do not match"):
        create_app(
            settings,
            rate_limit_backend=_NoopRateLimitBackend(),
            enable_retention_job=False,
            enable_evaluation_workers=False,
        )


def test_production_rejects_expired_certificate(tmp_path):
    cert_path = tmp_path / "expired-cert.pem"
    key_path = tmp_path / "expired-key.pem"
    _write_test_cert_pair(
        cert_path,
        key_path,
        not_before_offset=timedelta(days=-10),
        not_after_offset=timedelta(minutes=-1),
    )
    settings = _base_production_settings(tmp_path, cert_path, key_path)

    with pytest.raises(ValueError, match="expired"):
        settings.validate()


def test_production_rejects_not_yet_valid_certificate(tmp_path):
    cert_path = tmp_path / "future-cert.pem"
    key_path = tmp_path / "future-key.pem"
    _write_test_cert_pair(
        cert_path,
        key_path,
        not_before_offset=timedelta(hours=1),
        not_after_offset=timedelta(days=2),
    )
    settings = _base_production_settings(tmp_path, cert_path, key_path)

    with pytest.raises(ValueError, match="not yet valid"):
        settings.validate()


def test_production_rejects_missing_or_empty_san(tmp_path):
    cert_path = tmp_path / "nosan-cert.pem"
    key_path = tmp_path / "nosan-key.pem"
    _write_test_cert_pair(cert_path, key_path, include_san=False)
    settings = _base_production_settings(tmp_path, cert_path, key_path)

    with pytest.raises(ValueError, match="Subject Alternative Name"):
        settings.validate()

    _write_test_cert_pair(cert_path, key_path, include_san=True, san_names=[])
    with pytest.raises(ValueError, match="SAN"):
        settings.validate()


def test_production_rejects_missing_certificate_or_key_file(tmp_path):
    cert_path = tmp_path / "present-cert.pem"
    key_path = tmp_path / "present-key.pem"
    _write_test_cert_pair(cert_path, key_path)
    settings = _base_production_settings(tmp_path, cert_path, key_path)

    with pytest.raises(ValueError, match="P072_TLS_CERT_FILE"):
        replace(settings, tls_cert_file=tmp_path / "missing-cert.pem").validate()
    with pytest.raises(ValueError, match="P072_TLS_KEY_FILE"):
        replace(settings, tls_key_file=tmp_path / "missing-key.pem").validate()
    with pytest.raises(RuntimeError, match="P072_TLS_CERT_FILE and P072_TLS_KEY_FILE"):
        replace(settings, tls_cert_file=None).validate()


def test_production_rejects_malformed_or_unreadable_certificate_and_key_without_leaking(tmp_path, monkeypatch):
    cert_path = tmp_path / "bad-cert.pem"
    key_path = tmp_path / "bad-key.pem"
    _write_test_cert_pair(cert_path, key_path)
    settings = _base_production_settings(tmp_path, cert_path, key_path)

    cert_path.write_text("NOT A CERTIFICATE SECRET_SENTINEL", encoding="ascii")
    with pytest.raises(ValueError, match="not a valid PEM X.509 certificate") as cert_exc:
        settings.validate()
    assert "SECRET_SENTINEL" not in str(cert_exc.value)

    _write_test_cert_pair(cert_path, key_path)
    key_path.write_text("NOT A KEY PRIVATE_SENTINEL", encoding="ascii")
    with pytest.raises(ValueError, match="not a valid unencrypted PEM private key") as key_exc:
        settings.validate()
    assert "PRIVATE_SENTINEL" not in str(key_exc.value)

    _write_test_cert_pair(cert_path, key_path)
    original_read_bytes = Path.read_bytes

    def _deny_cert_read(self: Path) -> bytes:
        if self == cert_path:
            raise PermissionError("internal-os-detail-do-not-expose")
        return original_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _deny_cert_read)
    with pytest.raises(ValueError, match="P072_TLS_CERT_FILE could not be read") as perm_exc:
        settings.validate()
    assert "internal-os-detail-do-not-expose" not in str(perm_exc.value)


def test_development_mode_preserves_compatibility_without_tls_files(tmp_path):
    dev_settings = ApiSettings(
        environment="development",
        database_url=f"sqlite:///{(tmp_path / 'dev-tls.sqlite3').as_posix()}",
    )
    dev_settings.validate()
    app = create_app(
        dev_settings,
        rate_limit_backend=_NoopRateLimitBackend(),
        enable_retention_job=False,
        enable_evaluation_workers=False,
    )
    app.state.engine.dispose()
