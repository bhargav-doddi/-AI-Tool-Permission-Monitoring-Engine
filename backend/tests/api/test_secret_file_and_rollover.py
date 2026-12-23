"""Focused tests for Task 5D.10A container secret files, Redis TLS custom CA, and JWT dual-key rollover."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import hashlib
import json
import jwt
import pytest
from redis.connection import Connection, SSLConnection

from permission_monitor.api.main import create_app
from permission_monitor.api.rate_limits import RedisRateLimitBackend
from permission_monitor.api import settings as settings_module
from permission_monitor.api import rate_limits as rate_limits_module
from permission_monitor.api.settings import ApiSettings
from permission_monitor.identity.tokens import (
    decode_access_token,
    decode_admin_enrollment_token,
    extract_access_session_id,
    issue_access_token,
    issue_admin_enrollment_token,
    issue_csrf_token,
)
from permission_monitor.storage.models import Role, Session as UserSession, User, UserRole


class _NoopRateLimitBackend:
    def consume(self, _key, *, rule):
        return True, float(rule.window_seconds)

    def check_health(self):
        return True

    def close(self):
        return None


def _write_rsa_pair(directory: Path, prefix: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_path = directory / f"{prefix}-private.pem"
    pub_path = directory / f"{prefix}-public.pem"
    priv_path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv, priv_path, pub_path


def _write_ca_cert(cert_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "project072-test-ca")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _fake_posix_stat(mode_bits: int, *, uid: int = 10001, size: int = 32):
    return os.stat_result((stat.S_IFREG | mode_bits, 1, 1, 1, uid, uid, size, 0, 0, 0))


# ---------------------------------------------------------------------------
# Secret-file loading tests
# ---------------------------------------------------------------------------


def test_secret_files_load_all_applicable_secrets_preserve_meaningful_chars_and_redact(monkeypatch, tmp_path):
    secrets_dir = tmp_path / "run_secrets"
    secrets_dir.mkdir()

    db_url = f"sqlite:///{(tmp_path / 'secret-file-app.sqlite3').as_posix()}"
    redis_url = "redis://:redis-pass-secret-value@127.0.0.1:16380/0"
    mfa_key = base64.urlsafe_b64encode(b"m" * 32).decode("ascii").rstrip("=")
    csrf_secret = "csrf-secret-value-with-trailing-space "
    rl_secret = "rate-limit-secret-with-trailing-space-at-end-32chars"
    smtp_pw = "smtp password with internal spaces "
    cp_pw = "checkpoint-unlock-password-over-16"

    files = {
        "P072_DATABASE_URL_FILE": (secrets_dir / "db_url", f"{db_url}\r\n"),
        "P072_REDIS_URL_FILE": (secrets_dir / "redis_url", f"{redis_url}\n"),
        "P072_MFA_ENCRYPTION_KEY_FILE": (secrets_dir / "mfa_key", f"{mfa_key}\n"),
        "P072_CSRF_SECRET_FILE": (secrets_dir / "csrf", f"{csrf_secret}\r\n"),
        "P072_RATE_LIMIT_IDENTITY_SECRET_FILE": (secrets_dir / "rl", f"{rl_secret}\n\n"),
        "P072_SMTP_PASSWORD_FILE": (secrets_dir / "smtp_pw", f"{smtp_pw}\n"),
        "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD_FILE": (secrets_dir / "cp_pw", f"{cp_pw}\r\n"),
    }
    for env_name, (path, raw_content) in files.items():
        path.write_bytes(raw_content.encode("utf-8"))
        monkeypatch.setenv(env_name, str(path))

    # Clear direct env values to verify *_FILE alone drives them.
    for base_env in (
        "P072_DATABASE_URL",
        "P072_REDIS_URL",
        "P072_MFA_ENCRYPTION_KEY",
        "P072_CSRF_SECRET",
        "P072_RATE_LIMIT_IDENTITY_SECRET",
        "P072_SMTP_PASSWORD",
        "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD",
    ):
        monkeypatch.delenv(base_env, raising=False)

    # Non-secret settings must not silently load from *_FILE.
    ignored_issuer_file = secrets_dir / "issuer"
    ignored_issuer_file.write_text("evil-issuer", encoding="utf-8")
    monkeypatch.setenv("P072_JWT_ISSUER_FILE", str(ignored_issuer_file))

    settings = ApiSettings.from_environment()

    assert settings.database_url == db_url
    assert settings.redis_url == redis_url
    assert settings.mfa_encryption_key == mfa_key
    assert settings.csrf_secret == csrf_secret
    assert settings.rate_limit_identity_secret == rl_secret
    assert settings.smtp_password == smtp_pw
    assert settings.audit_checkpoint_private_key_password == cp_pw
    assert settings.jwt_issuer == "project072"

    # Repr must never leak any secret strings.
    rendered = repr(settings)
    for leaked in (db_url, "redis-pass-secret-value", mfa_key, csrf_secret.strip(), rl_secret, smtp_pw.strip(), cp_pw):
        assert leaked not in rendered


@pytest.mark.parametrize(
    "env_name,file_env_name,direct_value",
    [
        ("P072_DATABASE_URL", "P072_DATABASE_URL_FILE", "sqlite:///:memory:"),
        ("P072_REDIS_URL", "P072_REDIS_URL_FILE", "redis://127.0.0.1:6379/0"),
        ("P072_MFA_ENCRYPTION_KEY", "P072_MFA_ENCRYPTION_KEY_FILE", "a" * 43),
        ("P072_CSRF_SECRET", "P072_CSRF_SECRET_FILE", "csrf-" + "b" * 32),
        ("P072_RATE_LIMIT_IDENTITY_SECRET", "P072_RATE_LIMIT_IDENTITY_SECRET_FILE", "rl-" + "c" * 32),
        ("P072_SMTP_PASSWORD", "P072_SMTP_PASSWORD_FILE", "smtp-secret"),
        ("P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD", "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD_FILE", "cp-" + "d" * 20),
    ],
)
def test_secret_file_rejects_simultaneous_direct_and_file_configuration(
    monkeypatch, tmp_path, env_name, file_env_name, direct_value
):
    secret_path = tmp_path / "secret.txt"
    secret_path.write_text("file-secret-value-different-from-direct\n", encoding="utf-8")
    monkeypatch.setenv(env_name, direct_value)
    monkeypatch.setenv(file_env_name, str(secret_path))

    with pytest.raises(ValueError, match="cannot both be configured"):
        ApiSettings.from_environment()


def test_secret_file_rejects_missing_relative_directory_empty_and_bad_utf8_without_leaking(monkeypatch, tmp_path):
    monkeypatch.setenv("P072_DATABASE_URL", "sqlite:///:memory:")

    # Missing file
    monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(tmp_path / "does-not-exist"))
    with pytest.raises(ValueError, match="P072_CSRF_SECRET_FILE could not be accessed"):
        ApiSettings.from_environment()

    # Relative path
    monkeypatch.setenv("P072_CSRF_SECRET_FILE", "relative/secret.txt")
    with pytest.raises(ValueError, match="must be an absolute path"):
        ApiSettings.from_environment()

    # Directory instead of file
    directory_path = tmp_path / "dir-secret"
    directory_path.mkdir()
    monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(directory_path))
    with pytest.raises(ValueError, match="must name a regular file"):
        ApiSettings.from_environment()

    # Empty (0-byte), newline-only, and whitespace-only files
    for payload in (b"", b"\r\n", b"   \n"):
        empty_file = tmp_path / f"empty-{len(payload)}.txt"
        empty_file.write_bytes(payload)
        monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(empty_file))
        with pytest.raises(ValueError, match="must not be empty"):
            ApiSettings.from_environment()

    # Invalid UTF-8 bytes must fail cleanly without exposing raw bytes/text
    bad_utf8 = tmp_path / "bad-utf8.bin"
    sentinel_bytes = b"\xff\xfeSecretByteLeakAttempt"
    bad_utf8.write_bytes(sentinel_bytes)
    monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(bad_utf8))
    with pytest.raises(ValueError, match="must contain valid UTF-8") as exc_info:
        ApiSettings.from_environment()
    assert "SecretByteLeakAttempt" not in str(exc_info.value)


def test_secret_file_rejects_symlinks_via_path_and_lstat(monkeypatch, tmp_path):
    monkeypatch.setenv("P072_DATABASE_URL", "sqlite:///:memory:")
    target = tmp_path / "real-secret.txt"
    target.write_text("my-secret-value-at-least-32-characters-long\n", encoding="utf-8")
    symlink_candidate = tmp_path / "symlink-secret.txt"
    symlink_candidate.write_text("placeholder", encoding="utf-8")

    # 1. Path.is_symlink() guard
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: True if self == symlink_candidate else orig_is_symlink(self))
    monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(symlink_candidate))
    with pytest.raises(ValueError, match="must not be a symlink"):
        ApiSettings.from_environment()
    monkeypatch.undo()

    # 2. lstat() S_ISLNK guard
    monkeypatch.setenv("P072_DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(symlink_candidate))
    orig_lstat = Path.lstat
    symlink_stat = os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, 10001, 10001, 16, 0, 0, 0))
    monkeypatch.setattr(Path, "lstat", lambda self: symlink_stat if self == symlink_candidate else orig_lstat(self))
    with pytest.raises(ValueError, match="must not be a symlink"):
        ApiSettings.from_environment()


def test_secret_file_enforces_linux_uid_10001_and_strict_permissions(monkeypatch, tmp_path):
    secret_path = tmp_path / "container-secret.txt"
    secret_value = "container-secret-value-32-chars-minimum"
    secret_path.write_bytes(f"{secret_value}\n".encode("utf-8"))

    monkeypatch.setenv("P072_DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(secret_path))

    # Simulate POSIX UID 10001 runtime without altering global os.name for Path parsing
    monkeypatch.setattr(rate_limits_module, "_posix_checks_enabled", lambda: True)
    monkeypatch.setattr(rate_limits_module, "_current_euid", lambda: 10001)
    orig_lstat = Path.lstat
    orig_fstat = settings_module.os.fstat

    # Accepts 0400 and 0600 owned by UID 10001
    for valid_mode in (0o400, 0o600):
        st = _fake_posix_stat(valid_mode, uid=10001, size=len(secret_value) + 1)
        monkeypatch.setattr(Path, "lstat", lambda self, s=st: s if self == secret_path else orig_lstat(self))
        monkeypatch.setattr(settings_module.os, "fstat", lambda _fd, s=st: s)
        loaded = ApiSettings.from_environment()
        assert loaded.csrf_secret == secret_value

    # Rejects group/world permissions and non-readable owner modes
    for bad_mode in (0o640, 0o604, 0o440, 0o660, 0o777, 0o000):
        st = _fake_posix_stat(bad_mode, uid=10001, size=len(secret_value) + 1)
        monkeypatch.setattr(Path, "lstat", lambda self, s=st: s if self == secret_path else orig_lstat(self))
        monkeypatch.setattr(settings_module.os, "fstat", lambda _fd, s=st: s)
        with pytest.raises(ValueError, match="permissions are too broad|not readable"):
            ApiSettings.from_environment()

    # Rejects wrong file owner (e.g. root UID 0 instead of UID 10001)
    wrong_uid_stat = _fake_posix_stat(0o400, uid=0, size=len(secret_value) + 1)
    monkeypatch.setattr(Path, "lstat", lambda self: wrong_uid_stat if self == secret_path else orig_lstat(self))
    monkeypatch.setattr(settings_module.os, "fstat", lambda _fd: wrong_uid_stat)
    with pytest.raises(ValueError, match="must be owned by UID 10001"):
        ApiSettings.from_environment()

    monkeypatch.setattr(settings_module.os, "fstat", orig_fstat)

    if os.name != "nt":
        # Execute real chmod verification automatically on POSIX/Linux hosts
        posix_path = tmp_path / "real-posix-secret.txt"
        posix_path.write_text("real-posix-secret-value-at-least-32-chars\n", encoding="utf-8")
        os.chmod(posix_path, 0o644)
        monkeypatch.setenv("P072_CSRF_SECRET_FILE", str(posix_path))
        with pytest.raises(ValueError, match="permissions are too broad"):
            ApiSettings.from_environment()
        os.chmod(posix_path, 0o400)
        assert ApiSettings.from_environment().csrf_secret == "real-posix-secret-value-at-least-32-chars"


# ---------------------------------------------------------------------------
# Redis TLS custom CA tests
# ---------------------------------------------------------------------------


def test_redis_tls_custom_ca_configures_ssl_connection_and_preserves_plain_redis(monkeypatch, tmp_path):
    ca_path = tmp_path / "redis-ca.pem"
    _write_ca_cert(ca_path)

    # 1. Authenticated rediss:// with custom CA loaded via *_FILE and env
    redis_secret_file = tmp_path / "redis_url.txt"
    redis_tls_url = "rediss://default:StrongRedisSecret99!@redis.project072.internal:6379/0"
    redis_secret_file.write_text(f"{redis_tls_url}\n", encoding="utf-8")

    monkeypatch.setenv("P072_DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("P072_REDIS_URL_FILE", str(redis_secret_file))
    monkeypatch.setenv("P072_REDIS_SSL_ROOT_CERT_FILE", str(ca_path))
    monkeypatch.setenv("P072_RATE_LIMIT_IDENTITY_SECRET", "rate-limit-identity-secret-over-32-chars")

    settings = ApiSettings.from_environment()
    settings.validate()
    assert settings.redis_ssl_root_cert_file == ca_path
    assert "StrongRedisSecret99!" not in repr(settings)

    backend = RedisRateLimitBackend.from_url(
        settings.redis_url,
        ssl_root_cert_file=settings.redis_ssl_root_cert_file,
    )
    pool_kwargs = backend._client.connection_pool.connection_kwargs
    assert backend._client.connection_pool.connection_class is SSLConnection
    assert pool_kwargs["ssl_ca_certs"] == str(ca_path)
    assert pool_kwargs["ssl_cert_reqs"] == "required"
    assert pool_kwargs["ssl_check_hostname"] is True
    assert pool_kwargs["password"] == "StrongRedisSecret99!"
    backend.close()

    # 2. Normal authenticated redis:// behavior preserved (no ssl_* kwargs)
    plain_backend = RedisRateLimitBackend.from_url("redis://:PlainPass@127.0.0.1:16379/0")
    plain_kwargs = plain_backend._client.connection_pool.connection_kwargs
    assert plain_backend._client.connection_pool.connection_class is Connection
    assert "ssl_ca_certs" not in plain_kwargs
    assert "ssl_cert_reqs" not in plain_kwargs
    plain_backend.close()


def test_redis_tls_custom_ca_rejects_invalid_configs_permissions_and_verification_bypass(monkeypatch, tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'redis-ca-check.sqlite3').as_posix()}"
    rl_secret = "rate-limit-identity-secret-over-32-chars"
    valid_ca = tmp_path / "valid-ca.pem"
    _write_ca_cert(valid_ca)

    # CA without P072_REDIS_URL
    with pytest.raises(ValueError, match="requires P072_REDIS_URL"):
        ApiSettings(
            database_url=db_url,
            redis_ssl_root_cert_file=valid_ca,
        ).validate()

    # CA with non-TLS redis://
    with pytest.raises(ValueError, match="requires a rediss:// URL"):
        ApiSettings(
            database_url=db_url,
            redis_url="redis://:pw@127.0.0.1:16379/0",
            redis_ssl_root_cert_file=valid_ca,
            rate_limit_identity_secret=rl_secret,
        ).validate()

    # Disabling certificate or hostname verification via URL query rejected
    for unsafe_url in (
        "rediss://:SecretPw@redis.project072.internal:6379/0?ssl_cert_reqs=none",
        "rediss://:SecretPw@redis.project072.internal:6379/0?ssl_cert_reqs=optional",
        "rediss://:SecretPw@redis.project072.internal:6379/0?ssl_check_hostname=false",
    ):
        with pytest.raises(ValueError, match="verification cannot be disabled") as exc_info:
            ApiSettings(
                database_url=db_url,
                redis_url=unsafe_url,
                rate_limit_identity_secret=rl_secret,
            ).validate()
        assert "SecretPw" not in str(exc_info.value)

    # Relative, missing, empty, invalid PEM CA files fail closed
    with pytest.raises(ValueError, match="absolute path"):
        ApiSettings(
            database_url=db_url,
            redis_url="rediss://:pw@redis.project072.internal:6379/0",
            redis_ssl_root_cert_file=Path("relative/ca.pem"),
            rate_limit_identity_secret=rl_secret,
        ).validate()

    with pytest.raises(ValueError, match="non-empty absolute file"):
        ApiSettings(
            database_url=db_url,
            redis_url="rediss://:pw@redis.project072.internal:6379/0",
            redis_ssl_root_cert_file=tmp_path / "missing-ca.pem",
            rate_limit_identity_secret=rl_secret,
        ).validate()

    bad_ca = tmp_path / "bad-ca.pem"
    bad_ca.write_text("not-a-certificate", encoding="utf-8")
    with pytest.raises(ValueError, match="valid PEM X.509 certificate"):
        ApiSettings(
            database_url=db_url,
            redis_url="rediss://:pw@redis.project072.internal:6379/0",
            redis_ssl_root_cert_file=bad_ca,
            rate_limit_identity_secret=rl_secret,
        ).validate()

    # CA symlink rejected
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == valid_ca)
    with pytest.raises(ValueError, match="must not be a symlink"):
        ApiSettings(
            database_url=db_url,
            redis_url="rediss://:pw@redis.project072.internal:6379/0",
            redis_ssl_root_cert_file=valid_ca,
            rate_limit_identity_secret=rl_secret,
        ).validate()
    monkeypatch.undo()

    # POSIX writable CA permissions rejected
    monkeypatch.setattr(rate_limits_module, "_posix_checks_enabled", lambda: True)
    monkeypatch.setattr(rate_limits_module, "_current_euid", lambda: 10001)
    orig_lstat = Path.lstat
    writable_stat = _fake_posix_stat(0o664, uid=10001, size=valid_ca.stat().st_size)
    monkeypatch.setattr(Path, "lstat", lambda self: writable_stat if self == valid_ca else orig_lstat(self))
    with pytest.raises(ValueError, match="permissions are too broad"):
        ApiSettings(
            database_url=db_url,
            redis_url="rediss://:pw@redis.project072.internal:6379/0",
            redis_ssl_root_cert_file=valid_ca,
            rate_limit_identity_secret=rl_secret,
        ).validate()


# ---------------------------------------------------------------------------
# JWT dual-key rollover tests
# ---------------------------------------------------------------------------


def _make_auth_app_with_keys(
    tmp_path: Path,
    *,
    active_priv_path: Path,
    active_pub_path: Path,
    active_kid: str,
    previous_pub_path: Path | None = None,
    previous_kid: str | None = None,
):
    db_file = tmp_path / "jwt-rollover.sqlite3"
    settings = ApiSettings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        jwt_private_key_file=active_priv_path,
        jwt_public_key_file=active_pub_path,
        jwt_key_id=active_kid,
        jwt_previous_public_key_file=previous_pub_path,
        jwt_previous_key_id=previous_kid,
        csrf_secret="csrf-secret-value-at-least-32-characters",
        mfa_encryption_key=base64.urlsafe_b64encode(b"k" * 32).decode("ascii").rstrip("="),
        rate_limit_identity_secret="rate-limit-secret-at-least-32-characters",
    )
    app = create_app(
        settings,
        rate_limit_backend=_NoopRateLimitBackend(),
        enable_retention_job=False,
        enable_evaluation_workers=False,
    )
    return app


def test_jwt_rollover_verifies_active_and_previous_keys_by_exact_kid_and_rejects_retired_or_unknown(
    monkeypatch, tmp_path
):
    old_priv, old_priv_path, old_pub_path = _write_rsa_pair(tmp_path, "key-v1")
    new_priv, new_priv_path, new_pub_path = _write_rsa_pair(tmp_path, "key-v2")

    # Configure rollover via environment variables (active=key-v2, previous=key-v1)
    monkeypatch.setenv("P072_DATABASE_URL", f"sqlite:///{(tmp_path / 'rollover-env.sqlite3').as_posix()}")
    monkeypatch.setenv("P072_JWT_PRIVATE_KEY_FILE", str(new_priv_path))
    monkeypatch.setenv("P072_JWT_PUBLIC_KEY_FILE", str(new_pub_path))
    monkeypatch.setenv("P072_JWT_KEY_ID", "key-v2")
    monkeypatch.setenv("P072_JWT_PREVIOUS_PUBLIC_KEY_FILE", str(old_pub_path))
    monkeypatch.setenv("P072_JWT_PREVIOUS_KEY_ID", "key-v1")

    rollover_settings = ApiSettings.from_environment()
    rollover_settings.validate()
    assert rollover_settings.jwt_key_id == "key-v2"
    assert rollover_settings.jwt_previous_key_id == "key-v1"
    assert rollover_settings.jwt_previous_public_key_file == old_pub_path

    # Seed one active user + session in rollover app DB
    app = _make_auth_app_with_keys(
        tmp_path,
        active_priv_path=new_priv_path,
        active_pub_path=new_pub_path,
        active_kid="key-v2",
        previous_pub_path=old_pub_path,
        previous_kid="key-v1",
    )
    with TestClient(app) as client:
        session_id = str(uuid.uuid4())
        user_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        with app.state.session_factory() as db:
            role = Role(id=str(uuid.uuid4()), name="analyst")
            user = User(
                id=user_id,
                username="rollover.user",
                email="rollover.user@gmail.com",
                password_hash="not-used-in-jwt-test",
                active=True,
                account_status="active",
                email_verified_at=now,
                admin_approved_at=now,
            )
            db.add_all([role, user, UserRole(user_id=user_id, role_id=role.id)])
            db.add(
                UserSession(
                    id=session_id,
                    user_id=user_id,
                    expires_at=now + timedelta(hours=1),
                    revoked=False,
                )
            )
            db.commit()

        # 1. Signing ALWAYS uses active private key + active kid ("key-v2")
        active_token = issue_access_token(
            settings=app.state.settings,
            private_key=app.state.jwt_private_key,
            user_id=user_id,
            session_id=session_id,
        )
        assert jwt.get_unverified_header(active_token)["kid"] == "key-v2"
        csrf_cookie = issue_csrf_token(session_id, app.state.csrf_secret)
        assert (
            client.get(
                "/api/v1/auth/me",
                cookies={"p072_access": active_token, "p072_csrf": csrf_cookie},
            ).status_code
            == 200
        )

        # 2. Old valid token signed by key-v1 (kid="key-v1") succeeds during rollover (cookie + CSRF extract_sid)
        old_settings = ApiSettings(
            database_url=app.state.settings.database_url,
            jwt_key_id="key-v1",
        )
        old_token = issue_access_token(
            settings=old_settings,
            private_key=old_priv,
            user_id=user_id,
            session_id=session_id,
        )
        assert jwt.get_unverified_header(old_token)["kid"] == "key-v1"
        assert (
            client.get(
                "/api/v1/auth/me",
                cookies={"p072_access": old_token, "p072_csrf": csrf_cookie},
            ).status_code
            == 200
        )
        # Also verify extract_access_session_id in CSRF middleware accepts old valid token with matching sid
        assert (
            extract_access_session_id(
                settings=app.state.settings,
                public_key=app.state.jwt_public_key,
                public_keys=app.state.jwt_public_keys,
                token=old_token,
            )
            == session_id
        )

        # 3. Admin enrollment token issued by key-v1 verifies cleanly during rollover
        old_enroll = issue_admin_enrollment_token(
            settings=old_settings,
            private_key=old_priv,
            user_id=user_id,
            jti="enroll-jti-v1",
        )
        decoded_enroll = decode_admin_enrollment_token(
            settings=app.state.settings,
            public_key=app.state.jwt_public_key,
            public_keys=app.state.jwt_public_keys,
            token=old_enroll,
        )
        assert decoded_enroll["jti"] == "enroll-jti-v1"

        # 4. Never fall back across keys! Active kid signed by OLD private key MUST be rejected
        mismatched_active_kid_token = jwt.encode(
            {
                "sub": user_id,
                "sid": session_id,
                "jti": "mismatch-kid-1",
                "iss": app.state.settings.jwt_issuer,
                "aud": app.state.settings.jwt_audience,
                "iat": now,
                "nbf": now,
                "exp": now + timedelta(minutes=5),
            },
            old_priv,
            algorithm="RS256",
            headers={"kid": "key-v2"},
        )
        assert (
            client.get(
                "/api/v1/auth/me",
                cookies={"p072_access": mismatched_active_kid_token},
            ).status_code
            == 401
        )

        # 5. Unknown kid rejected
        unknown_kid_token = jwt.encode(
            {
                "sub": user_id,
                "sid": session_id,
                "jti": "unknown-kid-1",
                "iss": app.state.settings.jwt_issuer,
                "aud": app.state.settings.jwt_audience,
                "iat": now,
                "nbf": now,
                "exp": now + timedelta(minutes=5),
            },
            new_priv,
            algorithm="RS256",
            headers={"kid": "key-v99"},
        )
        assert client.get("/api/v1/auth/me", cookies={"p072_access": unknown_kid_token}).status_code == 401

        # 6. Issuer/audience/expiration checks remain strictly enforced even on previous key
        wrong_aud_old = jwt.encode(
            {
                "sub": user_id,
                "sid": session_id,
                "jti": "wrong-aud",
                "iss": app.state.settings.jwt_issuer,
                "aud": "wrong-audience",
                "iat": now,
                "nbf": now,
                "exp": now + timedelta(minutes=5),
            },
            old_priv,
            algorithm="RS256",
            headers={"kid": "key-v1"},
        )
        with pytest.raises(jwt.InvalidTokenError):
            decode_access_token(
                settings=app.state.settings,
                public_keys=app.state.jwt_public_keys,
                token=wrong_aud_old,
            )

        # 7. Single-key backward compatibility (public_key without public_keys dict)
        assert (
            decode_access_token(
                settings=app.state.settings,
                public_key=new_priv.public_key(),
                token=active_token,
            )["sub"]
            == user_id
        )

    # 8. After retiring key-v1 (previous key removed), old_token MUST be rejected while active_token works
    retired_app = _make_auth_app_with_keys(
        tmp_path,
        active_priv_path=new_priv_path,
        active_pub_path=new_pub_path,
        active_kid="key-v2",
        previous_pub_path=None,
        previous_kid=None,
    )
    with TestClient(retired_app) as retired_client:
        assert retired_client.get("/api/v1/auth/me", cookies={"p072_access": active_token}).status_code == 200
        assert retired_client.get("/api/v1/auth/me", cookies={"p072_access": old_token}).status_code == 401


def test_jwt_rollover_configuration_validation_rejects_partial_duplicate_and_invalid_keys(tmp_path):
    _, priv_path, pub_path = _write_rsa_pair(tmp_path, "active")
    _, _, prev_pub_path = _write_rsa_pair(tmp_path, "prev")
    db_url = f"sqlite:///{(tmp_path / 'jwt-cfg.sqlite3').as_posix()}"

    # Missing kid pair
    with pytest.raises(ValueError, match="configured together"):
        ApiSettings(
            database_url=db_url,
            jwt_private_key_file=priv_path,
            jwt_public_key_file=pub_path,
            jwt_previous_public_key_file=prev_pub_path,
        ).validate()

    # Duplicate kid rejected
    with pytest.raises(ValueError, match="must differ from P072_JWT_KEY_ID"):
        ApiSettings(
            database_url=db_url,
            jwt_private_key_file=priv_path,
            jwt_public_key_file=pub_path,
            jwt_key_id="active",
            jwt_previous_public_key_file=prev_pub_path,
            jwt_previous_key_id="active",
        ).validate()

    # Non-RSA key rejected (e.g. Ed25519 public key)
    ed_pub_path = tmp_path / "ed-pub.pem"
    ed_pub_path.write_bytes(
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    with pytest.raises(ValueError, match="RSA public key"):
        ApiSettings(
            database_url=db_url,
            jwt_private_key_file=priv_path,
            jwt_public_key_file=pub_path,
            jwt_key_id="v2",
            jwt_previous_public_key_file=ed_pub_path,
            jwt_previous_key_id="v1",
        ).validate()

    # Previous key without active key files rejected
    with pytest.raises(ValueError, match="requires active JWT key files"):
        ApiSettings(
            database_url=db_url,
            jwt_key_id="v2",
            jwt_previous_public_key_file=prev_pub_path,
            jwt_previous_key_id="v1",
        ).validate()
