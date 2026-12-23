import hashlib
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from permission_monitor.api.main import create_app
from permission_monitor.api.settings import ApiSettings, PROTECTED_DATABASE_PATH
from scripts.bootstrap_first_admin import _validate_existing_database_target
from permission_monitor.storage.models import Role, User

BASELINE_SHA256 = "39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc"


def _hash_original():
    return hashlib.sha256(PROTECTED_DATABASE_PATH.read_bytes()).hexdigest()


def test_environment_requires_explicit_database_and_ignores_generic_database_url(monkeypatch):
    monkeypatch.delenv("P072_DATABASE_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{PROTECTED_DATABASE_PATH.as_posix()}")
    settings = ApiSettings.from_environment()
    assert settings.database_url is None
    with pytest.raises(ValueError, match="P072_DATABASE_URL must explicitly"):
        create_app(settings)


def test_preserved_database_target_is_rejected_before_engine_creation():
    before = _hash_original()
    assert before == BASELINE_SHA256
    url = f"sqlite:///{PROTECTED_DATABASE_PATH.as_posix()}"
    with pytest.raises(ValueError, match="preserved project database"):
        create_app(ApiSettings(database_url=url))
    assert _hash_original() == before == BASELINE_SHA256


def test_explicit_disposable_sqlite_database_starts(tmp_path):
    db_path = tmp_path / "safe-startup.sqlite3"
    app = create_app(
        ApiSettings(database_url=f"sqlite:///{db_path.as_posix()}"),
        enable_retention_job=False,
    )
    with TestClient(app) as client:
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        assert response.json()["database"] == "connected"
    assert db_path.is_file()


def test_startup_does_not_seed_configured_local_identities(tmp_path):
    db_path = tmp_path / "no-seed.sqlite3"
    settings = ApiSettings(
        database_url=f"sqlite:///{db_path.as_posix()}",
    )
    app = create_app(settings, enable_retention_job=False)
    with TestClient(app):
        with app.state.session_factory() as db:
            assert db.scalar(select(func.count()).select_from(User)) == 0
            assert db.scalar(select(func.count()).select_from(Role)) == 0
@pytest.mark.parametrize(
    "url",
    [None, "", "sqlite:///./relative.db", "mysql://localhost/example", "postgresql://localhost/testdb"],
)
def test_ambiguous_or_unsupported_database_configuration_fails_closed(url):
    with pytest.raises(ValueError):
        ApiSettings(database_url=url).validate()


def test_exact_approved_postgresql_target_is_accepted():
    ApiSettings(
        database_url="postgresql+psycopg2://project072_app:test@127.0.0.1:55432/project072"
    ).validate()


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+psycopg2://project072_app:test@localhost:55432/project072",
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55433/project072",
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/other",
        "postgresql+psycopg2://other:test@127.0.0.1:55432/project072",
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/project072?sslmode=require",
    ],
)
def test_other_postgresql_targets_are_rejected(url):
    with pytest.raises(ValueError, match="approved Project 072 database"):
        ApiSettings(database_url=url).validate()


def test_postgresql_first_admin_bootstrap_target_is_accepted():
    _validate_existing_database_target(
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/project072"
    )


def test_original_database_hash_remains_unchanged():
    assert _hash_original() == BASELINE_SHA256


def test_container_db_target_accepts_isolated_service_host_and_private_ip(monkeypatch, tmp_path):
    secret_pw = "SuperSecretContainerPgPw-123!"
    monkeypatch.setenv("P072_DB_TARGET_MODE", "container")
    monkeypatch.setenv("P072_DB_CONTAINER_HOST", "project072_postgres")
    monkeypatch.setenv("P072_DB_CONTAINER_PORT", "5432")
    monkeypatch.setenv(
        "P072_DATABASE_URL",
        f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:5432/project072",
    )
    settings = ApiSettings.from_environment()
    settings.validate()
    assert settings.db_target_mode == "container"
    assert settings.db_container_host == "project072_postgres"
    assert settings.db_container_port == 5432
    assert secret_pw not in repr(settings)

    # .internal domain and private container bridge IP are accepted
    ApiSettings(
        db_target_mode="container",
        db_container_host="postgres.project072.internal",
        db_container_port=5432,
        database_url=f"postgresql+psycopg2://project072_app:{secret_pw}@postgres.project072.internal:5432/project072",
    ).validate()
    ApiSettings(
        db_target_mode="container",
        db_container_host="172.18.0.2",
        db_container_port=5432,
        database_url=f"postgresql+psycopg2://project072_app:{secret_pw}@172.18.0.2:5432/project072",
    ).validate()

    # Valid explicit PostgreSQL TLS modes with verified root cert path
    ca_file = tmp_path / "pg-root-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="ascii")
    ApiSettings(
        db_target_mode="container",
        db_container_host="project072_postgres",
        db_container_port=5432,
        db_ssl_mode="verify-full",
        db_ssl_root_cert_file=ca_file,
        database_url=f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:5432/project072",
    ).validate()


def test_container_db_target_rejects_public_invalid_mismatched_sqlite_and_query_targets(monkeypatch, tmp_path):
    secret_pw = "NeverExposeDbSecret-987!"
    # 1. Local mode rejects container-only options
    with pytest.raises(ValueError, match="P072_DB_TARGET_MODE=container"):
        ApiSettings(
            db_target_mode="local",
            db_container_host="project072_postgres",
            database_url="postgresql+psycopg2://project072_app:pw@127.0.0.1:55432/project072",
        ).validate()
    with pytest.raises(ValueError, match="P072_DB_TARGET_MODE=container"):
        ApiSettings(
            db_target_mode="local",
            db_ssl_mode="require",
            database_url="postgresql+psycopg2://project072_app:pw@127.0.0.1:55432/project072",
        ).validate()

    # 2. Missing container host or invalid mode/port
    with pytest.raises(ValueError, match="P072_DB_TARGET_MODE"):
        ApiSettings(db_target_mode="unrestricted", database_url="sqlite:///:memory:").validate()
    with pytest.raises(ValueError, match="P072_DB_CONTAINER_HOST is required"):
        ApiSettings(
            db_target_mode="container",
            database_url=f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:5432/project072",
        ).validate()

    monkeypatch.setenv("P072_DB_TARGET_MODE", "container")
    monkeypatch.setenv("P072_DB_CONTAINER_PORT", "not-an-int")
    with pytest.raises(ValueError, match="integer"):
        ApiSettings.from_environment()
    monkeypatch.setenv("P072_DB_CONTAINER_PORT", "70000")
    with pytest.raises(ValueError, match="between 1 and 65535"):
        ApiSettings.from_environment()
    monkeypatch.delenv("P072_DB_CONTAINER_PORT", raising=False)
    monkeypatch.delenv("P072_DB_TARGET_MODE", raising=False)

    # 3. SQLite rejected in container deployment mode (production & development)
    for env_name in ("production", "development"):
        with pytest.raises(ValueError, match="SQLite is not permitted"):
            ApiSettings(
                environment=env_name,
                db_target_mode="container",
                db_container_host="project072_postgres",
                database_url=f"sqlite:///{(tmp_path / 'container-disallowed.sqlite3').as_posix()}",
            ).validate()

    # 4. Public / link-local / loopback / malformed hostnames rejected without leaking password
    bad_hosts = [
        "db.example.com",
        "project072.rds.amazonaws.com",
        "8.8.8.8",
        "169.254.169.254",
        "127.0.0.1",
        "0.0.0.0",
        "localhost",
        "bad host!",
    ]
    for bad_host in bad_hosts:
        with pytest.raises(ValueError) as exc_info:
            ApiSettings(
                db_target_mode="container",
                db_container_host=bad_host,
                db_container_port=5432,
                database_url=f"postgresql+psycopg2://project072_app:{secret_pw}@{bad_host}:5432/project072",
            ).validate()
        assert secret_pw not in str(exc_info.value)
        assert "postgresql+psycopg2://" not in str(exc_info.value)

    # 5. Mismatched host, port, role, db name, missing password, and URL query parameters rejected
    mismatched_urls = [
        f"postgresql+psycopg2://project072_app:{secret_pw}@other_pg:5432/project072",
        f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:55432/project072",
        f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:5432/other_db",
        f"postgresql+psycopg2://postgres:{secret_pw}@project072_postgres:5432/project072",
        "postgresql+psycopg2://project072_app@project072_postgres:5432/project072",
        f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:5432/project072?sslmode=require",
    ]
    for bad_url in mismatched_urls:
        with pytest.raises(ValueError) as exc_info:
            ApiSettings(
                db_target_mode="container",
                db_container_host="project072_postgres",
                db_container_port=5432,
                database_url=bad_url,
            ).validate()
        assert secret_pw not in str(exc_info.value)

    # 6. Weak/incomplete TLS configuration rejected
    for weak_ssl in ("disable", "allow", "prefer"):
        with pytest.raises(ValueError, match="P072_DB_SSL_MODE"):
            ApiSettings(
                db_target_mode="container",
                db_container_host="project072_postgres",
                db_ssl_mode=weak_ssl,
                database_url=f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:5432/project072",
            ).validate()

    with pytest.raises(ValueError, match="P072_DB_SSL_ROOT_CERT_FILE is required"):
        ApiSettings(
            db_target_mode="container",
            db_container_host="project072_postgres",
            db_ssl_mode="verify-full",
            database_url=f"postgresql+psycopg2://project072_app:{secret_pw}@project072_postgres:5432/project072",
        ).validate()


def test_make_engine_wires_container_ssl_connect_args(monkeypatch, tmp_path):
    from permission_monitor.storage import db as db_mod

    captured: dict[str, object] = {}

    def _fake_create_engine(url, connect_args=None, **kwargs):
        captured["connect_args"] = dict(connect_args or {})
        return object()

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("ca", encoding="ascii")
    monkeypatch.setattr(db_mod, "create_engine", _fake_create_engine)
    db_mod.make_engine(
        "postgresql+psycopg2://project072_app:pw@project072_postgres:5432/project072",
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_file,
    )
    assert captured["connect_args"]["sslmode"] == "verify-full"
    assert captured["connect_args"]["sslrootcert"] == str(ca_file)
    assert captured["connect_args"]["connect_timeout"] == 10
