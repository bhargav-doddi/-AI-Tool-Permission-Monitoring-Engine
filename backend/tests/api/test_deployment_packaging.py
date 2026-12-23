"""Tests for Task 5D.11B production Docker Compose packaging and safe operator CLI."""
from __future__ import annotations

from pathlib import Path
import sys

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
DEPLOY_DIR = REPO_ROOT / "deploy"
if str(DEPLOY_DIR) not in sys.path:
    sys.path.insert(0, str(DEPLOY_DIR))

import p072_deploy  # noqa: E402


def _write_valid_deploy_tree(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    secrets_dir = tmp_path / "secrets"
    pg_certs = tmp_path / "pg_certs"
    rd_certs = tmp_path / "rd_certs"
    px_certs = tmp_path / "px_certs"
    for d in (secrets_dir, pg_certs, rd_certs, px_certs):
        d.mkdir(parents=True)

    for fname in p072_deploy.REQUIRED_SECRET_FILES:
        (secrets_dir / fname).write_text("synthetic-placeholder-data\n", encoding="utf-8")
    for fname in ("server.crt", "server.key", "ca.pem"):
        (pg_certs / fname).write_text("pem\n", encoding="utf-8")
    for fname in ("redis.crt", "redis.key", "ca.pem"):
        (rd_certs / fname).write_text("pem\n", encoding="utf-8")
    for fname in ("tls.crt", "tls.key", "upstream-ca.pem"):
        (px_certs / fname).write_text("pem\n", encoding="utf-8")

    nginx_conf = tmp_path / "nginx-reverse-proxy.conf"
    env = {
        "COMPOSE_PROJECT_NAME": "p072_test_deploy",
        "P072_BACKEND_IMAGE": "permission-monitor-backend:1.0.0",
        "P072_FRONTEND_IMAGE": "permission-monitor-frontend:1.0.0",
        "P072_BIND_ADDR": "127.0.0.1",
        "P072_HTTP_PORT": "18081",
        "P072_HTTPS_PORT": "18444",
        "P072_CANONICAL_HOST": "console.example.test",
        "P072_HTTPS_PORT_SUFFIX": ":18444",
        "P072_API_UPSTREAM": "https://api:8000",
        "P072_FRONTEND_BASE_URL": "https://console.example.test:18444",
        "P072_CORS_ORIGINS": "https://console.example.test:18444",
        "P072_TRUSTED_PROXY_IPS": "172.28.0.0/16",
        "P072_ALLOWED_HOSTS": "console.example.test,127.0.0.1",
        "P072_SMTP_HOST": "smtp.example.test",
        "P072_SMTP_PORT": "587",
        "P072_SMTP_USERNAME": "mailer",
        "P072_SMTP_FROM_EMAIL": "noreply@example.test",
        "P072_SECRETS_DIR": str(secrets_dir),
        "P072_PG_CERTS_DIR": str(pg_certs),
        "P072_REDIS_CERTS_DIR": str(rd_certs),
        "P072_PROXY_CERTS_DIR": str(px_certs),
        "P072_NGINX_PROXY_CONF": str(nginx_conf),
    }
    env_file = tmp_path / "deploy.env"
    env_file.write_text("\n".join(f"{k}={v}" for k, v in env.items()) + "\n", encoding="utf-8")
    return env_file, env


def test_compose_definition_enforces_isolation_secrets_and_no_destructive_down():
    compose = yaml.safe_load((DEPLOY_DIR / "docker-compose.yml").read_text(encoding="utf-8"))

    assert compose["networks"]["internal_net"]["internal"] is True
    assert compose["networks"]["edge_net"].get("internal", False) is False
    assert set(compose["volumes"]) == {
        "pgdata",
        "wal_archive",
        "redis_data",
        "audit_ledger",
        "results_data",
        "backup_staging",
    }

    services = compose["services"]
    assert set(services) == {"postgres", "redis", "migrate", "api", "backup", "reverse_proxy"}

    # Only reverse_proxy exposes host ports or joins edge_net
    for svc_name in ("postgres", "redis", "migrate", "api", "backup"):
        assert "ports" not in services[svc_name]
        assert services[svc_name]["networks"] == ["internal_net"]
    assert "ports" in services["reverse_proxy"]
    assert set(services["reverse_proxy"]["networks"]) == {"edge_net", "internal_net"}

    # Read-only, non-root, cap_drop, graceful stop, and explicit migrate/backup profiles
    assert services["migrate"]["profiles"] == ["migrate"]
    assert services["backup"]["profiles"] == ["backup"]
    assert services["backup"]["build"]["target"] == "backup_runtime"
    assert services["api"]["build"]["target"] == "runtime"
    assert services["api"]["user"] == "10001:10001"
    assert services["api"]["read_only"] is True
    assert services["backup"]["user"] == "10001:10001"
    assert services["backup"]["read_only"] is True
    assert "audit_ledger:/var/lib/project072/audit_ledger:ro" in services["backup"]["volumes"]
    assert "backup_staging:/var/lib/project072/backups:rw" in services["backup"]["volumes"]
    assert "wal_archive:/var/lib/project072/wal_archive:ro" in services["backup"]["volumes"]
    assert "wal_archive:/var/lib/project072/wal_archive:rw" in services["postgres"]["volumes"]
    pg_cmd_text = "\n".join(services["postgres"]["command"])
    assert "wal_level=replica" in pg_cmd_text
    assert "archive_mode=on" in pg_cmd_text
    assert "archive_timeout=300" in pg_cmd_text
    assert "archive_command=" in pg_cmd_text
    assert services["redis"]["user"] == "999:1000"
    assert services["redis"]["read_only"] is True
    assert services["reverse_proxy"]["user"] == "101:101"
    assert services["reverse_proxy"]["read_only"] is True
    for svc_name in ("postgres", "redis", "migrate", "api", "backup", "reverse_proxy"):
        assert "ALL" in services[svc_name]["cap_drop"]
        assert "no-new-privileges:true" in services[svc_name]["security_opt"]

    # Zero plaintext secrets in Compose env; *_FILE paths used instead
    api_env = services["api"]["environment"]
    for key in (
        "P072_DATABASE_URL",
        "P072_REDIS_URL",
        "P072_MFA_ENCRYPTION_KEY",
        "P072_CSRF_SECRET",
        "P072_RATE_LIMIT_IDENTITY_SECRET",
        "P072_SMTP_PASSWORD",
        "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD",
    ):
        assert key not in api_env
        assert f"{key}_FILE" in api_env
    backup_env = services["backup"]["environment"]
    assert "P072_BACKUP_DATABASE_URL" not in backup_env
    assert backup_env["P072_BACKUP_DATABASE_URL_FILE"] == "/run/secrets/backup_database_url"
    assert backup_env["P072_BACKUP_TARGET"] == "container"
    assert backup_env["P072_BACKUP_SSL_MODE"] == "verify-full"
    assert backup_env["P072_BACKUP_SSL_ROOT_CERT_FILE"] == "/run/secrets/ca_cert"
    assert "P072_PITR_DATABASE_URL" not in backup_env
    assert backup_env["P072_PITR_DATABASE_URL_FILE"] == "/run/secrets/pitr_database_url"
    assert backup_env["P072_PITR_SSL_MODE"] == "verify-full"

    # Never invoke `docker compose down -v` in operator CLI
    cli_source = (DEPLOY_DIR / "p072_deploy.py").read_text(encoding="utf-8")
    assert '"down"' not in cli_source
    assert '"-v"' not in cli_source


def test_deploy_cli_validates_config_renders_nginx_and_fails_closed(tmp_path):
    env_file, env = _write_valid_deploy_tree(tmp_path)
    parsed = p072_deploy.parse_env_file(env_file)

    # Valid tree + --render-nginx passes cleanly
    p072_deploy.validate_deployment_config(parsed, check_files=True, render_nginx=True)
    rendered_nginx = Path(env["P072_NGINX_PROXY_CONF"]).read_text(encoding="utf-8")
    assert "server_name console.example.test;" in rendered_nginx
    assert "proxy_pass https://api:8000;" in rendered_nginx
    assert "https://console.example.test:18444$request_uri" in rendered_nginx

    # Live project collision rejected
    with pytest.raises(p072_deploy.DeploymentValidationError, match="forbidden COMPOSE_PROJECT_NAME"):
        p072_deploy.validate_deployment_config({**parsed, "COMPOSE_PROJECT_NAME": "project072"}, check_files=False)

    # Plaintext secrets in env rejected
    with pytest.raises(p072_deploy.DeploymentValidationError, match="Plaintext P072_CSRF_SECRET"):
        p072_deploy.validate_deployment_config({**parsed, "P072_CSRF_SECRET": "x" * 32}, check_files=False)
    with pytest.raises(p072_deploy.DeploymentValidationError, match="Plaintext P072_BACKUP_DATABASE_URL"):
        p072_deploy.validate_deployment_config(
            {**parsed, "P072_BACKUP_DATABASE_URL": "postgresql+psycopg2://u:pw@postgres:5432/project072"},
            check_files=False,
        )
    with pytest.raises(p072_deploy.DeploymentValidationError, match="Plaintext P072_PITR_DATABASE_URL"):
        p072_deploy.validate_deployment_config(
            {**parsed, "P072_PITR_DATABASE_URL": "postgresql+psycopg2://p072_pitr_repl:pw@postgres:5432/postgres"},
            check_files=False,
        )

    # Wildcard trusted proxy or allowed host rejected
    with pytest.raises(p072_deploy.DeploymentValidationError, match="wildcard"):
        p072_deploy.validate_deployment_config({**parsed, "P072_TRUSTED_PROXY_IPS": "*"}, check_files=False)
    with pytest.raises(p072_deploy.DeploymentValidationError, match="wildcard"):
        p072_deploy.validate_deployment_config({**parsed, "P072_ALLOWED_HOSTS": "*.example.test"}, check_files=False)

    # Plain HTTP origin rejected
    with pytest.raises(p072_deploy.DeploymentValidationError, match="HTTPS"):
        p072_deploy.validate_deployment_config(
            {**parsed, "P072_FRONTEND_BASE_URL": "http://console.example.test"}, check_files=False
        )

    # Missing secret file fails closed
    missing_target = Path(env["P072_SECRETS_DIR"]) / "csrf_secret"
    missing_target.unlink()
    with pytest.raises(p072_deploy.DeploymentValidationError, match="csrf_secret"):
        p072_deploy.validate_deployment_config(parsed, check_files=True)


def test_deploy_cli_log_scrubber_redacts_cookies_tokens_and_urls():
    raw = (
        'Cookie: p072_access=abc.def.ghi; p072_csrf=123.nonce.sig '
        'Authorization: Bearer top.secret.jwt '
        'postgresql+psycopg2://project072_app:SuperSecretDbPw@postgres:5432/project072 '
        'rediss://:RedisPass99@redis:6379/0 '
        'password=LeakAttempt'
    )
    redacted = p072_deploy.scrub_log_text(raw)
    for leaked in ("abc.def.ghi", "123.nonce.sig", "top.secret.jwt", "SuperSecretDbPw", "RedisPass99", "LeakAttempt"):
        assert leaked not in redacted
    assert "[REDACTED]" in redacted
