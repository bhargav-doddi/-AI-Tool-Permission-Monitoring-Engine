"""Unit tests for Task 5D.12B container-aware PostgreSQL backup/restore safety and CLI status."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from permission_monitor.storage.backup import (
    BackupTargetError,
    _sanitized_subprocess_env,
    _scrub_secret_text,
    resolve_database_url_from_env,
    validate_backup_database_url,
    validate_restore_database_url,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "backend" / "scripts"


def _write_dummy_ca(tmp_path: Path) -> Path:
    ca_path = tmp_path / "ca.pem"
    ca_path.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    return ca_path


def test_container_backup_target_validation_enforces_host_port_role_and_verify_full(tmp_path: Path):
    ca_pem = _write_dummy_ca(tmp_path)
    valid_url = "postgresql+psycopg2://p072_backup_ro:SuperSecretPw@postgres:5432/project072"

    parsed = validate_backup_database_url(
        valid_url,
        target_mode="container",
        container_host="postgres",
        container_port=5432,
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_pem,
    )
    assert parsed.host == "postgres"
    assert parsed.port == 5432
    assert parsed.username == "p072_backup_ro"
    assert parsed.database == "project072"

    # Disposable container DB also accepted with valid verify-full TLS
    disp_url = "postgresql+psycopg2://any_user:SecretPw@172.28.0.10:5432/p072_migration_tmp_1"
    parsed_disp = validate_backup_database_url(
        disp_url,
        target_mode="container",
        container_host="172.28.0.10",
        container_port=5432,
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_pem,
    )
    assert parsed_disp.database == "p072_migration_tmp_1"

    # Reject non-least-privilege role for container project072 backup
    with pytest.raises(BackupTargetError, match="p072_backup_ro"):
        validate_backup_database_url(
            "postgresql+psycopg2://project072_app:Pw@postgres:5432/project072",
            target_mode="container",
            container_host="postgres",
            container_port=5432,
            ssl_mode="verify-full",
            ssl_root_cert_file=ca_pem,
        )

    # Reject public host, loopback, unexpected port, query string, SQLite, unapproved DB
    bad_cases = [
        ("sqlite:///:memory:", "postgres", 5432),
        ("postgresql+psycopg2://p072_backup_ro:Pw@db.example.com:5432/project072", "db.example.com", 5432),
        ("postgresql+psycopg2://p072_backup_ro:Pw@127.0.0.1:5432/project072", "127.0.0.1", 5432),
        ("postgresql+psycopg2://p072_backup_ro:Pw@localhost:5432/project072", "localhost", 5432),
        ("postgresql+psycopg2://p072_backup_ro:Pw@postgres:5433/project072", "postgres", 5432),
        ("postgresql+psycopg2://p072_backup_ro:Pw@postgres:5432/other_db", "postgres", 5432),
        ("postgresql+psycopg2://p072_backup_ro:Pw@postgres:5432/project072?sslmode=disable", "postgres", 5432),
        ("postgresql+psycopg2://p072_backup_ro@postgres:5432/project072", "postgres", 5432),
    ]
    for url, host, port in bad_cases:
        with pytest.raises(BackupTargetError):
            validate_backup_database_url(
                url,
                target_mode="container",
                container_host=host,
                container_port=port,
                ssl_mode="verify-full",
                ssl_root_cert_file=ca_pem,
            )

    # Reject weakened or missing TLS verification in container mode
    for bad_ssl in (None, "require", "verify-ca", "disable"):
        with pytest.raises(BackupTargetError):
            validate_backup_database_url(
                valid_url,
                target_mode="container",
                container_host="postgres",
                container_port=5432,
                ssl_mode=bad_ssl,
                ssl_root_cert_file=ca_pem if bad_ssl else None,
            )
    with pytest.raises(BackupTargetError):
        validate_backup_database_url(
            valid_url,
            target_mode="container",
            container_host="postgres",
            container_port=5432,
            ssl_mode="verify-full",
            ssl_root_cert_file=tmp_path / "missing-ca.pem",
        )


def test_container_restore_target_validation_protects_live_and_non_disposable_targets(tmp_path: Path):
    ca_pem = _write_dummy_ca(tmp_path)

    # Disposable container DB passes with verify-full
    parsed = validate_restore_database_url(
        "postgresql+psycopg2://project072_bootstrap:Pw@postgres:5432/p072_migration_tmp_restore",
        target_mode="container",
        container_host="postgres",
        container_port=5432,
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_pem,
    )
    assert parsed.database == "p072_migration_tmp_restore"

    # approved-local is NEVER permitted for restore
    with pytest.raises(BackupTargetError):
        validate_restore_database_url(
            "postgresql+psycopg2://project072_app:Pw@127.0.0.1:55432/project072",
            target_mode="approved-local",
        )

    # Live loopback project072 is NEVER permitted in disposable or container modes
    for mode in ("disposable", "container"):
        with pytest.raises(BackupTargetError):
            validate_restore_database_url(
                "postgresql+psycopg2://project072_bootstrap:Pw@127.0.0.1:55432/project072",
                target_mode=mode,
                container_host="127.0.0.1",
                container_port=55432,
                ssl_mode="verify-full",
                ssl_root_cert_file=ca_pem,
                allow_non_disposable_restore=True,
            )

    # Container non-disposable project072 requires explicit approval
    prod_container_url = "postgresql+psycopg2://project072_bootstrap:Pw@postgres:5432/project072"
    with pytest.raises(BackupTargetError, match="allow_non_disposable_restore"):
        validate_restore_database_url(
            prod_container_url,
            target_mode="container",
            container_host="postgres",
            container_port=5432,
            ssl_mode="verify-full",
            ssl_root_cert_file=ca_pem,
        )

    # Even with explicit approval, read-only backup role or unapproved DB names are rejected
    with pytest.raises(BackupTargetError):
        validate_restore_database_url(
            "postgresql+psycopg2://p072_backup_ro:Pw@postgres:5432/project072",
            target_mode="container",
            container_host="postgres",
            container_port=5432,
            ssl_mode="verify-full",
            ssl_root_cert_file=ca_pem,
            allow_non_disposable_restore=True,
        )
    with pytest.raises(BackupTargetError):
        validate_restore_database_url(
            "postgresql+psycopg2://project072_bootstrap:Pw@postgres:5432/arbitrary_db",
            target_mode="container",
            container_host="postgres",
            container_port=5432,
            ssl_mode="verify-full",
            ssl_root_cert_file=ca_pem,
            allow_non_disposable_restore=True,
        )

    # Explicit non-disposable container recovery passes validation when authorized
    approved = validate_restore_database_url(
        prod_container_url,
        target_mode="container",
        container_host="postgres",
        container_port=5432,
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_pem,
        allow_non_disposable_restore=True,
    )
    assert approved.database == "project072"


def test_resolve_database_url_from_env_and_subprocess_env_redaction(tmp_path: Path, monkeypatch):
    url_file = tmp_path / "backup_db_url"
    url_file.write_text("postgresql+psycopg2://p072_backup_ro:TopSecret99@postgres:5432/project072\n", encoding="utf-8")

    monkeypatch.delenv("P072_BACKUP_DATABASE_URL", raising=False)
    monkeypatch.setenv("P072_BACKUP_DATABASE_URL_FILE", str(url_file))
    assert resolve_database_url_from_env() == "postgresql+psycopg2://p072_backup_ro:TopSecret99@postgres:5432/project072"

    # Reject simultaneous direct + _FILE env vars
    monkeypatch.setenv("P072_BACKUP_DATABASE_URL", "postgresql+psycopg2://u:p@127.0.0.1:59000/p072_migration_tmp_1")
    with pytest.raises(BackupTargetError, match="only one"):
        resolve_database_url_from_env()

    # Reject missing/empty _FILE
    monkeypatch.delenv("P072_BACKUP_DATABASE_URL", raising=False)
    url_file.write_text("\n", encoding="utf-8")
    with pytest.raises(BackupTargetError, match="empty"):
        resolve_database_url_from_env()
    url_file.unlink()
    with pytest.raises(BackupTargetError):
        resolve_database_url_from_env()

    # Subprocess env carries only PGSSLMODE / PGSSLROOTCERT / PGPASSFILE and drops P072_* secrets
    monkeypatch.setenv("P072_MFA_ENCRYPTION_KEY", "secret-mfa")
    ca_pem = _write_dummy_ca(tmp_path)
    pgpass = tmp_path / ".pgpass"
    child_env = _sanitized_subprocess_env(
        pgpass_path=pgpass,
        ssl_mode="verify-full",
        ssl_root_cert_file=ca_pem,
    )
    assert child_env["PGSSLMODE"] == "verify-full"
    assert child_env["PGSSLROOTCERT"] == str(ca_pem)
    assert child_env["PGPASSFILE"] == str(pgpass)
    assert "P072_MFA_ENCRYPTION_KEY" not in child_env
    assert "P072_BACKUP_DATABASE_URL_FILE" not in child_env

    scrubbed = _scrub_secret_text(
        "failed postgresql+psycopg2://p072_backup_ro:TopSecret99@postgres:5432/project072 password=TopSecret99",
        "TopSecret99",
    )
    assert "TopSecret99" not in scrubbed
    assert "[REDACTED]" in scrubbed


def test_backup_clis_emit_scrubbed_failure_status_on_missing_secret_file(tmp_path: Path):
    pub_file = tmp_path / "pub.pem"
    pub_file.write_text("not-used-because-url-fails-first", encoding="utf-8")
    status_file = tmp_path / "status" / "backup-status.json"

    env = os.environ.copy()
    env.pop("P072_BACKUP_DATABASE_URL", None)
    env["P072_BACKUP_DATABASE_URL_FILE"] = str(tmp_path / "nonexistent-secret-file")

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "backup_postgres.py"),
            "backup",
            "--output-dir",
            str(tmp_path / "out"),
            "--public-key-file",
            str(pub_file),
            "--target-mode",
            "container",
            "--status-json-out",
            str(status_file),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "BACKUP_ERROR:" in proc.stderr
    status_doc = json.loads(status_file.read_text(encoding="utf-8"))
    assert status_doc["operation"] == "backup"
    assert status_doc["status"] == "failed"
    assert status_doc["target_mode"] == "container"
    assert status_doc["error_type"] == "BackupTargetError"
