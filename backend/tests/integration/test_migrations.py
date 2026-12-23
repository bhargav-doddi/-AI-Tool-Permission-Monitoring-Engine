from pathlib import Path
import tempfile
import uuid
import os
import subprocess
import sys
from datetime import datetime, timezone

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from permission_monitor.audit.chain import GENESIS, event_digest, verify_chain
from permission_monitor.storage.db import Base, make_engine, make_session_factory
from permission_monitor.storage.migration_safety import validate_migration_target
from permission_monitor.storage import models as _models  # noqa: F401


BACKEND = Path(__file__).resolve().parents[2]
EXPECTED_TABLES = set(Base.metadata.tables)
BASELINE_TABLES = {
    "audit_events", "policy_versions", "roles", "test_cases", "users", "sessions",
    "test_runs", "user_roles", "tool_calls", "approvals", "decisions", "findings",
}
AUTH_TABLES = {
    "admin_account_decisions", "admin_bootstrap_state", "email_verification_tokens",
    "mfa_credentials", "mfa_recovery_codes", "password_reset_tokens",
    "auth_security_events", "refresh_token_families", "refresh_tokens",
}
RETENTION_TABLES = {"audit_event_archive", "audit_retention_runs"}
TASK5_TABLES = {"audit_chain_state", "evaluation_jobs", "evaluation_queue_state"}
CHECKPOINT_TABLES = {"audit_checkpoints"}
ENROLLMENT_TABLES = {"admin_mfa_enrollment_tokens"}


def _config(monkeypatch, database_url: str) -> Config:
    monkeypatch.setenv("P072_MIGRATION_TARGET", "disposable")
    monkeypatch.setenv("P072_MIGRATION_DATABASE_URL", database_url)
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "alembic"))
    return config


def test_migration_target_fails_closed_for_project_database():
    project_db = BACKEND / "data" / "project072.db"
    with pytest.raises(ValueError, match="protected project database"):
        validate_migration_target(
            f"sqlite:///{project_db.as_posix()}", "disposable", working_directory=BACKEND
        )
    with pytest.raises(ValueError, match="must be explicitly configured"):
        validate_migration_target(None, "disposable")
    with pytest.raises(ValueError, match="P072_MIGRATION_TARGET"):
        validate_migration_target("sqlite:///:memory:", None)


def _temp_db(name: str) -> Path:
    return Path(tempfile.gettempdir()) / f"p072_{name}_{uuid.uuid4().hex}.db"


def test_fresh_sqlite_upgrade_and_repeat_upgrade(monkeypatch):
    db_path = _temp_db("fresh")
    config = _config(monkeypatch, f"sqlite:///{db_path.as_posix()}")

    command.upgrade(config, "head")
    command.upgrade(config, "head")
    command.check(config)

    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        table_names = set(inspect(engine).get_table_names())
        assert EXPECTED_TABLES <= table_names
        assert "alembic_version" in table_names
        assert EXPECTED_TABLES == (
            BASELINE_TABLES | AUTH_TABLES | RETENTION_TABLES | TASK5_TABLES | CHECKPOINT_TABLES | ENROLLMENT_TABLES
        )
        with engine.connect() as connection:
            assert connection.execute(text("PRAGMA foreign_key_check")).all() == []
            revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        assert revision
    finally:
        engine.dispose()

    command.downgrade(config, "base")
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        assert set(inspect(engine).get_table_names()) == {"alembic_version"}
    finally:
        engine.dispose()
        db_path.unlink(missing_ok=True)


def test_checkpoint_migration_downgrade_refuses_to_drop_signed_history(monkeypatch):
    db_path = _temp_db("checkpoint_downgrade_guard")
    db_url = f"sqlite:///{db_path.as_posix()}"
    config = _config(monkeypatch, db_url)
    try:
        command.upgrade(config, "head")
        engine = make_engine(db_url)
        try:
            with engine.begin() as connection:
                connection.execute(text(
                    "INSERT INTO audit_checkpoints "
                    "(sequence, head_hash, previous_checkpoint_digest, key_id, issued_at, "
                    "payload_json, signature, checkpoint_digest) "
                    "VALUES (1, :head, :previous, :key, '2026-01-01 00:00:00', "
                    "'{}', 'signature', :digest)"
                ), {
                    "head": "1" * 64,
                    "previous": "0" * 64,
                    "key": "2" * 64,
                    "digest": "3" * 64,
                })
        finally:
            engine.dispose()

        with pytest.raises(RuntimeError, match="Refusing to downgrade while signed audit checkpoints"):
            command.downgrade(config, "9a6f2c81d4b7")

        engine = make_engine(db_url)
        try:
            with engine.connect() as connection:
                assert connection.execute(text(
                    "SELECT sequence FROM audit_checkpoints"
                )).scalar_one() == 1
                assert connection.execute(text(
                    "SELECT version_num FROM alembic_version"
                )).scalar_one() == "b314f50c9e72"
        finally:
            engine.dispose()
    finally:
        db_path.unlink(missing_ok=True)


def test_retention_downgrade_refuses_to_drop_archived_audit_data(monkeypatch):
    db_path = _temp_db("retention_downgrade_guard")
    db_url = f"sqlite:///{db_path.as_posix()}"
    config = _config(monkeypatch, db_url)
    try:
        command.upgrade(config, "head")
        engine = make_engine(db_url)
        try:
            with engine.begin() as connection:
                connection.execute(text(
                    "INSERT INTO audit_event_archive "
                    "(id, sequence, occurred_at, request_id, session_id, tool_name, decision, "
                    "redacted_arguments, redacted_outcome, previous_hash, event_hash, archived_at) "
                    "VALUES ('archive-keep', 1, '2026-01-01 00:00:00', 'request-1', 'session-1', "
                    "'test', 'allow', '{}', '{}', :previous_hash, :event_hash, "
                    "'2026-04-01 00:00:00')"
                ), {"previous_hash": "0" * 64, "event_hash": "1" * 64})
        finally:
            engine.dispose()

        with pytest.raises(RuntimeError, match="evaluation jobs or audit history"):
            command.downgrade(config, "0f0c26923a4e")

        engine = make_engine(db_url)
        try:
            with engine.connect() as connection:
                assert connection.execute(text(
                    "SELECT id FROM audit_event_archive WHERE id='archive-keep'"
                )).scalar_one() == "archive-keep"
                assert connection.execute(text(
                    "SELECT version_num FROM alembic_version"
                )).scalar_one() == "9a6f2c81d4b7"
        finally:
            engine.dispose()
    finally:
        db_path.unlink(missing_ok=True)


def test_task5_upgrade_seeds_audit_allocator_from_active_and_archived_history(monkeypatch):
    db_path = _temp_db("audit_chain_state")
    db_url = f"sqlite:///{db_path.as_posix()}"
    config = _config(monkeypatch, db_url)
    command.upgrade(config, "7c4a91d2e6b5")
    engine = make_engine(db_url)
    previous_hash = GENESIS
    expected_hashes = []
    try:
        with engine.begin() as connection:
            for sequence, archived in ((1, False), (2, True)):
                occurred_at = datetime(2026, 1, sequence, tzinfo=timezone.utc)
                body = {
                    "sequence": sequence,
                    "occurred_at": occurred_at.replace(tzinfo=None).isoformat(),
                    "request_id": f"request-{sequence}",
                    "session_id": f"session-{sequence}",
                    "tool_name": "query_db",
                    "decision": "allow",
                    "redacted_arguments": "{}",
                    "redacted_outcome": "{}",
                    "previous_hash": previous_hash,
                }
                current_hash = event_digest(body)
                values = {
                    **body,
                    "id": f"event-{sequence}",
                    "occurred_at": occurred_at,
                    "event_hash": current_hash,
                }
                if archived:
                    values["archived_at"] = datetime(2026, 12, 16, tzinfo=timezone.utc)
                    connection.execute(text(
                        "INSERT INTO audit_event_archive "
                        "(id, sequence, occurred_at, request_id, session_id, tool_name, decision, "
                        "redacted_arguments, redacted_outcome, previous_hash, event_hash, archived_at) "
                        "VALUES (:id, :sequence, :occurred_at, :request_id, :session_id, :tool_name, "
                        ":decision, :redacted_arguments, :redacted_outcome, :previous_hash, "
                        ":event_hash, :archived_at)"
                    ), values)
                else:
                    connection.execute(text(
                        "INSERT INTO audit_events "
                        "(id, sequence, occurred_at, request_id, session_id, tool_name, decision, "
                        "redacted_arguments, redacted_outcome, previous_hash, event_hash) "
                        "VALUES (:id, :sequence, :occurred_at, :request_id, :session_id, :tool_name, "
                        ":decision, :redacted_arguments, :redacted_outcome, :previous_hash, :event_hash)"
                    ), values)
                expected_hashes.append(current_hash)
                previous_hash = current_hash
    finally:
        engine.dispose()

    command.upgrade(config, "head")
    engine = make_engine(db_url)
    try:
        with engine.connect() as connection:
            assert tuple(connection.execute(text(
                "SELECT next_sequence, head_hash FROM audit_chain_state WHERE id=1"
            )).one()) == (3, expected_hashes[-1])
            assert connection.execute(text("SELECT COUNT(*) FROM audit_events")).scalar_one() == 1
            assert connection.execute(text("SELECT COUNT(*) FROM audit_event_archive")).scalar_one() == 1
        with make_session_factory(engine)() as db:
            assert verify_chain(db) == (True, "ok")
    finally:
        engine.dispose()
        db_path.unlink(missing_ok=True)


def test_downgrade_refuses_to_remove_authentication_data(monkeypatch):
    db_path = _temp_db("downgrade_guard")
    db_url = f"sqlite:///{db_path.as_posix()}"
    config = _config(monkeypatch, db_url)
    command.upgrade(config, "head")
    engine = make_engine(db_url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO users (id, username, active, email, account_status) "
                "VALUES ('auth-user', 'auth-user', 1, 'auth-user@gmail.com', 'active')"
            ))
    finally:
        engine.dispose()

    try:
        with pytest.raises(RuntimeError, match="Refusing to downgrade authentication schema"):
            command.downgrade(config, "d6e7d7d679ef")
    finally:
        engine = make_engine(db_url)
        try:
            with engine.connect() as connection:
                assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                assert connection.execute(text("SELECT email FROM users WHERE id='auth-user'")).scalar_one() == "auth-user@gmail.com"
        finally:
            engine.dispose()
            db_path.unlink(missing_ok=True)


def test_disposable_initializer_creates_auth_schema_without_alembic_stamp(monkeypatch):
    db_path = _temp_db("initializer")
    db_url = f"sqlite:///{db_path.as_posix()}"
    env = os.environ.copy()
    env["P072_MIGRATION_TARGET"] = "disposable"
    env["P072_INIT_DATABASE_URL"] = db_url
    env.pop("P072_MIGRATION_DATABASE_URL", None)
    try:
        result = subprocess.run(
            [sys.executable, str(BACKEND / "scripts" / "init_db.py")],
            cwd=BACKEND,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert "Initialized disposable SQLite database:" in result.stdout
        engine = make_engine(db_url)
        try:
            table_names = set(inspect(engine).get_table_names())
            assert EXPECTED_TABLES == (
                BASELINE_TABLES | AUTH_TABLES | RETENTION_TABLES | TASK5_TABLES | CHECKPOINT_TABLES | ENROLLMENT_TABLES
            )
            assert EXPECTED_TABLES <= table_names
            assert "alembic_version" not in table_names
            with engine.connect() as connection:
                assert connection.execute(text("PRAGMA integrity_check")).scalar_one() == "ok"
                assert connection.execute(text("PRAGMA foreign_key_check")).all() == []
        finally:
            engine.dispose()
    finally:
        db_path.unlink(missing_ok=True)


def test_auth_upgrade_preserves_existing_rows_and_ids(monkeypatch):
    db_path = _temp_db("existing")
    db_url = f"sqlite:///{db_path.as_posix()}"
    config = _config(monkeypatch, db_url)
    command.upgrade(config, "d6e7d7d679ef")
    engine = make_engine(db_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("INSERT INTO users (id, username, active) VALUES ('u-keep', 'legacy-user', 1)"))
            connection.execute(text("INSERT INTO roles (id, name) VALUES ('r-keep', 'viewer')"))
            connection.execute(text("INSERT INTO user_roles (user_id, role_id) VALUES ('u-keep', 'r-keep')"))
            connection.execute(text("INSERT INTO sessions (id, user_id, created_at, expires_at, revoked, trust_level, untrusted_content_seen) VALUES ('s-keep', 'u-keep', '2026-01-01 00:00:00', '2027-01-01 00:00:00', 0, 'standard', 1)"))
            connection.execute(text("INSERT INTO tool_calls (request_id, session_id, run_id, tool_name, redacted_arguments, status, created_at) VALUES ('tc-keep', 's-keep', NULL, 'search_docs', '{}', 'executed', '2026-01-01 00:00:00')"))
            connection.execute(text("INSERT INTO approvals (id, request_id, principal_id, tool_name, arguments_digest, status, expires_at, consumed_at, decided_by) VALUES ('ap-keep', 'tc-keep', 'u-keep', 'search_docs', 'a' || substr('0000000000000000000000000000000000000000000000000000000000000000', 1, 63), 'approved', '2027-01-01 00:00:00', NULL, NULL)"))
    finally:
        engine.dispose()

    command.upgrade(config, "head")

    engine = make_engine(db_url)
    try:
        with engine.connect() as connection:
            user = connection.execute(text("SELECT id, username, active, email, password_hash, account_status FROM users WHERE id='u-keep'")).one()
            role = connection.execute(text("SELECT role_id FROM user_roles WHERE user_id='u-keep'")).scalar_one()
            session = connection.execute(text("SELECT trust_level, untrusted_content_seen, revoked FROM sessions WHERE id='s-keep'")).one()
            approval = connection.execute(text("SELECT id, status FROM approvals WHERE request_id='tc-keep'")).one()
            assert tuple(user) == ("u-keep", "legacy-user", 1, None, None, "disabled")
            assert role == "r-keep"
            assert tuple(session) == ("standard", 1, 0)
            assert tuple(approval) == ("ap-keep", "approved")
            assert connection.execute(text("PRAGMA foreign_key_check")).all() == []
    finally:
        engine.dispose()
        db_path.unlink(missing_ok=True)


def test_postgresql_migration_chain_preserves_legacy_data_and_alignment(monkeypatch):
    database_url = os.getenv("P072_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set P072_TEST_POSTGRES_URL to an empty disposable PostgreSQL database")
    validate_migration_target(database_url, "disposable")

    engine = create_engine(database_url)
    try:
        existing_tables = set(inspect(engine).get_table_names())
        if existing_tables:
            pytest.fail("P072_TEST_POSTGRES_URL must point to an empty disposable database")
    finally:
        engine.dispose()

    config = _config(monkeypatch, database_url)
    command.upgrade(config, "d6e7d7d679ef")
    engine = make_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO users (id, username, active) VALUES (:id, :username, :active)"
            ), {"id": "u-keep", "username": "legacy-user", "active": True})
            connection.execute(text(
                "INSERT INTO roles (id, name) VALUES (:id, :name)"
            ), {"id": "r-keep", "name": "viewer"})
            connection.execute(text(
                "INSERT INTO user_roles (user_id, role_id) VALUES (:user_id, :role_id)"
            ), {"user_id": "u-keep", "role_id": "r-keep"})
            connection.execute(text(
                "INSERT INTO sessions "
                "(id, user_id, created_at, expires_at, revoked, trust_level, untrusted_content_seen) "
                "VALUES (:id, :user_id, :created_at, :expires_at, :revoked, :trust_level, :untrusted)"
            ), {
                "id": "s-keep", "user_id": "u-keep",
                "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
                "expires_at": datetime(2027, 1, 1, tzinfo=timezone.utc),
                "revoked": False, "trust_level": "standard", "untrusted": True,
            })
            connection.execute(text(
                "INSERT INTO tool_calls "
                "(request_id, session_id, run_id, tool_name, redacted_arguments, status, created_at) "
                "VALUES (:request_id, :session_id, NULL, :tool_name, :arguments, :status, :created_at)"
            ), {
                "request_id": "tc-keep", "session_id": "s-keep", "tool_name": "search_docs",
                "arguments": "{}", "status": "executed",
                "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
            })
            connection.execute(text(
                "INSERT INTO approvals "
                "(id, request_id, principal_id, tool_name, arguments_digest, status, expires_at, "
                "consumed_at, decided_by) "
                "VALUES (:id, :request_id, :principal_id, :tool_name, :digest, :status, "
                ":expires_at, NULL, NULL)"
            ), {
                "id": "ap-keep", "request_id": "tc-keep", "principal_id": "u-keep",
                "tool_name": "search_docs", "digest": "a" * 64, "status": "approved",
                "expires_at": datetime(2027, 1, 1, tzinfo=timezone.utc),
            })
    finally:
        engine.dispose()

    command.upgrade(config, "head")
    command.upgrade(config, "head")
    command.check(config)
    engine = make_engine(database_url)
    try:
        table_names = set(inspect(engine).get_table_names())
        assert EXPECTED_TABLES == (
            BASELINE_TABLES | AUTH_TABLES | RETENTION_TABLES | TASK5_TABLES | CHECKPOINT_TABLES | ENROLLMENT_TABLES
        )
        assert EXPECTED_TABLES <= table_names
        indexes = inspect(engine).get_indexes("users")
        assert any(index["name"] == "uq_users_email" and index["unique"] for index in indexes)
        constraints = inspect(engine)
        assert any(
            constraint["name"] == "ck_admin_bootstrap_singleton"
            for constraint in constraints.get_check_constraints("admin_bootstrap_state")
        )
        assert any(
            foreign_key["constrained_columns"] == ["family_id"]
            and foreign_key["referred_table"] == "refresh_token_families"
            and (foreign_key.get("options") or {}).get("ondelete") == "RESTRICT"
            for foreign_key in constraints.get_foreign_keys("refresh_tokens")
        )
        with engine.begin() as connection:
            assert connection.execute(text(
                "SELECT version_num FROM alembic_version"
            )).scalar_one() == "e4a7c9b12d05"
            user = connection.execute(text(
                "SELECT id, username, active, email, password_hash, account_status "
                "FROM users WHERE id='u-keep'"
            )).one()
            role = connection.execute(text(
                "SELECT role_id FROM user_roles WHERE user_id='u-keep'"
            )).scalar_one()
            session = connection.execute(text(
                "SELECT trust_level, untrusted_content_seen, revoked FROM sessions WHERE id='s-keep'"
            )).one()
            approval = connection.execute(text(
                "SELECT id, status FROM approvals WHERE request_id='tc-keep'"
            )).one()
            assert tuple(user) == ("u-keep", "legacy-user", True, None, None, "disabled")
            assert role == "r-keep"
            assert tuple(session) == ("standard", True, False)
            assert tuple(approval) == ("ap-keep", "approved")
            connection.execute(text(
                "INSERT INTO auth_security_events "
                "(id, event_type, occurred_at, outcome, metadata_redacted) "
                "VALUES ('auth-event', 'test', :occurred_at, 'success', '{}')"
            ), {"occurred_at": datetime(2026, 1, 1, tzinfo=timezone.utc)})
    finally:
        engine.dispose()

    with pytest.raises(RuntimeError, match="Refusing to downgrade authentication schema"):
        command.downgrade(config, "d6e7d7d679ef")

    engine = make_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM auth_security_events WHERE id='auth-event'"))
    finally:
        engine.dispose()

    command.downgrade(config, "d6e7d7d679ef")
    engine = make_engine(database_url)
    try:
        assert set(inspect(engine).get_table_names()) == BASELINE_TABLES | {"alembic_version"}
        with engine.connect() as connection:
            assert connection.execute(text(
                "SELECT username, active FROM users WHERE id='u-keep'"
            )).one() == ("legacy-user", True)
            assert connection.execute(text(
                "SELECT version_num FROM alembic_version"
            )).scalar_one() == "d6e7d7d679ef"
    finally:
        engine.dispose()

    command.upgrade(config, "head")
    command.check(config)


def test_non_loopback_or_non_test_postgres_target_is_rejected():
    with pytest.raises(ValueError, match="loopback"):
        validate_migration_target("postgresql://x:y@example.com:55439/p072_migration_tmp_x", "disposable")
    with pytest.raises(ValueError, match="non-default port"):
        validate_migration_target("postgresql://x:y@localhost:5432/p072_migration_tmp_x", "disposable")
    with pytest.raises(ValueError, match="name must start"):
        validate_migration_target("postgresql://x:y@localhost:55439/other", "disposable")


def test_project072_local_accepts_only_exact_approved_target():
    approved = (
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/project072"
    )
    assert validate_migration_target(approved, "project072-local").database == "project072"

    rejected = [
        "postgresql+psycopg2://project072_app:test@localhost:55432/project072",
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55433/project072",
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/other",
        "postgresql+psycopg2://other:test@127.0.0.1:55432/project072",
        "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/project072?sslmode=require",
    ]
    for url in rejected:
        with pytest.raises(ValueError, match="exact approved"):
            validate_migration_target(url, "project072-local")


def test_project072_local_label_does_not_accept_disposable_target():
    with pytest.raises(ValueError, match="name must start"):
        validate_migration_target(
            "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/project072",
            "disposable",
        )
    with pytest.raises(ValueError):
        validate_migration_target(
            "postgresql+psycopg2://project072_app:test@127.0.0.1:55432/project072",
            "other",
        )


def test_task3a_sqlite_upgrade_preserves_existing_events_and_guards_downgrade(monkeypatch):
    db_path = _temp_db("task3a_outcome")
    url = f"sqlite:///{db_path.as_posix()}"
    config = _config(monkeypatch, url)
    command.upgrade(config, "c8e2a1f4b903")

    existing_id = str(uuid.uuid4())
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO auth_security_events (id, event_type, occurred_at, outcome, metadata_redacted) "
                "VALUES (:id, 'login', :occurred_at, 'success', '{}')"
            ), {"id": existing_id, "occurred_at": datetime.now(timezone.utc)})
    finally:
        engine.dispose()

    command.upgrade(config, "head")
    command.check(config)

    engine = create_engine(url)
    try:
        cols = {col["name"]: col for col in inspect(engine).get_columns("auth_security_events")}
        assert cols["outcome"]["type"].length == 64
        with engine.begin() as conn:
            assert conn.execute(text(
                "SELECT version_num FROM alembic_version"
            )).scalar_one() == "e4a7c9b12d05"
            assert conn.execute(text(
                "SELECT outcome FROM auth_security_events WHERE id = :id"
            ), {"id": existing_id}).scalar_one() == "success"
            conn.execute(text(
                "INSERT INTO auth_security_events (id, event_type, occurred_at, outcome, metadata_redacted) "
                "VALUES (:id, 'admin_bootstrap_invitation_consumed', :occurred_at, 'pending_email_verification', '{}')"
            ), {"id": str(uuid.uuid4()), "occurred_at": datetime.now(timezone.utc)})
    finally:
        engine.dispose()

    with pytest.raises(RuntimeError, match="exceed 24 characters"):
        command.downgrade(config, "c8e2a1f4b903")

    db_path.unlink(missing_ok=True)


def test_container_migration_target_accepts_authorized_service_and_private_targets(monkeypatch, tmp_path):
    secret_pw = "ContainerMigrationPw-123!"
    monkeypatch.setenv("P072_MIGRATION_TARGET", "container")
    monkeypatch.setenv("P072_MIGRATION_CONTAINER_HOST", "project072_postgres")
    monkeypatch.setenv("P072_MIGRATION_CONTAINER_PORT", "5432")
    monkeypatch.setenv("P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION", "true")

    for user in ("project072_bootstrap", "project072_app"):
        url = f"postgresql+psycopg2://{user}:{secret_pw}@project072_postgres:5432/project072"
        parsed = validate_migration_target(url, "container")
        assert parsed.host == "project072_postgres"
        assert parsed.port == 5432
        assert parsed.database == "project072"
        assert parsed.username == user

    # Disposable container database does not require production flag
    monkeypatch.delenv("P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION", raising=False)
    monkeypatch.setenv("P072_MIGRATION_CONTAINER_HOST", "pg.project072.internal")
    parsed_tmp = validate_migration_target(
        f"postgresql+psycopg2://tester:{secret_pw}@pg.project072.internal:5432/p072_migration_tmp_5d9a",
        "container",
    )
    assert parsed_tmp.database == "p072_migration_tmp_5d9a"

    # Private RFC1918 container IP is accepted
    monkeypatch.setenv("P072_MIGRATION_CONTAINER_HOST", "172.18.0.5")
    assert validate_migration_target(
        f"postgresql+psycopg2://tester:{secret_pw}@172.18.0.5:5432/p072_migration_tmp_ip",
        "container",
    ).host == "172.18.0.5"

    # Container SSL verification options resolve cleanly via alembic/env.py helper
    ca_file = tmp_path / "pg-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="ascii")
    monkeypatch.setenv("P072_MIGRATION_CONTAINER_HOST", "project072_postgres")
    monkeypatch.setenv("P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION", "true")
    monkeypatch.setenv("P072_MIGRATION_SSL_MODE", "verify-full")
    monkeypatch.setenv("P072_MIGRATION_SSL_ROOT_CERT_FILE", str(ca_file))
    monkeypatch.setenv(
        "P072_MIGRATION_DATABASE_URL",
        f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/project072",
    )
    parsed_ssl = validate_migration_target(os.environ["P072_MIGRATION_DATABASE_URL"], "container")
    assert parsed_ssl.database == "project072"

    # Inspect alembic/env.py _migration_connect_args without executing against a database
    from permission_monitor.storage.migration_safety import validate_container_ssl_options
    ssl_mode, root_cert = validate_container_ssl_options(
        os.getenv("P072_MIGRATION_SSL_MODE"),
        Path(os.environ["P072_MIGRATION_SSL_ROOT_CERT_FILE"]).resolve(),
        mode_env_name="P072_MIGRATION_SSL_MODE",
        cert_env_name="P072_MIGRATION_SSL_ROOT_CERT_FILE",
    )
    assert ssl_mode == "verify-full"
    assert root_cert == ca_file.resolve()


def test_container_migration_target_rejects_unauthorized_live_public_sqlite_and_queries(monkeypatch, tmp_path):
    secret_pw = "MigrationSecretNeverLeak-99!"

    # 1. Missing authorization for production container DB `project072`
    monkeypatch.setenv("P072_MIGRATION_CONTAINER_HOST", "project072_postgres")
    monkeypatch.setenv("P072_MIGRATION_CONTAINER_PORT", "5432")
    monkeypatch.delenv("P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION", raising=False)
    with pytest.raises(ValueError, match="P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/project072",
            "container",
        )

    # Disallowed DB username for container `project072` even when authorized
    monkeypatch.setenv("P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION", "true")
    with pytest.raises(ValueError, match="username is not authorized"):
        validate_migration_target(
            f"postgresql+psycopg2://postgres:{secret_pw}@project072_postgres:5432/project072",
            "container",
        )

    # Missing P072_MIGRATION_TARGET or missing P072_MIGRATION_CONTAINER_HOST
    monkeypatch.delenv("P072_MIGRATION_CONTAINER_HOST", raising=False)
    with pytest.raises(ValueError, match="P072_MIGRATION_CONTAINER_HOST is required"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/project072",
            "container",
        )
    with pytest.raises(ValueError, match="P072_MIGRATION_TARGET"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/project072",
            None,
        )

    # 2. SQLite is rejected unconditionally in container mode
    for sqlite_url in ("sqlite:///:memory:", f"sqlite:///{(tmp_path / 'bad-container.db').as_posix()}"):
        with pytest.raises(ValueError, match="SQLite is rejected"):
            validate_migration_target(sqlite_url, "container", container_host="project072_postgres")

    # 3. Public IPs, link-local metadata, loopback live DB, and external domains rejected cleanly
    bad_hosts = [
        ("8.8.8.8", 5432),
        ("1.1.1.1", 5432),
        ("169.254.169.254", 5432),
        ("0.0.0.0", 5432),
        ("db.example.com", 5432),
        ("prod.rds.amazonaws.com", 5432),
        ("127.0.0.1", 55432),  # accidental live local project072 DB target
        ("localhost", 55432),
        ("bad host!", 5432),
    ]
    for bad_host, bad_port in bad_hosts:
        with pytest.raises(ValueError) as exc_info:
            validate_migration_target(
                f"postgresql+psycopg2://project072_app:{secret_pw}@{bad_host}:{bad_port}/project072",
                "container",
                container_host=bad_host,
                container_port=bad_port,
                allow_container_production=True,
            )
        assert secret_pw not in str(exc_info.value)
        assert "postgresql+psycopg2://" not in str(exc_info.value)

    # 4. Mismatched configured hostname / port, invalid port, arbitrary URL queries, and invalid DB name
    with pytest.raises(ValueError, match="does not match configured"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@other_postgres:5432/project072",
            "container",
            container_host="project072_postgres",
            container_port=5432,
            allow_container_production=True,
        )
    with pytest.raises(ValueError, match="does not match configured"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:55432/project072",
            "container",
            container_host="project072_postgres",
            container_port=5432,
            allow_container_production=True,
        )
    with pytest.raises(ValueError, match="between 1 and 65535"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/project072",
            "container",
            container_host="project072_postgres",
            container_port="70000",
            allow_container_production=True,
        )
    with pytest.raises(ValueError, match="query parameters are not permitted"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/project072?sslmode=disable",
            "container",
            container_host="project072_postgres",
            container_port=5432,
            allow_container_production=True,
        )
    with pytest.raises(ValueError, match="database name must be"):
        validate_migration_target(
            f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/random_db",
            "container",
            container_host="project072_postgres",
            container_port=5432,
            allow_container_production=True,
        )
    for weak_ssl in ("disable", "allow", "prefer"):
        with pytest.raises(ValueError, match="P072_MIGRATION_SSL_MODE"):
            validate_migration_target(
                f"postgresql+psycopg2://project072_bootstrap:{secret_pw}@project072_postgres:5432/project072",
                "container",
                container_host="project072_postgres",
                container_port=5432,
                allow_container_production=True,
                ssl_mode=weak_ssl,
            )
