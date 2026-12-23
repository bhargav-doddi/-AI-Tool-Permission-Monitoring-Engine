from datetime import datetime, timedelta, timezone
import sqlite3
from types import SimpleNamespace
import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError
from permission_monitor.identity.auth import get_db
from permission_monitor.storage import db as storage_db
from permission_monitor.storage.db import (
    DEFAULT_PG_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_PG_POOL_RECYCLE_SECONDS,
    initialize_database,
    make_engine,
    make_session_factory,
)
from permission_monitor.storage.models import AuthSecurityEvent, Role, Session, User, UserRole


def test_database_initialization_creates_expected_tables():
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    assert set(inspect(engine).get_table_names()) == {
        "admin_account_decisions", "admin_bootstrap_state", "admin_mfa_enrollment_tokens",
        "approvals", "audit_chain_state", "audit_checkpoints", "audit_events",
        "audit_event_archive", "audit_retention_runs",
        "auth_security_events", "decisions", "email_verification_tokens", "evaluation_jobs",
        "evaluation_queue_state", "findings",
        "mfa_credentials", "mfa_recovery_codes", "password_reset_tokens", "policy_versions",
        "refresh_token_families", "refresh_tokens", "roles", "sessions", "test_cases",
        "test_runs", "tool_calls", "user_roles", "users"
    }


def test_user_role_session_models_can_be_created():
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    user = User(id="u1", username="operator")
    role = Role(id="r1", name="operator")
    db.add_all([user, role])
    db.flush()
    db.add(UserRole(user=user, role=role))
    db.add(Session(id="s1", user=user, expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.commit()
    assert db.get(User, "u1").role_links[0].role.name == "operator"


def test_phase2_sqlite_schema_is_migrated_additively(tmp_path):
    db_path = tmp_path / "phase2.db"
    raw = sqlite3.connect(db_path)
    raw.execute("CREATE TABLE sessions (id VARCHAR(36) PRIMARY KEY, user_id VARCHAR(36) NOT NULL, created_at DATETIME NOT NULL, expires_at DATETIME NOT NULL, revoked BOOLEAN NOT NULL DEFAULT 0)")
    raw.commit()
    raw.close()
    engine = make_engine(f"sqlite:///{db_path.as_posix()}")
    initialize_database(engine)
    columns = {col["name"] for col in inspect(engine).get_columns("sessions")}
    assert {"trust_level", "untrusted_content_seen"}.issubset(columns)


def test_auth_security_event_outcome_supports_pending_email_verification_and_all_service_literals():
    import ast
    from pathlib import Path

    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    cols = {col["name"]: col for col in inspect(engine).get_columns("auth_security_events")}
    assert cols["outcome"]["type"].length == 64

    db = make_session_factory(engine)()
    db.add(AuthSecurityEvent(
        id="ev-1",
        event_type="admin_bootstrap_invitation_consumed",
        outcome="pending_email_verification",
    ))
    db.commit()
    assert db.get(AuthSecurityEvent, "ev-1").outcome == "pending_email_verification"

    service_path = Path(__file__).resolve().parents[2] / "app" / "permission_monitor" / "identity" / "service.py"
    src = service_path.read_text(encoding="utf-8-sig")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_event":
            if len(node.args) >= 3:
                for idx, arg in enumerate(node.args[1:3], start=1):
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        assert len(arg.value) <= 64, f"_event arg {idx} exceeds 64 chars: {arg.value}"
    for status_val in (
        "pending_email_verification", "pending_admin_approval", "pending_admin_mfa",
        "active", "rejected", "suspended", "disabled",
    ):
        assert len(status_val) <= 64


def test_make_engine_postgresql_configures_pre_ping_recycle_and_connect_timeout(monkeypatch):
    captured = {}

    def fake_create_engine(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(storage_db, "create_engine", fake_create_engine)
    monkeypatch.delenv("P072_DB_POOL_RECYCLE_SECONDS", raising=False)
    monkeypatch.delenv("P072_DB_CONNECT_TIMEOUT_SECONDS", raising=False)

    fake_pg_url = "postgresql+psycopg2://synthetic_user:synthetic_pw@127.0.0.1:59999/disposable_test"
    make_engine(fake_pg_url)

    assert captured["url"] == fake_pg_url
    assert captured["kwargs"]["pool_pre_ping"] is True
    assert captured["kwargs"]["pool_recycle"] == DEFAULT_PG_POOL_RECYCLE_SECONDS
    assert captured["kwargs"]["connect_args"] == {
        "connect_timeout": DEFAULT_PG_CONNECT_TIMEOUT_SECONDS,
    }

    monkeypatch.setenv("P072_DB_POOL_RECYCLE_SECONDS", "900")
    monkeypatch.setenv("P072_DB_CONNECT_TIMEOUT_SECONDS", "5")
    make_engine(fake_pg_url)
    assert captured["kwargs"]["pool_recycle"] == 900
    assert captured["kwargs"]["connect_args"] == {"connect_timeout": 5}

    with pytest.raises(ValueError, match="P072_DB_POOL_RECYCLE_SECONDS") as exc_info:
        make_engine(fake_pg_url, pool_recycle=10)
    assert "synthetic_pw" not in str(exc_info.value)

    with pytest.raises(ValueError, match="P072_DB_CONNECT_TIMEOUT_SECONDS") as exc_info:
        make_engine(fake_pg_url, connect_timeout=0)
    assert "synthetic_pw" not in str(exc_info.value)


def test_make_engine_sqlite_preserves_check_same_thread_and_foreign_keys():
    engine = make_engine("sqlite:///:memory:")
    assert engine.pool._pre_ping is True
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
    engine.dispose()


def test_get_db_rolls_back_and_closes_on_exception():
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    session_factory = make_session_factory(engine)
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_factory=session_factory)))

    gen = get_db(request)
    db = next(gen)
    rollback_calls = []
    close_calls = []
    orig_rollback = db.rollback
    orig_close = db.close
    db.rollback = lambda: (rollback_calls.append(True), orig_rollback())[1]
    db.close = lambda: (close_calls.append(True), orig_close())[1]

    db.add(Role(id="role-tmp", name="temporary-uncommitted"))
    db.flush()

    class SyntheticRequestFailure(RuntimeError):
        pass

    with pytest.raises(SyntheticRequestFailure):
        gen.throw(SyntheticRequestFailure("simulated handler failure"))

    assert rollback_calls == [True]
    assert close_calls == [True]
    with session_factory() as verify_db:
        assert verify_db.get(Role, "role-tmp") is None

    # Even if rollback fails on a broken socket, original exception and close() still run.
    gen2 = get_db(request)
    db2 = next(gen2)
    close_calls_2 = []
    orig_close_2 = db2.close
    db2.rollback = lambda: (_ for _ in ()).throw(SQLAlchemyError("dead socket"))
    db2.close = lambda: (close_calls_2.append(True), orig_close_2())[1]

    with pytest.raises(SyntheticRequestFailure):
        gen2.throw(SyntheticRequestFailure("original failure preserved"))

    assert close_calls_2 == [True]
    engine.dispose()

