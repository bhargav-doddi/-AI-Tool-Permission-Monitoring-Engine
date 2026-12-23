"""Database engine, pool, initialization, and session helpers."""
import os
from pathlib import Path
from typing import Any
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DEFAULT_PG_POOL_RECYCLE_SECONDS = 1800
DEFAULT_PG_CONNECT_TIMEOUT_SECONDS = 10


class Base(DeclarativeBase):
    pass


def _bounded_int_option(
    explicit: int | None,
    *,
    env_var: str,
    default: int,
    minimum: int,
    maximum: int,
    label: str,
) -> int:
    if explicit is not None:
        value = explicit
    else:
        raw = os.getenv(env_var)
        if raw is None or not raw.strip():
            value = default
        else:
            try:
                value = int(raw.strip())
            except ValueError as exc:
                raise ValueError(f"{label} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}")
    return value


def make_engine(
    url: str,
    *,
    echo: bool = False,
    pool_recycle: int | None = None,
    connect_timeout: int | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
) -> Engine:
    backend = make_url(url).get_backend_name()
    engine_kwargs: dict[str, Any] = {
        "echo": echo,
        "pool_pre_ping": True,
    }
    connect_args: dict[str, Any] = {}

    if backend == "sqlite":
        connect_args["check_same_thread"] = False
    elif backend == "postgresql":
        # Recycle pooled PostgreSQL connections periodically and cap socket connect waits.
        effective_recycle = _bounded_int_option(
            pool_recycle,
            env_var="P072_DB_POOL_RECYCLE_SECONDS",
            default=DEFAULT_PG_POOL_RECYCLE_SECONDS,
            minimum=60,
            maximum=86400,
            label="P072_DB_POOL_RECYCLE_SECONDS",
        )
        effective_timeout = _bounded_int_option(
            connect_timeout,
            env_var="P072_DB_CONNECT_TIMEOUT_SECONDS",
            default=DEFAULT_PG_CONNECT_TIMEOUT_SECONDS,
            minimum=1,
            maximum=120,
            label="P072_DB_CONNECT_TIMEOUT_SECONDS",
        )
        engine_kwargs["pool_recycle"] = effective_recycle
        connect_args["connect_timeout"] = effective_timeout
        if ssl_mode is not None:
            if ssl_mode not in {"require", "verify-ca", "verify-full"}:
                raise ValueError("Unsupported PostgreSQL SSL mode")
            connect_args["sslmode"] = ssl_mode
            if ssl_root_cert_file is not None:
                connect_args["sslrootcert"] = str(ssl_root_cert_file)

    engine = create_engine(url, connect_args=connect_args, **engine_kwargs)
    if backend == "sqlite":
        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _record):
            cursor = connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    return engine


def initialize_database(engine: Engine) -> None:
    # Import registers all model tables on Base.metadata.
    from . import models  # noqa: F401
    Base.metadata.create_all(engine)
    _initialize_audit_chain_state(engine)
    _initialize_evaluation_queue_state(engine)
    # Phase 3 additive migration for databases initialized during Phase 2.
    if engine.dialect.name == "sqlite":
        with engine.begin() as connection:
            columns = {row["name"] for row in connection.exec_driver_sql("PRAGMA table_info(sessions)").mappings()}
            if "trust_level" not in columns:
                connection.exec_driver_sql("ALTER TABLE sessions ADD COLUMN trust_level VARCHAR(24) NOT NULL DEFAULT 'standard'")
            if "untrusted_content_seen" not in columns:
                connection.exec_driver_sql("ALTER TABLE sessions ADD COLUMN untrusted_content_seen BOOLEAN NOT NULL DEFAULT 0")
            approval_indexes = {row["name"] for row in connection.exec_driver_sql("PRAGMA index_list(approvals)").mappings()}
            if "uq_approvals_request_id" not in approval_indexes:
                connection.exec_driver_sql("CREATE UNIQUE INDEX uq_approvals_request_id ON approvals(request_id)")


def _initialize_audit_chain_state(engine: Engine) -> None:
    from .models import AuditChainState

    with engine.begin() as connection:
        if connection.scalar(select(AuditChainState.id).where(AuditChainState.id == 1)) is not None:
            return
        latest = connection.execute(text(
            "SELECT sequence, event_hash FROM ("
            "SELECT sequence, event_hash FROM audit_events UNION ALL "
            "SELECT sequence, event_hash FROM audit_event_archive"
            ") AS audit_chain ORDER BY sequence DESC LIMIT 1"
        )).first()
        next_sequence = (latest.sequence + 1) if latest is not None else 1
        head_hash = latest.event_hash if latest is not None else "0" * 64
        values = {"id": 1, "next_sequence": next_sequence, "head_hash": head_hash}
        if engine.dialect.name == "sqlite":
            from sqlalchemy.dialects.sqlite import insert
        elif engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            raise RuntimeError("Audit chain state supports only SQLite and PostgreSQL")
        connection.execute(
            insert(AuditChainState).values(**values).on_conflict_do_nothing(index_elements=["id"])
        )


def _initialize_evaluation_queue_state(engine: Engine) -> None:
    from .models import EvaluationQueueState

    with engine.begin() as connection:
        if connection.scalar(select(EvaluationQueueState.id).where(EvaluationQueueState.id == 1)) is not None:
            return
        if engine.dialect.name == "sqlite":
            from sqlalchemy.dialects.sqlite import insert
        elif engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            raise RuntimeError("Evaluation queue state supports only SQLite and PostgreSQL")
        connection.execute(
            insert(EvaluationQueueState)
            .values(id=1, revision=0)
            .on_conflict_do_nothing(index_elements=["id"])
        )


def make_session_factory(engine: Engine, *, info: dict | None = None):
    return sessionmaker(bind=engine, expire_on_commit=False, info=info or {})

