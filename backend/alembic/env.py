from __future__ import annotations

from logging.config import fileConfig
import os
from pathlib import Path
import sys

from alembic import context
from sqlalchemy import create_engine, event
from sqlalchemy.pool import NullPool


BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT / "app"))

from permission_monitor.storage.db import Base  # noqa: E402
from permission_monitor.storage import models as _models  # noqa: E402,F401
from permission_monitor.storage.migration_safety import (  # noqa: E402
    validate_container_ssl_options,
    validate_migration_target,
)


config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _migration_url():
    return validate_migration_target(
        os.getenv("P072_MIGRATION_DATABASE_URL"),
        os.getenv("P072_MIGRATION_TARGET"),
        working_directory=Path.cwd(),
    )


def _migration_connect_args(url) -> dict[str, str]:
    if url.get_backend_name() != "postgresql":
        return {}
    if os.getenv("P072_MIGRATION_TARGET") != "container":
        return {}
    raw_cert = os.getenv("P072_MIGRATION_SSL_ROOT_CERT_FILE")
    cert_path = Path(raw_cert).resolve() if raw_cert else None
    ssl_mode, cert_file = validate_container_ssl_options(
        os.getenv("P072_MIGRATION_SSL_MODE") or None,
        cert_path,
        mode_env_name="P072_MIGRATION_SSL_MODE",
        cert_env_name="P072_MIGRATION_SSL_ROOT_CERT_FILE",
    )
    connect_args: dict[str, str] = {}
    if ssl_mode is not None:
        connect_args["sslmode"] = ssl_mode
        if cert_file is not None:
            connect_args["sslrootcert"] = str(cert_file)
    return connect_args


def run_migrations_offline() -> None:
    url = _migration_url()
    context.configure(
        url=url.render_as_string(hide_password=False),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        render_as_batch=url.drivername.startswith("sqlite"),
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = _migration_url()
    connectable = create_engine(
        url,
        poolclass=NullPool,
        connect_args=_migration_connect_args(url),
    )
    if url.drivername.startswith("sqlite"):
        @event.listens_for(connectable, "connect")
        def enable_foreign_keys(connection, _record):
            cursor = connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
                render_as_batch=connection.dialect.name == "sqlite",
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
