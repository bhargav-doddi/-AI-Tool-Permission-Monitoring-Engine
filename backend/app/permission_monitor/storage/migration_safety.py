"""Fail-closed target validation for local, disposable, and authorized container Alembic runs."""
from __future__ import annotations

import ipaddress
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import unquote

from sqlalchemy.engine import URL, make_url


BACKEND_ROOT = Path(__file__).resolve().parents[3]
PROTECTED_DATABASE = (BACKEND_ROOT / "data" / "project072.db").resolve()
PROJECT072_POSTGRES_DRIVER = "postgresql+psycopg2"
PROJECT072_POSTGRES_HOST = "127.0.0.1"
PROJECT072_POSTGRES_PORT = 55432
PROJECT072_POSTGRES_DATABASE = "project072"
PROJECT072_POSTGRES_USERNAME = "project072_app"
ALLOWED_CONTAINER_MIGRATION_USERS = frozenset({"project072_app", "project072_bootstrap"})
ALLOWED_CONTAINER_DB_SSL_MODES = frozenset({"require", "verify-ca", "verify-full"})
_CONTAINER_SERVICE_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
_INTERNAL_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.internal$"
)


def parse_bounded_port(raw_value: str | None, *, default: int, env_name: str) -> int:
    if raw_value is None or not raw_value.strip():
        return default
    try:
        parsed = int(raw_value.strip())
    except ValueError as exc:
        raise ValueError(f"{env_name} must be an integer") from exc
    if not 1 <= parsed <= 65535:
        raise ValueError(f"{env_name} must be between 1 and 65535")
    return parsed


def validate_private_container_db_host(host: str, *, env_name: str = "P072_DB_CONTAINER_HOST") -> str:
    candidate = host.strip().lower()
    if not candidate or len(candidate) > 253 or any(ch.isspace() for ch in candidate):
        raise ValueError(f"{env_name} is invalid")
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        if _CONTAINER_SERVICE_LABEL_RE.fullmatch(candidate) or _INTERNAL_DOMAIN_RE.fullmatch(candidate):
            if candidate == "localhost":
                raise ValueError(
                    "Container database host must name an isolated container service, not localhost"
                )
            return candidate
        raise ValueError("Container database host must be an isolated service hostname or .internal name")
    if (
        addr.is_global
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_link_local
        or addr.is_loopback
        or not addr.is_private
    ):
        raise ValueError("Container database IP address must be a private container network address")
    return str(addr)


def validate_container_ssl_options(
    ssl_mode: str | None,
    ssl_root_cert_file: Path | None,
    *,
    mode_env_name: str,
    cert_env_name: str,
) -> tuple[str | None, Path | None]:
    normalized_mode = ssl_mode.strip().lower() if ssl_mode else None
    if normalized_mode == "":
        normalized_mode = None
    if normalized_mode is not None and normalized_mode not in ALLOWED_CONTAINER_DB_SSL_MODES:
        raise ValueError(f"{mode_env_name} must be 'require', 'verify-ca', or 'verify-full'")
    if ssl_root_cert_file is not None:
        if normalized_mode not in {"verify-ca", "verify-full"}:
            raise ValueError(f"{cert_env_name} requires {mode_env_name}=verify-ca or verify-full")
        if (
            not ssl_root_cert_file.is_absolute()
            or not ssl_root_cert_file.is_file()
            or ssl_root_cert_file.stat().st_size == 0
        ):
            raise ValueError(f"{cert_env_name} must name a non-empty absolute file")
    if normalized_mode in {"verify-ca", "verify-full"} and ssl_root_cert_file is None:
        raise ValueError(f"{cert_env_name} is required when {mode_env_name} verifies certificates")
    return normalized_mode, ssl_root_cert_file


def _parse_truthy_flag(raw_value: str | bool | None) -> bool:
    if isinstance(raw_value, bool):
        return raw_value
    if raw_value is None:
        return False
    return raw_value.strip().lower() in {"1", "true", "yes"}


def validate_migration_target(
    database_url: str | None,
    target: str | None,
    *,
    working_directory: str | Path | None = None,
    temp_directory: str | Path | None = None,
    container_host: str | None = None,
    container_port: int | str | None = None,
    allow_container_production: bool | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
) -> URL:
    """Accept only explicit disposable, local, or authorized container targets.

    - ``disposable``: SQLite under the OS temp dir (or ``:memory:``), or loopback
      PostgreSQL on a non-5432 port whose DB name starts with ``p072_migration_tmp_``.
    - ``project072-local``: Exact approved local Project 072 PostgreSQL database.
    - ``container``: Private Docker/internal PostgreSQL endpoint matching explicit
      ``P072_MIGRATION_CONTAINER_HOST`` and ``P072_MIGRATION_CONTAINER_PORT``;
      targeting ``project072`` requires explicit authorization via
      ``P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION=true``.
    """
    if not database_url:
        raise ValueError("P072_MIGRATION_DATABASE_URL must be explicitly configured")

    try:
        url = make_url(database_url)
    except Exception as exc:
        raise ValueError("P072_MIGRATION_DATABASE_URL is invalid") from exc

    if target == "project072-local":
        exact_target = (
            url.drivername == PROJECT072_POSTGRES_DRIVER
            and url.host == PROJECT072_POSTGRES_HOST
            and url.port == PROJECT072_POSTGRES_PORT
            and url.database == PROJECT072_POSTGRES_DATABASE
            and url.username == PROJECT072_POSTGRES_USERNAME
            and not url.query
        )
        if exact_target:
            return url
        raise ValueError(
            "P072_MIGRATION_TARGET=project072-local requires the exact approved Project 072 PostgreSQL target"
        )

    if target == "container":
        if url.drivername == "sqlite" or url.get_backend_name() != "postgresql":
            raise ValueError("Container migrations support only PostgreSQL targets (SQLite is rejected)")
        if url.query:
            raise ValueError("Arbitrary PostgreSQL URL query parameters are not permitted")
        effective_host = container_host if container_host is not None else (os.getenv("P072_MIGRATION_CONTAINER_HOST") or None)
        if not effective_host or not effective_host.strip():
            raise ValueError("P072_MIGRATION_CONTAINER_HOST is required when P072_MIGRATION_TARGET=container")
        validated_host = validate_private_container_db_host(
            effective_host, env_name="P072_MIGRATION_CONTAINER_HOST"
        )
        if isinstance(container_port, int):
            if not 1 <= container_port <= 65535:
                raise ValueError("P072_MIGRATION_CONTAINER_PORT must be between 1 and 65535")
            effective_port = container_port
        else:
            raw_port = container_port if container_port is not None else os.getenv("P072_MIGRATION_CONTAINER_PORT")
            effective_port = parse_bounded_port(
                raw_port, default=5432, env_name="P072_MIGRATION_CONTAINER_PORT"
            )

        effective_ssl_mode = ssl_mode if ssl_mode is not None else (os.getenv("P072_MIGRATION_SSL_MODE") or None)
        effective_ssl_cert = ssl_root_cert_file
        if effective_ssl_cert is None and os.getenv("P072_MIGRATION_SSL_ROOT_CERT_FILE"):
            effective_ssl_cert = Path(os.environ["P072_MIGRATION_SSL_ROOT_CERT_FILE"]).resolve()
        validate_container_ssl_options(
            effective_ssl_mode,
            effective_ssl_cert,
            mode_env_name="P072_MIGRATION_SSL_MODE",
            cert_env_name="P072_MIGRATION_SSL_ROOT_CERT_FILE",
        )

        db_name = url.database or ""
        if (
            url.drivername != PROJECT072_POSTGRES_DRIVER
            or (url.host or "").strip().lower() != validated_host
            or url.port != effective_port
            or not url.password
        ):
            raise ValueError("Container migration target does not match configured PostgreSQL service endpoint")

        if db_name == PROJECT072_POSTGRES_DATABASE:
            if (url.username or "") not in ALLOWED_CONTAINER_MIGRATION_USERS:
                raise ValueError("Container PostgreSQL migration username is not authorized")
            authorized = (
                _parse_truthy_flag(allow_container_production)
                if allow_container_production is not None
                else _parse_truthy_flag(os.getenv("P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION"))
            )
            if not authorized:
                raise ValueError(
                    "Migrating container project072 database requires explicit P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION=true"
                )
            return url

        if db_name.startswith("p072_migration_tmp_") and bool(url.username):
            return url

        raise ValueError(
            "Container migration database name must be 'project072' (authorized) or 'p072_migration_tmp_*'"
        )

    if target != "disposable":
        raise ValueError(
            "Set P072_MIGRATION_TARGET=disposable, project072-local, or container"
        )

    if url.drivername.startswith("sqlite"):
        database = url.database
        if database in {None, "", ":memory:"}:
            return url

        raw_path = unquote(database)
        if raw_path.startswith("file:"):
            raw_path = raw_path[5:].split("?", 1)[0]
            if raw_path.startswith("//") and not raw_path.startswith("///"):
                raise ValueError("SQLite URI hosts are not permitted for migration rehearsals")
            raw_path = raw_path.lstrip("/") if raw_path.startswith("/C:") else raw_path

        path = Path(raw_path)
        if not path.is_absolute():
            path = Path(working_directory or Path.cwd()) / path
        resolved = path.resolve()
        if _same_file_or_path(resolved, PROTECTED_DATABASE):
            raise ValueError("Migration target is the protected project database")

        temp_root = Path(temp_directory or tempfile.gettempdir()).resolve()
        if not _is_within(resolved, temp_root):
            raise ValueError("Disposable SQLite migration targets must be under the OS temporary directory")
        return url

    if url.drivername.startswith("postgresql"):
        host = (url.host or "").lower()
        database = url.database or ""
        if host not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Disposable PostgreSQL migration targets must use loopback")
        if url.port in {None, 5432}:
            raise ValueError("Disposable PostgreSQL migration targets require an explicit non-default port")
        if not database.startswith("p072_migration_tmp_"):
            raise ValueError("Disposable PostgreSQL database name must start with p072_migration_tmp_")
        return url

    raise ValueError("Only SQLite and PostgreSQL disposable migration targets are supported")


def _same_file_or_path(candidate: Path, protected: Path) -> bool:
    if os.path.normcase(str(candidate)) == os.path.normcase(str(protected)):
        return True
    try:
        return candidate.exists() and protected.exists() and os.path.samefile(candidate, protected)
    except OSError:
        return False


def _is_within(candidate: Path, parent: Path) -> bool:
    return candidate == parent or parent in candidate.parents
