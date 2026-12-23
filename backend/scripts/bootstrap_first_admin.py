"""Promote an existing verified user to the first Admin."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import getpass
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from sqlalchemy.engine import make_url

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND / "app"))

from permission_monitor.api.settings import ApiSettings  # noqa: E402
from permission_monitor.identity.service import (  # noqa: E402
    bootstrap_existing_admin,
    register_admin_enrollment_token,
)
from permission_monitor.identity.tokens import (  # noqa: E402
    ADMIN_ENROLLMENT_TTL_SECONDS,
    issue_admin_enrollment_token,
)
from permission_monitor.storage.db import make_engine, make_session_factory  # noqa: E402


def _existing_sqlite_path(database_url: str) -> Path:
    url = make_url(database_url)
    if url.drivername != "sqlite":
        raise ValueError("The bootstrap command requires an existing SQLite database")
    database = url.database
    if not database or database == ":memory:":
        raise ValueError("The bootstrap command requires an existing persistent SQLite database")
    path = Path(database)
    if os.name == "nt" and len(database) > 3 and database[0] == "/" and database[2:3] == ":":
        path = Path(database[1:])
    if not path.is_absolute():
        raise ValueError("The SQLite database path must be absolute")
    resolved = path.resolve(strict=False)
    if not resolved.is_file():
        raise ValueError("The configured SQLite database does not exist")
    return resolved


def _validate_existing_database_target(database_url: str) -> None:
    url = make_url(database_url)
    if url.drivername == "sqlite":
        _existing_sqlite_path(database_url)
        return
    if url.drivername == "postgresql+psycopg2":
        exact_target = (
            url.host == "127.0.0.1"
            and url.port == 55432
            and url.database == "project072"
            and url.username == "project072_app"
            and not url.query
        )
        if exact_target:
            return
    raise ValueError("The bootstrap command requires the approved existing database target")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--email", required=True, help="Existing normalized Gmail address")
    parser.add_argument("--operator", required=True, help="Operator identity for the audit event")
    args = parser.parse_args()

    settings = ApiSettings.from_environment()
    settings.validate()
    _validate_existing_database_target(settings.database_url or "")
    if settings.jwt_private_key_file is None:
        parser.error("P072_JWT_PRIVATE_KEY_FILE and P072_JWT_PUBLIC_KEY_FILE must be configured")

    secret_file = os.environ.get("P072_FIRST_ADMIN_BOOTSTRAP_SECRET_FILE")
    if secret_file:
        secret = Path(secret_file).read_text(encoding="utf-8").strip()
        if not secret:
            parser.error("Bootstrap secret file is empty")
    else:
        secret = getpass.getpass("First Admin bootstrap secret: ")
    private_key = load_pem_private_key(settings.jwt_private_key_file.read_bytes(), password=None)
    engine = make_engine(settings.database_url or "")
    try:
        with make_session_factory(engine)() as db:
            user = bootstrap_existing_admin(
                db,
                email=args.email,
                secret=secret,
                issued_by_operator=args.operator,
            )
            now = datetime.now(timezone.utc)
            jti = secrets.token_urlsafe(24)
            register_admin_enrollment_token(
                db,
                user_id=user.id,
                jti=jti,
                issued_by_operator=args.operator,
                expires_at=now + timedelta(seconds=ADMIN_ENROLLMENT_TTL_SECONDS),
            )
        enrollment_token = issue_admin_enrollment_token(
            settings=settings,
            private_key=private_key,
            user_id=user.id,
            jti=jti,
            issued_at=now,
        )
        print("First Admin bootstrap completed. Admin MFA enrollment is required.")
        print("Admin MFA enrollment token (deliver securely):")
        print(enrollment_token)
        return 0
    except (ValueError, OSError) as exc:
        parser.exit(status=1, message=f"Bootstrap failed: {exc}\n")
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
