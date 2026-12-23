"""Issue a one-time invitation for the first Admin; creates no user account."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND / "app"))

from permission_monitor.api.settings import ApiSettings  # noqa: E402
from permission_monitor.identity.service import issue_admin_invitation  # noqa: E402
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--email", required=True, help="Invited Gmail address")
    parser.add_argument("--operator", required=True, help="Operator identity for the audit event")
    args = parser.parse_args()
    settings = ApiSettings.from_environment()
    settings.validate()
    if settings.database_url == "sqlite:///:memory:" or ":memory:" in settings.database_url:
        parser.error("Admin invitations require a persistent disposable SQLite database")
    engine = make_engine(settings.database_url)
    try:
        initialize_database(engine)
        with make_session_factory(engine)() as db:
            token = issue_admin_invitation(db, email=args.email, issued_by_operator=args.operator)
        print("One-time Admin invitation (deliver securely; it is not stored in plaintext):")
        print(token)
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
