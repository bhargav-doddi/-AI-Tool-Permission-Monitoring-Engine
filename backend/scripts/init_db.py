"""Initialize a disposable local SQLite database for development/testing."""
import os
from pathlib import Path
import sys

backend_root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(backend_root / "app"))

from permission_monitor.storage.db import Base, initialize_database, make_engine
from permission_monitor.storage.migration_safety import validate_migration_target

database_url = os.getenv("P072_INIT_DATABASE_URL")
url = validate_migration_target(
    database_url,
    os.getenv("P072_MIGRATION_TARGET"),
    working_directory=Path.cwd(),
)
if not url.drivername.startswith("sqlite"):
    raise SystemExit("init_db.py supports disposable SQLite targets only")
engine = make_engine(url.render_as_string(hide_password=False))
initialize_database(engine)
print(f"Initialized disposable SQLite database: {url.database or ':memory:'}")
print("Tables:", ", ".join(sorted(Base.metadata.tables)))

