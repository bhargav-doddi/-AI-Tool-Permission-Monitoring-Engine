"""Local Playwright-only API bootstrap with an allowlisted test mail recorder."""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path

from sqlalchemy.engine import make_url


def _required_path(name: str) -> Path:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Required E2E path is not configured: {name}")
    path = Path(value)
    if not path.is_absolute():
        raise RuntimeError(f"Required E2E path must be absolute: {name}")
    return path.resolve()


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(os.path.abspath(left)) == os.path.normcase(os.path.abspath(right))


database_path = _required_path("P072_E2E_DATABASE_PATH")
mailbox_path = _required_path("P072_E2E_MAILBOX_FILE")
bootstrap_path = _required_path("P072_E2E_BOOTSTRAP_FILE")
ownership_marker_path = _required_path("P072_E2E_OWNERSHIP_MARKER")
temp_root = Path(tempfile.gettempdir()).resolve()
run_id = os.environ.get("P072_PHASE2_RUN_ID", "")
if not re.fullmatch(r"\d{17}-\d+-[a-f0-9]{8}", run_id):
    raise RuntimeError("P072_PHASE2_RUN_ID is missing or invalid")
expected_temp_root = temp_root / f"project072-phase2-auth-{run_id}"
if not _same_path(database_path.parent, expected_temp_root):
    raise RuntimeError("Disposable database path does not match P072_PHASE2_RUN_ID")
project_root = _required_path("P072_E2E_PROJECT_ROOT")
evidence_path = _required_path("P072_E2E_EVIDENCE_DIR")
expected_evidence_path = project_root / "artifacts" / "phase2-real-auth-e2e" / f"run-{run_id}"
if not _same_path(evidence_path, expected_evidence_path):
    raise RuntimeError("Evidence path does not match P072_PHASE2_RUN_ID")
run_metadata_path = _required_path("P072_E2E_RUN_METADATA")
expected_run_metadata = expected_evidence_path / "run-metadata.json"
if not _same_path(run_metadata_path, expected_run_metadata):
    raise RuntimeError("Run metadata path does not match P072_PHASE2_RUN_ID")
run_metadata = json.loads(run_metadata_path.read_text(encoding="utf-8"))
if (run_metadata.get("runId") != run_id
        or not _same_path(Path(run_metadata.get("tempDirectory", "")), expected_temp_root)
        or not _same_path(Path(run_metadata.get("database", "")), database_path)):
    raise RuntimeError("Run metadata does not match the Phase 2 API paths")

for candidate in (database_path, mailbox_path, bootstrap_path, ownership_marker_path):
    try:
        candidate.relative_to(temp_root)
    except ValueError as exc:
        raise RuntimeError("E2E database and secret spool must remain under OS Temp") from exc

database_url = os.environ.get("P072_DATABASE_URL", "")
parsed_url = make_url(database_url)
if parsed_url.get_backend_name() != "sqlite" or not parsed_url.database:
    raise RuntimeError("Phase 2 E2E requires an explicit SQLite database")
url_path = Path(parsed_url.database).resolve()
if os.path.normcase(str(url_path)) != os.path.normcase(str(database_path)):
    raise RuntimeError("E2E SQLite URL does not match its declared disposable path")
expected_bootstrap_path = database_path.parent / "first-admin-invitation.json"
expected_mailbox_path = database_path.parent / "recorded-mail.json"
expected_marker_path = database_path.parent / ".phase2-run-owner"
if not _same_path(bootstrap_path, expected_bootstrap_path):
    raise RuntimeError("Admin invitation path does not match the disposable run directory")
if not _same_path(mailbox_path, expected_mailbox_path):
    raise RuntimeError("Email recorder path does not match the disposable run directory")
if not _same_path(ownership_marker_path, expected_marker_path):
    raise RuntimeError("Ownership marker path does not match the disposable run directory")
results_path = Path(os.environ.get("P072_RESULTS_DIR", "")).resolve()
if not _same_path(results_path, database_path.parent / "results"):
    raise RuntimeError("E2E results path does not match the disposable run directory")
try:
    results_path.relative_to(database_path.parent)
except ValueError as exc:
    raise RuntimeError("E2E result storage must remain under its disposable Temp directory") from exc
if database_path.exists():
    raise RuntimeError("Refusing to reuse an existing Phase 2 E2E database")
if mailbox_path.exists() or bootstrap_path.exists():
    raise RuntimeError("Refusing to overwrite existing Phase 2 E2E secret-spool files")
if database_path.parent.exists():
    raise RuntimeError("Refusing to reuse an existing Phase 2 E2E temporary directory")
if os.environ.get("P072_REDIS_URL"):
    raise RuntimeError("Phase 2 E2E must not connect to a Redis service")
database_path.parent.mkdir(parents=True, exist_ok=False)
with ownership_marker_path.open("x", encoding="utf-8") as marker_file:
    marker_file.write(run_id)
results_path.mkdir(parents=True, exist_ok=False)

admin_email = os.environ.get("P072_E2E_ADMIN_EMAIL", "")
analyst_email = os.environ.get("P072_E2E_ANALYST_EMAIL", "")
allowed_recipients = {admin_email, analyst_email}
if len(allowed_recipients) != 2 or any(not address.endswith("@gmail.com") for address in allowed_recipients):
    raise RuntimeError("Only two unique synthetic Gmail-shaped E2E identities are permitted")

# Import only after proving the API's explicit database target is a new Temp path.
from permission_monitor.api.main import app  # noqa: E402
from permission_monitor.api.rate_limits import RateLimitRule  # noqa: E402
from permission_monitor.identity.service import issue_admin_invitation  # noqa: E402
from permission_monitor.storage.db import initialize_database  # noqa: E402

settings = app.state.settings
if settings.auth_mode != "real-user" or settings.environment != "development":
    raise RuntimeError("Phase 2 E2E server requires development real-user authentication")
if any((settings.smtp_host, settings.smtp_username, settings.smtp_password, settings.smtp_from_email)):
    raise RuntimeError("SMTP must be disabled for Playwright E2E")


class IsolatedTestRateLimitBackend:
    """Process-local rate-limit double for this single-run, disposable E2E API."""

    def __init__(self):
        self._values = {}
        self._lock = threading.Lock()

    def consume(self, key: str, *, rule: RateLimitRule) -> tuple[bool, float]:
        now = time.monotonic()
        with self._lock:
            count, expires_at = self._values.get(key, (0, now))
            if expires_at <= now:
                count, expires_at = 0, now + rule.window_seconds
            count += 1
            self._values[key] = (count, expires_at)
            return count <= rule.limit, max(0.0, expires_at - now)

    def close(self) -> None:
        return None


app.state.rate_limit_backend = IsolatedTestRateLimitBackend()


class TestMailboxRecorder:
    """Write only token metadata to a private OS-Temp spool; never connect to SMTP."""

    def __init__(self, path: Path, allowed: set[str]):
        self.path = path
        self.allowed = allowed
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("[]\n", encoding="utf-8")

    def _record(self, kind: str, recipient: str, token: str) -> None:
        if recipient not in self.allowed:
            raise RuntimeError("Test email recorder rejected an unapproved synthetic recipient")
        items = json.loads(self.path.read_text(encoding="utf-8"))
        items.append({"kind": kind, "recipient": recipient, "token": token})
        temporary = self.path.with_suffix(".pending")
        temporary.write_text(json.dumps(items, separators=(",", ":")), encoding="utf-8")
        temporary.replace(self.path)

    def send_verification(self, recipient: str, token: str) -> None:
        self._record("verification", recipient, token)

    def send_password_reset(self, recipient: str, token: str) -> None:
        self._record("password_reset", recipient, token)


initialize_database(app.state.engine)
with app.state.session_factory() as db:
    invitation = issue_admin_invitation(
        db,
        email=admin_email,
        issued_by_operator="phase2-playwright-operator",
    )
if not isinstance(invitation, str) or not 32 <= len(invitation) <= 256:
    raise RuntimeError("Admin invitation creation returned an invalid token")
with bootstrap_path.open("x", encoding="utf-8") as invitation_file:
    json.dump({"invitation": invitation}, invitation_file)
    invitation_file.flush()
    os.fsync(invitation_file.fileno())
print("PHASE2_E2E_BOOTSTRAP_READY", flush=True)
app.state.email_sender = TestMailboxRecorder(mailbox_path, allowed_recipients)

import uvicorn  # noqa: E402

uvicorn.run(app, host="127.0.0.1", port=8018, log_level="info", access_log=False)
