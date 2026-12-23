import os
import secrets
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

# The module-level ASGI app uses only process-local in-memory SQLite in tests.
os.environ["P072_DATABASE_URL"] = "sqlite:///:memory:"

from permission_monitor.api.main import create_app
from permission_monitor.api.rate_limits import RateLimitUnavailable
from permission_monitor.api.settings import ApiSettings
from permission_monitor.identity.mfa import encrypt_secret, new_totp_secret, totp_at
from permission_monitor.identity.passwords import hash_password
from permission_monitor.storage.db import initialize_database, make_session_factory
from permission_monitor.storage.models import MfaCredential, Role, Session, User, UserRole

ROOT = Path(__file__).resolve().parents[3]
TEST_PASSWORD = secrets.token_urlsafe(24) + "!Aa1"
TEST_PASSWORD_HASH = hash_password(TEST_PASSWORD)


class MemoryRateLimitBackend:
    def __init__(self):
        self.available = True
        self.now = 0.0
        self._values = {}
        self._lock = threading.Lock()

    def consume(self, key, *, rule):
        if not self.available:
            raise RateLimitUnavailable()
        with self._lock:
            count, expires_at = self._values.get(key, (0, self.now))
            if expires_at <= self.now:
                count, expires_at = 0, self.now + rule.window_seconds
            count += 1
            self._values[key] = (count, expires_at)
            return count <= rule.limit, max(0.0, expires_at - self.now)

    def close(self):
        return None


@pytest.fixture
def rate_limit_backend():
    return MemoryRateLimitBackend()


@pytest.fixture
def api_credentials():
    return {role: {"email": f"test-{role}@gmail.com", "password": TEST_PASSWORD}
            for role in ("analyst", "approver", "admin")}


@pytest.fixture
def api_app(tmp_path, rate_limit_backend):
    results = tmp_path / "results"
    results.mkdir()
    shutil.copy2(ROOT / "results" / "phase5_security_results.json", results / "phase5_security_results.json")
    shutil.copy2(ROOT / "results" / "phase5_security_report.html", results / "phase5_security_report.html")
    settings = ApiSettings(
        project_root=ROOT,
        environment="development",
        database_url=f"sqlite:///{(tmp_path / 'api.sqlite3').as_posix()}",
        policy_path=ROOT / "backend" / "config" / "evaluation_policy.yaml",
        results_path=results,
        cors_origins=("http://127.0.0.1:5173", "http://localhost:5173"),
    )
    app = create_app(settings, rate_limit_backend=rate_limit_backend, enable_retention_job=False)
    initialize_database(app.state.engine)
    sessions = make_session_factory(app.state.engine)
    role_map = {
        "analyst": ("analyst", "evaluator", "auditor"),
        "approver": ("approver", "auditor"),
        "admin": ("admin", "analyst", "approver", "evaluator", "auditor"),
    }
    now = datetime.now(timezone.utc)
    totp_secrets = {}
    with sessions() as db:
        roles = {}
        for role_name in {name for names in role_map.values() for name in names}:
            role = db.scalar(select(Role).where(Role.name == role_name))
            if role is None:
                role = Role(id=str(uuid.uuid4()), name=role_name)
                db.add(role)
            roles[role_name] = role
        db.flush()
        for account, names in role_map.items():
            email = f"test-{account}@gmail.com"
            user = User(id=str(uuid.uuid4()), username=email, email=email,
                        password_hash=TEST_PASSWORD_HASH, active=True, account_status="active",
                        email_verified_at=now, admin_approved_at=now)
            db.add(user)
            for role_name in names:
                db.add(UserRole(user=user, role=roles[role_name]))
            if account == "admin":
                secret = new_totp_secret()
                totp_secrets[account] = secret
                db.add(MfaCredential(user_id=user.id,
                                     totp_secret_ciphertext=encrypt_secret(secret, app.state.mfa_encryption_key),
                                     encryption_key_id="test", created_at=now, enabled_at=now))
        db.commit()
    app.state.test_totp_secrets = totp_secrets
    return app


@pytest.fixture
def api_clients(api_app, api_credentials):
    clients = {}
    entered = []
    try:
        for role, credentials in api_credentials.items():
            client = TestClient(api_app)
            client.__enter__()
            entered.append(client)
            payload = dict(credentials)
            if role == "admin":
                secret = api_app.state.test_totp_secrets[role]
                counter = int(datetime.now(timezone.utc).timestamp()) // 30
                payload["totp_code"] = totp_at(secret, counter)
            response = client.post("/api/v1/auth/login", json=payload)
            assert response.status_code == 200, response.text
            client.headers.update({"X-CSRF-Token": client.cookies.get("p072_csrf")})
            clients[role] = client
        yield clients
    finally:
        for client in reversed(entered):
            client.__exit__(None, None, None)


@pytest.fixture
def api_client(api_clients):
    return api_clients["analyst"]


@pytest.fixture
def api_tokens(api_clients):
    return {role: client.cookies.get("p072_access") for role, client in api_clients.items()}


def csrf_headers(client):
    return {"X-CSRF-Token": client.cookies.get("p072_csrf", "")}


def auth(_value=None):
    # Compatibility helper for tests being migrated: cookie auth comes from the client jar.
    return {}
