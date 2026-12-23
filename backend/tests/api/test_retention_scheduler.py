from datetime import datetime, timezone
from threading import Event

from fastapi.testclient import TestClient

from permission_monitor.api.main import create_app
from permission_monitor.api.settings import ApiSettings
from permission_monitor.audit.retention import AuditRetentionResult


class NoopRateLimitBackend:
    def consume(self, _key, *, rule):
        return True, float(rule.window_seconds)

    def close(self):
        return None


def test_api_lifespan_runs_automatic_retention_job(monkeypatch, tmp_path):
    executed = Event()

    def fake_retention(session_factory, **_kwargs):
        del session_factory
        executed.set()
        return AuditRetentionResult(
            run_id="synthetic-run",
            status="succeeded",
            cutoff_at=datetime.now(timezone.utc),
            archived_event_count=0,
            deleted_auth_event_count=0,
            chain_valid=True,
        )

    monkeypatch.setattr("permission_monitor.api.main.run_audit_retention", fake_retention)
    settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'retention-scheduler.sqlite3').as_posix()}")
    app = create_app(settings, rate_limit_backend=NoopRateLimitBackend())

    with TestClient(app):
        assert app.state.audit_retention_task is not None
        assert executed.wait(timeout=2)
