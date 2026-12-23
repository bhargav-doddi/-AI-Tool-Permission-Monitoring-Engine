from datetime import datetime, timedelta, timezone
import uuid

from sqlalchemy import select, update
import pytest

from permission_monitor.audit.chain import GENESIS, append_event, event_digest, verify_chain
from permission_monitor.audit.retention import run_audit_retention
from permission_monitor.redaction import canonical_json
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import (
    AuditChainState,
    AuditEvent,
    AuditEventArchive,
    AuditRetentionRun,
    AuthSecurityEvent,
)


def _database(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'audit-retention.sqlite3').as_posix()}")
    initialize_database(engine)
    return engine, make_session_factory(engine)


def _append_at(db, sequence: int, occurred_at: datetime, previous_hash: str) -> AuditEvent:
    stamp = occurred_at.astimezone(timezone.utc).replace(tzinfo=None)
    arguments = canonical_json({"synthetic": sequence})
    outcome = canonical_json({"accepted": True})
    body = {
        "sequence": sequence,
        "occurred_at": stamp.isoformat(),
        "request_id": f"request-{sequence}",
        "session_id": f"session-{sequence}",
        "tool_name": "synthetic_test",
        "decision": "allow",
        "redacted_arguments": arguments,
        "redacted_outcome": outcome,
        "previous_hash": previous_hash,
    }
    item = AuditEvent(
        id=str(uuid.uuid4()),
        sequence=sequence,
        occurred_at=stamp,
        request_id=body["request_id"],
        session_id=body["session_id"],
        tool_name=body["tool_name"],
        decision=body["decision"],
        redacted_arguments=arguments,
        redacted_outcome=outcome,
        previous_hash=previous_hash,
        event_hash=event_digest(body),
    )
    db.add(item)
    db.flush()
    state = db.get(AuditChainState, 1)
    assert state is not None
    state.next_sequence = sequence + 1
    state.head_hash = item.event_hash
    return item


def test_retention_archives_old_chain_and_deletes_only_expired_auth_events(tmp_path):
    engine, session_factory = _database(tmp_path)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    cutoff = now - timedelta(days=90)
    old_time = (cutoff - timedelta(microseconds=1)).astimezone(
        timezone(timedelta(hours=5)))
    with session_factory() as db:
        old = _append_at(db, 1, old_time, GENESIS)
        boundary = _append_at(db, 2, cutoff, old.event_hash)
        recent = _append_at(db, 3, cutoff + timedelta(microseconds=1), boundary.event_hash)
        db.add_all([
            AuthSecurityEvent(
                id="auth-old", event_type="test", occurred_at=cutoff - timedelta(seconds=1),
                outcome="success", metadata_redacted="{}"),
            AuthSecurityEvent(
                id="auth-boundary", event_type="test", occurred_at=cutoff,
                outcome="success", metadata_redacted="{}"),
            AuthSecurityEvent(
                id="auth-recent", event_type="test", occurred_at=cutoff + timedelta(seconds=1),
                outcome="success", metadata_redacted="{}"),
        ])
        db.commit()
        previous_last_hash = recent.event_hash

    result = run_audit_retention(session_factory, now=now)
    repeated = run_audit_retention(session_factory, now=now)

    assert result.status == "succeeded"
    assert result.archived_event_count == 1
    assert result.deleted_auth_event_count == 1
    assert result.chain_valid is True
    assert repeated.status == "succeeded"
    assert repeated.archived_event_count == 0
    assert repeated.deleted_auth_event_count == 0
    with session_factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) == 1
        assert [row.sequence for row in db.scalars(
            select(AuditEvent).order_by(AuditEvent.sequence)).all()] == [2, 3]
        assert db.get(AuthSecurityEvent, "auth-old") is None
        assert db.get(AuthSecurityEvent, "auth-boundary") is not None
        assert db.get(AuthSecurityEvent, "auth-recent") is not None
        assert verify_chain(db) == (True, "ok")
        appended = append_event(
            db, request_id="request-after-archive", session_id="session-after-archive",
            tool_name="synthetic_test", decision="allow", arguments={}, outcome={})
        db.commit()
        assert appended.sequence == 4
        assert appended.previous_hash == previous_last_hash
        assert verify_chain(db) == (True, "ok")
        run = db.get(AuditRetentionRun, result.run_id)
        assert run.status == "succeeded"
        assert run.archived_event_count == 1
        assert run.deleted_auth_event_count == 1
    engine.dispose()


def test_empty_and_repeated_retention_runs_are_idempotent(tmp_path):
    engine, session_factory = _database(tmp_path)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)

    first = run_audit_retention(session_factory, now=now)
    second = run_audit_retention(session_factory, now=now + timedelta(seconds=1))

    assert (first.archived_event_count, first.deleted_auth_event_count) == (0, 0)
    assert (second.archived_event_count, second.deleted_auth_event_count) == (0, 0)
    with session_factory() as db:
        runs = db.scalars(select(AuditRetentionRun).order_by(AuditRetentionRun.started_at)).all()
        assert [run.status for run in runs] == ["succeeded", "succeeded"]
        assert verify_chain(db) == (True, "ok")
        with pytest.raises(ValueError, match="immutable"):
            db.delete(runs[0])
            db.commit()
        db.rollback()
        assert db.get(AuditRetentionRun, first.run_id) is not None
    engine.dispose()


def test_invalid_chain_prevents_retention_deletion(tmp_path):
    engine, session_factory = _database(tmp_path)
    now = datetime(2026, 3, 31, 12, 0, tzinfo=timezone.utc)
    cutoff = now - timedelta(days=90)
    with session_factory() as db:
        item = _append_at(db, 1, cutoff - timedelta(seconds=1), GENESIS)
        db.execute(
            update(AuditEvent)
            .where(AuditEvent.id == item.id)
            .values(event_hash="f" * 64)
        )
        db.expire(item)
        db.add(AuthSecurityEvent(
            id="auth-old", event_type="test", occurred_at=cutoff - timedelta(seconds=1),
            outcome="success", metadata_redacted="{}"))
        db.commit()

    result = run_audit_retention(session_factory, now=now)

    assert result.status == "failed"
    assert result.archived_event_count == 0
    with session_factory() as db:
        assert db.scalar(select(AuditEvent.id)) is not None
        assert db.scalar(select(AuditEventArchive.id)) is None
        assert db.get(AuthSecurityEvent, "auth-old") is not None
        run = db.get(AuditRetentionRun, result.run_id)
        assert run.status == "failed"
        assert run.error_code == "chain_invalid"
        assert verify_chain(db)[0] is False
    engine.dispose()
