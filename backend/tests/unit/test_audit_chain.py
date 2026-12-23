from concurrent.futures import ThreadPoolExecutor
import threading

import pytest
from sqlalchemy import update
from permission_monitor.audit.chain import AuditChainStateError, append_event, verify_chain
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import AuditEvent


def make_db():
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    return make_session_factory(engine)()


def test_audit_event_redaction_and_hash_chain():
    db = make_db()
    append_event(db, request_id="req1", session_id="ses1", tool_name="send_email",
                 decision="allow", arguments={"recipient": "person@example.test"}, outcome={"sent": False})
    db.commit()
    event = db.query(AuditEvent).one()
    assert "person@example.test" not in event.redacted_arguments
    assert verify_chain(db) == (True, "ok")


def test_audit_redacts_sensitive_free_text_arguments_and_results():
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    event = append_event(
        db,
        request_id="req-sensitive-text",
        session_id="session-sensitive-text",
        tool_name="send_email",
        decision="allow",
        arguments={"body": "password=hunter2", "subject": "Synthetic"},
        outcome={"content": "Private retrieved content", "status": "complete"},
    )
    db.commit()
    assert "hunter2" not in event.redacted_arguments
    assert "Private retrieved content" not in event.redacted_outcome
    assert '"body":"[REDACTED]"' in event.redacted_arguments
    assert '"content":"[REDACTED]"' in event.redacted_outcome
    assert verify_chain(db) == (True, "ok")


def test_audit_tampering_is_detected():
    db = make_db()
    append_event(db, request_id="req1", session_id="ses1", tool_name="query_db",
                 decision="allow", arguments={"table": "assets"}, outcome={"rows": []})
    db.commit()
    db.execute(update(AuditEvent).values(redacted_outcome='{"rows":["tampered"]}'))
    db.commit()
    valid, reason = verify_chain(db)
    assert valid is False
    assert "hash mismatch" in reason


def test_concurrent_audit_writes_allocate_a_contiguous_chain(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'concurrent-audit.sqlite3').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)
    workers = 12
    barrier = threading.Barrier(workers)

    def append(index):
        barrier.wait()
        with factory() as db:
            item = append_event(
                db,
                request_id=f"request-{index}",
                session_id=f"session-{index}",
                tool_name="query_db",
                decision="allow",
                arguments={"index": index},
                outcome={"rows": []},
            )
            sequence = item.sequence
            db.commit()
            return sequence

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            sequences = list(pool.map(append, range(workers)))
        assert sorted(sequences) == list(range(1, workers + 1))
        with factory() as db:
            assert verify_chain(db) == (True, "ok")
    finally:
        engine.dispose()


def test_rolled_back_audit_append_does_not_consume_sequence_or_head():
    factory = make_db()
    try:
        discarded = append_event(
            factory, request_id="rolled-back", session_id="session-1",
            tool_name="query_db", decision="allow", arguments={}, outcome={})
        factory.rollback()
        committed = append_event(
            factory, request_id="committed", session_id="session-1",
            tool_name="query_db", decision="allow", arguments={}, outcome={})
        factory.commit()

        assert discarded.sequence == committed.sequence == 1
        assert verify_chain(factory) == (True, "ok")
    finally:
        factory.close()


def test_append_refuses_a_tampered_persisted_chain_head():
    db = make_db()
    try:
        append_event(
            db, request_id="req1", session_id="ses1", tool_name="query_db",
            decision="allow", arguments={}, outcome={})
        db.commit()
        db.execute(update(AuditEvent).values(event_hash="f" * 64))
        db.commit()

        with pytest.raises(AuditChainStateError, match="does not match"):
            append_event(
                db, request_id="req2", session_id="ses2", tool_name="query_db",
                decision="allow", arguments={}, outcome={})
        db.rollback()
        assert verify_chain(db)[0] is False
    finally:
        db.close()


def test_chunked_verify_chain_across_many_events_and_mixed_archive_live(tmp_path):
    from datetime import datetime, timezone
    from sqlalchemy import event, text
    from permission_monitor.storage.models import AuditChainState, AuditEventArchive

    engine = make_engine(f"sqlite:///{(tmp_path / 'chunked-chain.sqlite3').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)
    try:
        with factory() as db:
            for index in range(1, 56):
                append_event(
                    db,
                    request_id=f"chunk-req-{index}",
                    session_id="chunk-session",
                    tool_name="query_db",
                    decision="allow",
                    arguments={"idx": index},
                    outcome={"ok": True},
                )
            # Move prefix 1..20 into AuditEventArchive to test chunked merge across both tables.
            old_rows = db.query(AuditEvent).filter(AuditEvent.sequence <= 20).order_by(AuditEvent.sequence).all()
            now = datetime.now(timezone.utc)
            for row in old_rows:
                db.add(AuditEventArchive(
                    id=row.id,
                    sequence=row.sequence,
                    occurred_at=row.occurred_at,
                    request_id=row.request_id,
                    session_id=row.session_id,
                    tool_name=row.tool_name,
                    decision=row.decision,
                    redacted_arguments=row.redacted_arguments,
                    redacted_outcome=row.redacted_outcome,
                    previous_hash=row.previous_hash,
                    event_hash=row.event_hash,
                    archived_at=now,
                ))
            db.execute(text("DELETE FROM audit_events WHERE sequence <= 20"))
            db.commit()

        queries = []

        @event.listens_for(engine, "before_cursor_execute")
        def _record(_conn, _cursor, statement, _params, _ctx, _many):
            queries.append(statement)

        with factory() as db:
            assert verify_chain(db, chunk_size=7) == (True, "ok")
        assert sum("LIMIT" in q.upper() for q in queries) >= 6
        assert db.get(AuditChainState, 1).next_sequence == 56
    finally:
        engine.dispose()


def test_chunked_verify_chain_detects_tamper_at_boundary_gap_and_reorder(tmp_path):
    from sqlalchemy import text

    engine = make_engine(f"sqlite:///{(tmp_path / 'tamper-boundaries.sqlite3').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)
    try:
        with factory() as db:
            for index in range(1, 25):
                append_event(
                    db,
                    request_id=f"bound-req-{index}",
                    session_id="bound-session",
                    tool_name="query_db",
                    decision="allow",
                    arguments={"idx": index},
                    outcome={"rows": []},
                )
            db.commit()

        # Tamper right on a chunk boundary (seq 10 with chunk_size=5).
        with factory() as db:
            db.execute(
                update(AuditEvent)
                .where(AuditEvent.sequence == 10)
                .values(redacted_outcome='{"rows":["tampered"]}')
            )
            db.commit()
            valid, reason = verify_chain(db, chunk_size=5)
            assert valid is False and reason == "event hash mismatch at 10"

        # Sequence gap detection across chunks.
        with factory() as db:
            db.execute(text("DELETE FROM audit_events WHERE sequence = 12"))
            db.commit()
            valid, reason = verify_chain(db, chunk_size=5)
            assert valid is False
            assert ("event hash mismatch at 10" in reason) or ("sequence gap" in reason)

        # Reorder/gap on a fresh clean chain without prior hash tamper.
        engine2 = make_engine(f"sqlite:///{(tmp_path / 'gap-only.sqlite3').as_posix()}")
        initialize_database(engine2)
        factory2 = make_session_factory(engine2)
        try:
            with factory2() as db:
                for index in range(1, 16):
                    append_event(
                        db,
                        request_id=f"gap-req-{index}",
                        session_id="gap-session",
                        tool_name="query_db",
                        decision="allow",
                        arguments={"idx": index},
                        outcome={"rows": []},
                    )
                db.commit()
                db.execute(text("DELETE FROM audit_events WHERE sequence = 8"))
                db.commit()
                valid, reason = verify_chain(db, chunk_size=4)
                assert valid is False and reason == "sequence gap at 9"

            # Reordered rows (swap sequence numbers of 3 and 4).
            with factory2() as db:
                db.execute(text("UPDATE audit_events SET sequence = 99 WHERE sequence = 3"))
                db.execute(text("UPDATE audit_events SET sequence = 3 WHERE sequence = 4"))
                db.execute(text("UPDATE audit_events SET sequence = 4 WHERE sequence = 99"))
                db.commit()
                valid, _reason = verify_chain(db, chunk_size=4)
                assert valid is False
        finally:
            engine2.dispose()
    finally:
        engine.dispose()


