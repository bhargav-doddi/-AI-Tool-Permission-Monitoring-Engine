from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import threading
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import make_url

from permission_monitor.audit.chain import GENESIS, append_event, event_digest, verify_chain
from permission_monitor.audit.checkpoints import AuditCheckpointStore
from permission_monitor.audit.retention import run_audit_retention
from permission_monitor.redaction import canonical_json
from permission_monitor.storage.db import (
    initialize_database,
    make_engine,
    make_session_factory,
)
from permission_monitor.storage.migration_safety import validate_migration_target
from permission_monitor.storage.models import (
    AuditChainState,
    AuditEvent,
    AuditEventArchive,
    AuditRetentionRun,
)


BACKEND = Path(__file__).resolve().parents[2]


@contextmanager
def _migration_environment(database_url: str):
    names = ("P072_MIGRATION_DATABASE_URL", "P072_MIGRATION_TARGET")
    previous = {name: os.environ.get(name) for name in names}
    os.environ["P072_MIGRATION_DATABASE_URL"] = database_url
    os.environ["P072_MIGRATION_TARGET"] = "disposable"
    try:
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


@pytest.fixture(scope="module")
def postgres_engine():
    database_url = os.getenv("P072_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set P072_TEST_POSTGRES_URL to a dedicated disposable PostgreSQL database")
    expected_data_dir = os.getenv("P072_PG_EXPECTED_DATA_DIR")
    run_id = os.getenv("P072_PG_TEST_RUN_ID")
    if not expected_data_dir or not run_id:
        pytest.fail("The isolated PostgreSQL data directory and run ID must be explicitly configured")

    url = validate_migration_target(database_url, "disposable")
    if (
        url.host != "127.0.0.1"
        or url.port is None
        or url.port == 5432
        or url.database != f"p072_migration_tmp_{run_id}"
    ):
        pytest.fail("PostgreSQL audit integration requires the exact run-specific loopback target")

    engine = make_engine(database_url)
    try:
        with engine.connect() as connection:
            actual_data_dir = Path(connection.scalar(text("SHOW data_directory"))).resolve()
            actual_port = int(connection.scalar(text("SHOW port")))
            actual_address = connection.scalar(text("SELECT host(inet_server_addr())"))
            assert os.path.normcase(str(actual_data_dir)) == os.path.normcase(
                str(Path(expected_data_dir).resolve())
            )
            assert actual_port == url.port
            assert actual_address == "127.0.0.1"
            if inspect(engine).get_table_names():
                pytest.fail("The run-specific PostgreSQL audit database must initially be empty")

        config = Config(str(BACKEND / "alembic.ini"))
        config.set_main_option("script_location", str(BACKEND / "alembic"))
        with _migration_environment(database_url):
            command.upgrade(config, "head")
        initialize_database(engine)
        yield engine
    finally:
        engine.dispose()


def _checkpoint_store(tmp_path: Path) -> AuditCheckpointStore:
    directory = tmp_path / "signed-checkpoints"
    directory.mkdir()
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    raw_public_key = public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(raw_public_key).hexdigest()
    return AuditCheckpointStore(directory, private_key, {key_id: public_key})


@pytest.fixture
def postgres_audit(postgres_engine, tmp_path):
    store = _checkpoint_store(tmp_path)
    factory = make_session_factory(postgres_engine, info={"audit_checkpoint_store": store})
    with postgres_engine.begin() as connection:
        connection.execute(text(
            "TRUNCATE TABLE audit_retention_runs, audit_checkpoints, "
            "audit_event_archive, audit_events, auth_security_events"
        ))
        connection.execute(
            text("UPDATE audit_chain_state SET next_sequence = 1, head_hash = :genesis WHERE id = 1"),
            {"genesis": GENESIS},
        )
    return factory, store


def _append_event_at(db, *, sequence: int, occurred_at: datetime, previous_hash: str) -> AuditEvent:
    stamp = occurred_at.astimezone(timezone.utc)
    arguments = canonical_json({"synthetic_sequence": sequence})
    outcome = canonical_json({"accepted": True})
    body = {
        "sequence": sequence,
        "occurred_at": stamp.replace(tzinfo=None).isoformat(),
        "request_id": f"postgres-retention-{sequence}",
        "session_id": "postgres-audit-test",
        "tool_name": "synthetic_audit_test",
        "decision": "allow",
        "redacted_arguments": arguments,
        "redacted_outcome": outcome,
        "previous_hash": previous_hash,
    }
    item = AuditEvent(
        id=f"postgres-retention-{sequence}",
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
    state = db.get(AuditChainState, 1)
    assert state is not None
    db.add(item)
    state.next_sequence = sequence + 1
    state.head_hash = item.event_hash
    db.flush()
    return item


def test_postgres_verifies_legacy_naive_timestamp_events(postgres_audit):
    factory, store = postgres_audit
    stamp = datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)
    arguments = canonical_json({"legacy_event": True})
    outcome = canonical_json({"accepted": True})
    body = {
        "sequence": 1,
        "occurred_at": stamp.isoformat(),
        "request_id": "postgres-legacy-naive-time",
        "session_id": "postgres-audit-test",
        "tool_name": "synthetic_audit_test",
        "decision": "allow",
        "redacted_arguments": arguments,
        "redacted_outcome": outcome,
        "previous_hash": GENESIS,
    }
    with factory() as db:
        db.add(AuditEvent(
            id="postgres-legacy-naive-time",
            sequence=1,
            occurred_at=stamp,
            request_id=body["request_id"],
            session_id=body["session_id"],
            tool_name=body["tool_name"],
            decision=body["decision"],
            redacted_arguments=arguments,
            redacted_outcome=outcome,
            previous_hash=GENESIS,
            event_hash=event_digest(body),
        ))
        state = db.get(AuditChainState, 1)
        assert state is not None
        state.next_sequence = 2
        state.head_hash = event_digest(body)
        db.commit()
        assert verify_chain(db, store) == (True, "ok")


def test_postgres_concurrent_appends_signed_checkpoint_and_rollback_recovery(
    postgres_audit,
    monkeypatch,
):
    factory, store = postgres_audit
    worker_count = 16
    barrier = threading.Barrier(worker_count)

    def append_concurrently(index: int) -> tuple[int, str]:
        barrier.wait(timeout=20)
        with factory() as db:
            item = append_event(
                db,
                request_id=f"postgres-concurrent-{index}",
                session_id=f"postgres-concurrent-session-{index}",
                tool_name="synthetic_audit_test",
                decision="allow",
                arguments={"index": index},
                outcome={"accepted": True},
            )
            result = item.sequence, item.event_hash
            db.commit()
            return result

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        appended = list(executor.map(append_concurrently, range(worker_count)))

    assert sorted(sequence for sequence, _ in appended) == list(range(1, worker_count + 1))
    with factory() as db:
        events = db.scalars(select(AuditEvent).order_by(AuditEvent.sequence)).all()
        state = db.get(AuditChainState, 1)
        assert [event.sequence for event in events] == list(range(1, worker_count + 1))
        assert len({event.sequence for event in events}) == worker_count
        assert len({event.request_id for event in events}) == worker_count
        assert state is not None
        assert state.next_sequence == worker_count + 1
        assert state.head_hash == events[-1].event_hash
        assert verify_chain(db, store) == (True, "ok")

    checkpoint_event = events[worker_count // 2 - 1]
    checkpoint_written = threading.Event()
    release_checkpoint_commit = threading.Event()
    append_started = threading.Event()
    create_checkpoint = store.create_checkpoint

    def create_checkpoint_and_pause(db, *, sequence, head_hash, issued_at=None):
        record = create_checkpoint(
            db,
            sequence=sequence,
            head_hash=head_hash,
            issued_at=issued_at,
        )
        checkpoint_written.set()
        if not release_checkpoint_commit.wait(timeout=15):
            raise TimeoutError("Timed out waiting to commit the concurrent checkpoint")
        return record

    monkeypatch.setattr(store, "create_checkpoint", create_checkpoint_and_pause)

    def create_checkpoint_concurrently() -> int:
        with factory() as db:
            record = store.create_checkpoint(
                db,
                sequence=checkpoint_event.sequence,
                head_hash=checkpoint_event.event_hash,
            )
            db.commit()
            return record.sequence

    def append_during_checkpoint() -> int:
        append_started.set()
        with factory() as db:
            item = append_event(
                db,
                request_id="postgres-append-during-checkpoint",
                session_id="postgres-concurrent-session",
                tool_name="synthetic_audit_test",
                decision="allow",
                arguments={},
                outcome={"accepted": True},
            )
            db.commit()
            return item.sequence

    executor = ThreadPoolExecutor(max_workers=2)
    try:
        checkpoint_future = executor.submit(create_checkpoint_concurrently)
        assert checkpoint_written.wait(timeout=10)
        append_future = executor.submit(append_during_checkpoint)
        assert append_started.wait(timeout=10)
        time.sleep(0.2)
        assert not append_future.done(), "Append should wait for checkpoint transaction commit"
    finally:
        release_checkpoint_commit.set()
        executor.shutdown(wait=True)
    assert checkpoint_future.result() == worker_count // 2
    assert append_future.result() == worker_count + 1
    monkeypatch.setattr(store, "create_checkpoint", create_checkpoint)

    with factory() as db:
        assert [item.sequence for item in store.verify_mirror(db)] == [worker_count // 2]
        assert verify_chain(db, store) == (True, "ok")
        checkpoint_event = db.scalar(
            select(AuditEvent).where(AuditEvent.sequence == worker_count)
        )
        assert checkpoint_event is not None
        store.create_checkpoint(
            db,
            sequence=checkpoint_event.sequence,
            head_hash=checkpoint_event.event_hash,
        )
        db.rollback()

    with factory() as db:
        assert verify_chain(db, store) == (False, "checkpoint verification failed")
        recovered = store.reconcile_external_suffix(db)
        assert [record.sequence for record in recovered] == [
            worker_count // 2,
            worker_count,
        ]
        db.commit()

    with factory() as db:
        assert [item.sequence for item in store.verify_mirror(db)] == [
            worker_count // 2,
            worker_count,
        ]
        assert verify_chain(db, store) == (True, "ok")
        rolled_back = append_event(
            db,
            request_id="postgres-append-rollback",
            session_id="postgres-rollback-session",
            tool_name="synthetic_audit_test",
            decision="allow",
            arguments={},
            outcome={"accepted": False},
        )
        rolled_back_sequence = rolled_back.sequence
        rolled_back_previous_hash = rolled_back.previous_hash
        db.rollback()

    with factory() as db:
        committed = append_event(
            db,
            request_id="postgres-append-after-rollback",
            session_id="postgres-rollback-session",
            tool_name="synthetic_audit_test",
            decision="allow",
            arguments={},
            outcome={"accepted": True},
        )
        assert committed.sequence == rolled_back_sequence == worker_count + 2
        assert committed.previous_hash == rolled_back_previous_hash
        db.commit()
        assert verify_chain(db, store) == (True, "ok")
        sequences = db.scalars(select(AuditEvent.sequence).order_by(AuditEvent.sequence)).all()
        assert sequences == list(range(1, worker_count + 3))
        assert db.get(AuditChainState, 1).next_sequence == worker_count + 3


def test_postgres_retention_preserves_boundary_and_prunes_only_checkpointed_prefix(
    postgres_audit,
):
    factory, store = postgres_audit
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cutoff_90_days = now - timedelta(days=90)
    with factory() as db:
        first = _append_event_at(
            db,
            sequence=1,
            occurred_at=cutoff_90_days - timedelta(microseconds=1),
            previous_hash=GENESIS,
        )
        boundary = _append_event_at(
            db,
            sequence=2,
            occurred_at=cutoff_90_days,
            previous_hash=first.event_hash,
        )
        recent = _append_event_at(
            db,
            sequence=3,
            occurred_at=cutoff_90_days + timedelta(microseconds=1),
            previous_hash=boundary.event_hash,
        )
        db.commit()

    archived = run_audit_retention(factory, now=now, checkpoint_store=store)
    assert archived.archived_event_count == 1
    assert archived.deleted_archive_event_count == 0
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) == 1
        assert [item.sequence for item in db.scalars(
            select(AuditEvent).order_by(AuditEvent.sequence)
        ).all()] == [2, 3]
        assert verify_chain(db, store) == (True, "ok")
        db.execute(
            text("UPDATE audit_event_archive SET archived_at = :stamp WHERE sequence = 1"),
            {"stamp": now - timedelta(days=365)},
        )
        db.commit()

    boundary_retention = run_audit_retention(factory, now=now, checkpoint_store=store)
    assert boundary_retention.deleted_archive_event_count == 0
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) == 1
        db.execute(
            text("UPDATE audit_event_archive SET archived_at = :stamp WHERE sequence = 1"),
            {"stamp": now - timedelta(days=365, microseconds=1)},
        )
        db.commit()

    pruned = run_audit_retention(factory, now=now, checkpoint_store=store)
    assert pruned.deleted_archive_event_count == 1
    assert pruned.checkpoint_sequence == 1
    assert pruned.chain_valid is True
    with factory() as db:
        assert db.scalar(select(AuditEventArchive.sequence)) is None
        assert [item.sequence for item in db.scalars(
            select(AuditEvent).order_by(AuditEvent.sequence)
        ).all()] == [2, 3]
        checkpoints = store.verify_mirror(db)
        assert len(checkpoints) == 1
        assert checkpoints[0].sequence == 1
        assert checkpoints[0].head_hash == first.event_hash
        assert verify_chain(db, store) == (True, "ok")
        appended = append_event(
            db,
            request_id="postgres-after-checkpoint-retention",
            session_id="postgres-audit-test",
            tool_name="synthetic_audit_test",
            decision="allow",
            arguments={},
            outcome={"accepted": True},
        )
        db.commit()
        assert appended.sequence == 4
        assert appended.previous_hash == recent.event_hash
        assert verify_chain(db, store) == (True, "ok")
        run = db.get(AuditRetentionRun, pruned.run_id)
        assert run is not None
        assert run.deleted_archive_event_count == 1
        assert run.checkpoint_sequence == 1
        assert run.chain_valid is True


def test_postgres_concurrent_retention_and_checkpoint_locking(postgres_audit):
    factory, store = postgres_audit
    now = datetime.now(timezone.utc).replace(microsecond=0)
    old_stamp = now - timedelta(days=91)
    with factory() as db:
        prev = GENESIS
        for seq in range(1, 5):
            ev = _append_event_at(
                db,
                sequence=seq,
                occurred_at=old_stamp + timedelta(seconds=seq),
                previous_hash=prev,
            )
            prev = ev.event_hash
        db.commit()

    barrier = threading.Barrier(2)

    def run_once():
        barrier.wait(timeout=20)
        return run_audit_retention(factory, now=now, checkpoint_store=store)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _idx: run_once(), range(2)))

    assert all(item.status == "succeeded" for item in results)
    assert sum(item.archived_event_count for item in results) == 4
    with factory() as db:
        db.execute(
            text("UPDATE audit_event_archive SET archived_at = :stamp"),
            {"stamp": now - timedelta(days=366)},
        )
        db.commit()

    barrier2 = threading.Barrier(2)

    def prune_once():
        barrier2.wait(timeout=20)
        return run_audit_retention(factory, now=now, checkpoint_store=store)

    with ThreadPoolExecutor(max_workers=2) as pool:
        prune_results = list(pool.map(lambda _idx: prune_once(), range(2)))

    assert all(item.status == "succeeded" for item in prune_results)
    assert sum(item.deleted_archive_event_count for item in prune_results) == 4
    with factory() as db:
        assert verify_chain(db, store, chunk_size=2) == (True, "ok")
        checkpoints = store.verify_mirror(db)
        assert [c.sequence for c in checkpoints] == [4]

