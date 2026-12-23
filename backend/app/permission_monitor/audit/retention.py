"""Controlled 90-day audit retention with immutable chain archival."""
from __future__ import annotations

import logging
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DBSession

from ..storage.models import (
    AuditChainState,
    AuditEvent,
    AuditEventArchive,
    AuditRetentionRun,
    AuthSecurityEvent,
)
from .chain import verify_chain
from .checkpoints import AuditCheckpointError, AuditCheckpointStore

logger = logging.getLogger("permission_monitor.audit.retention")

AUDIT_RETENTION_DAYS = 90
AUDIT_ARCHIVE_RETENTION_DAYS = 365
AUDIT_RETENTION_INTERVAL_SECONDS = 24 * 60 * 60
_RETENTION_BATCH_SIZE = 500
_SQLITE_RETENTION_LOCKS: dict[str, threading.Lock] = {}
_SQLITE_RETENTION_LOCKS_GUARD = threading.Lock()


class AuditRetentionIntegrityError(RuntimeError):
    """Archival would not preserve a verifiable audit chain."""


@dataclass(frozen=True)
class AuditRetentionResult:
    run_id: str
    status: str
    cutoff_at: datetime
    archived_event_count: int
    deleted_auth_event_count: int
    chain_valid: bool
    deleted_archive_event_count: int = 0
    checkpoint_sequence: int | None = None
    archive_pruning_skipped: bool = False


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


@contextmanager
def _sqlite_retention_guard(db: DBSession):
    bind = db.get_bind()
    if bind.dialect.name != "sqlite":
        yield
        return
    url_text = str(bind.url)
    key = f"memory:{id(bind)}" if ":memory:" in url_text else url_text
    with _SQLITE_RETENTION_LOCKS_GUARD:
        lock = _SQLITE_RETENTION_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _SQLITE_RETENTION_LOCKS[key] = lock
    with lock:
        yield


def _lock_chain_state(db: DBSession) -> None:
    statement = select(AuditChainState.id).where(AuditChainState.id == 1)
    if db.get_bind().dialect.name != "sqlite":
        statement = statement.with_for_update()
    db.execute(statement).scalar_one_or_none()


def _archive_expired_audit_events(
    db: DBSession, *, cutoff: datetime, archived_at: datetime, batch_size: int = _RETENTION_BATCH_SIZE
) -> int:
    archived_count = 0
    while True:
        expired = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.occurred_at < cutoff)
            .order_by(AuditEvent.sequence.asc(), AuditEvent.id.asc())
            .limit(batch_size)
        ).all()
        if not expired:
            break
        batch_ids = [item.id for item in expired]
        for item in expired:
            db.add(AuditEventArchive(
                id=item.id,
                sequence=item.sequence,
                occurred_at=item.occurred_at,
                request_id=item.request_id,
                session_id=item.session_id,
                tool_name=item.tool_name,
                decision=item.decision,
                redacted_arguments=item.redacted_arguments,
                redacted_outcome=item.redacted_outcome,
                previous_hash=item.previous_hash,
                event_hash=item.event_hash,
                archived_at=archived_at,
            ))
        db.flush()
        # Controlled retention move: archive first, then delete the moved batch atomically.
        deleted = db.execute(
            delete(AuditEvent)
            .where(AuditEvent.id.in_(batch_ids))
            .execution_options(synchronize_session=False)
        )
        if deleted.rowcount != len(batch_ids):
            raise AuditRetentionIntegrityError("Expired audit rows changed during archival")
        archived_count += len(batch_ids)
        if len(batch_ids) < batch_size:
            break
    return archived_count


def _delete_expired_auth_events(
    db: DBSession, *, cutoff: datetime, batch_size: int = _RETENTION_BATCH_SIZE
) -> int:
    deleted_count = 0
    while True:
        expired_ids = db.scalars(
            select(AuthSecurityEvent.id)
            .where(AuthSecurityEvent.occurred_at < cutoff)
            .order_by(AuthSecurityEvent.id.asc())
            .limit(batch_size)
        ).all()
        if not expired_ids:
            break
        deleted_auth = db.execute(
            delete(AuthSecurityEvent)
            .where(AuthSecurityEvent.id.in_(expired_ids))
            .execution_options(synchronize_session=False)
        )
        if deleted_auth.rowcount != len(expired_ids):
            raise AuditRetentionIntegrityError("Expired auth-event rows changed during cleanup")
        deleted_count += len(expired_ids)
        if len(expired_ids) < batch_size:
            break
    return deleted_count


def _find_eligible_archive_prefix(
    db: DBSession, *, archive_cutoff: datetime, batch_size: int = _RETENTION_BATCH_SIZE
) -> list[tuple[int, str]]:
    min_live_sequence = db.scalar(select(func.min(AuditEvent.sequence)))
    prefix: list[tuple[int, str]] = []
    expected_sequence: int | None = None
    cursor: tuple[int, str] | None = None

    while True:
        statement = (
            select(
                AuditEventArchive.id,
                AuditEventArchive.sequence,
                AuditEventArchive.event_hash,
                AuditEventArchive.archived_at,
            )
            .order_by(AuditEventArchive.sequence.asc(), AuditEventArchive.id.asc())
            .limit(batch_size)
        )
        if cursor is not None:
            last_seq, last_id = cursor
            statement = statement.where(
                or_(
                    AuditEventArchive.sequence > last_seq,
                    and_(AuditEventArchive.sequence == last_seq, AuditEventArchive.id > last_id),
                )
            )
        batch = db.execute(statement).all()
        if not batch:
            break
        for row in batch:
            if expected_sequence is None:
                if min_live_sequence is not None and min_live_sequence <= row.sequence:
                    return []
                expected_sequence = row.sequence
            if (
                row.sequence != expected_sequence
                or _utc(row.archived_at) >= archive_cutoff
                or (min_live_sequence is not None and row.sequence >= min_live_sequence)
            ):
                return prefix
            prefix.append((row.sequence, row.event_hash))
            expected_sequence += 1
        cursor = (batch[-1].sequence, batch[-1].id)
        if len(batch) < batch_size:
            break
    return prefix


def _record_failure(session_factory: Callable[[], DBSession], run_id: str, error_code: str) -> None:
    try:
        with session_factory() as db:
            with db.begin():
                run = db.get(AuditRetentionRun, run_id)
                if run is not None:
                    run.status = "failed"
                    run.completed_at = datetime.now(timezone.utc)
                    run.chain_valid = False if error_code == "integrity_failure" else None
                    run.error_code = error_code
    except SQLAlchemyError as exc:
        logger.error("Could not persist failed retention run %s (%s)", run_id, type(exc).__name__)


def run_audit_retention(
    session_factory: Callable[[], DBSession],
    *,
    now: datetime | None = None,
    checkpoint_store: AuditCheckpointStore | None = None,
    archive_retention_days: int = AUDIT_ARCHIVE_RETENTION_DAYS,
) -> AuditRetentionResult:
    """Archive 90-day records; prune only a signed, expired contiguous archive prefix."""
    if not 1 <= archive_retention_days <= 3650:
        raise ValueError("archive_retention_days must be between 1 and 3650")
    started_at = _utc(now or datetime.now(timezone.utc))
    cutoff = started_at - timedelta(days=AUDIT_RETENTION_DAYS)
    archive_cutoff = started_at - timedelta(days=archive_retention_days)
    run_id = str(uuid.uuid4())
    with session_factory() as db:
        db.add(AuditRetentionRun(
            id=run_id,
            started_at=started_at,
            cutoff_at=cutoff,
            status="running",
            archived_event_count=0,
            deleted_auth_event_count=0,
            deleted_archive_event_count=0,
        ))
        db.commit()

    try:
        with session_factory() as db:
            with _sqlite_retention_guard(db):
                with db.begin():
                    _lock_chain_state(db)
                    run = db.get(AuditRetentionRun, run_id)
                    if run is None:
                        raise AuditRetentionIntegrityError("Retention run record disappeared")
                    if checkpoint_store is not None:
                        checkpoint_store.reconcile_external_suffix(db)
                    chain_valid, _reason = verify_chain(db, checkpoint_store)
                    if not chain_valid:
                        run.status = "failed"
                        run.completed_at = datetime.now(timezone.utc)
                        run.chain_valid = False
                        run.error_code = "chain_invalid"
                        return AuditRetentionResult(
                            run_id, run.status, cutoff, 0, 0, False)

                    archived_count = _archive_expired_audit_events(
                        db, cutoff=cutoff, archived_at=started_at
                    )
                    deleted_auth_count = _delete_expired_auth_events(db, cutoff=cutoff)
                    if archived_count:
                        chain_valid, _reason = verify_chain(db, checkpoint_store)
                        if not chain_valid:
                            raise AuditRetentionIntegrityError("Archived audit chain failed verification")

                    eligible_prefix = _find_eligible_archive_prefix(
                        db, archive_cutoff=archive_cutoff
                    )
                    deleted_archive_count = 0
                    checkpoint_sequence = None
                    pruning_skipped = False
                    if eligible_prefix:
                        if checkpoint_store is None:
                            pruning_skipped = True
                            run.error_code = "checkpoint_not_configured"
                        else:
                            boundary_sequence, boundary_hash = eligible_prefix[-1]
                            checkpoint = checkpoint_store.create_checkpoint(
                                db, sequence=boundary_sequence, head_hash=boundary_hash
                            )
                            checkpoint_sequence = checkpoint.sequence
                            sequences = [seq for seq, _hash in eligible_prefix]
                            for start in range(0, len(sequences), _RETENTION_BATCH_SIZE):
                                chunk = sequences[start:start + _RETENTION_BATCH_SIZE]
                                deleted = db.execute(
                                    delete(AuditEventArchive)
                                    .where(AuditEventArchive.sequence.in_(chunk))
                                    .execution_options(synchronize_session=False)
                                )
                                if deleted.rowcount != len(chunk):
                                    raise AuditRetentionIntegrityError(
                                        "Expired archive rows changed during checkpointed deletion"
                                    )
                            deleted_archive_count = len(sequences)
                            chain_valid, _reason = verify_chain(db, checkpoint_store)
                            if not chain_valid:
                                raise AuditRetentionIntegrityError(
                                    "Audit chain failed verification after checkpointed deletion"
                                )

                    run.status = "succeeded"
                    run.completed_at = datetime.now(timezone.utc)
                    run.archived_event_count = archived_count
                    run.deleted_auth_event_count = deleted_auth_count
                    run.deleted_archive_event_count = deleted_archive_count
                    run.checkpoint_sequence = checkpoint_sequence
                    run.archive_pruning_skipped = pruning_skipped
                    run.chain_valid = True
                    if pruning_skipped:
                        run.error_code = "checkpoint_not_configured"
                    return AuditRetentionResult(
                        run_id, "succeeded", cutoff, archived_count, deleted_auth_count, True,
                        deleted_archive_count, checkpoint_sequence, pruning_skipped)
    except AuditCheckpointError:
        _record_failure(session_factory, run_id, "checkpoint_failure")
        raise
    except AuditRetentionIntegrityError:
        _record_failure(session_factory, run_id, "integrity_failure")
        raise
    except SQLAlchemyError:
        _record_failure(session_factory, run_id, "database_error")
        raise
