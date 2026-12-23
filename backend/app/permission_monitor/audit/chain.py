"""Append-only hash-chained audit event writer and verifier."""
import hashlib
import json
import uuid
from datetime import datetime, timezone
from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session as DBSession
from ..storage.models import AuditChainState, AuditCheckpoint, AuditEvent, AuditEventArchive
from ..redaction import canonical_json
from .checkpoints import AuditCheckpointError, AuditCheckpointStore

GENESIS = "0" * 64
DEFAULT_VERIFY_CHUNK_SIZE = 500


class AuditChainStateError(RuntimeError):
    """The persisted chain head cannot safely allocate another audit event."""


def event_digest(payload: dict) -> str:
    wire = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(wire.encode("utf-8")).hexdigest()


def append_event(db: DBSession, *, request_id: str, session_id: str, tool_name: str,
                 decision: str, arguments: dict, outcome: dict) -> AuditEvent:
    checkpoint_store = db.info.get("audit_checkpoint_store")
    if db.get_bind().dialect.name == "postgresql":
        locked_sequence = db.execute(
            select(AuditChainState.next_sequence)
            .where(AuditChainState.id == 1)
            .with_for_update()
        ).scalar_one_or_none()
        if locked_sequence is None:
            raise AuditChainStateError("Audit chain state is not initialized")
    try:
        checkpoints = (
            checkpoint_store.verify_mirror(db)
            if isinstance(checkpoint_store, AuditCheckpointStore)
            else db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.sequence)).all()
        )
    except AuditCheckpointError as exc:
        raise AuditChainStateError("Audit checkpoint verification failed") from exc
    if checkpoints and not isinstance(checkpoint_store, AuditCheckpointStore):
        raise AuditChainStateError("Audit checkpoint verifier is not configured")

    state_row = db.execute(
        update(AuditChainState)
        .where(AuditChainState.id == 1)
        .values(next_sequence=AuditChainState.next_sequence + 1)
        .returning(AuditChainState.next_sequence, AuditChainState.head_hash)
    ).one_or_none()
    if state_row is None:
        raise AuditChainStateError("Audit chain state is not initialized")
    next_sequence, previous_hash = state_row
    previous_live = db.scalar(select(AuditEvent).order_by(AuditEvent.sequence.desc()).limit(1))
    previous_archived = db.scalar(
        select(AuditEventArchive).order_by(AuditEventArchive.sequence.desc()).limit(1))
    previous = max(
        (item for item in (previous_live, previous_archived) if item is not None),
        key=lambda item: item.sequence,
        default=None,
    )
    if previous is not None:
        expected_sequence = previous.sequence + 1
        expected_hash = previous.event_hash
        if checkpoints and previous.sequence < checkpoints[-1].sequence:
            raise AuditChainStateError("Persisted audit events end before the latest checkpoint")
    elif checkpoints:
        expected_sequence = checkpoints[-1].sequence + 1
        expected_hash = checkpoints[-1].head_hash
    else:
        expected_sequence = 1
        expected_hash = GENESIS
    seq = next_sequence - 1
    if seq != expected_sequence or previous_hash != expected_hash:
        raise AuditChainStateError("Audit chain state does not match the persisted chain head")
    utc_stamp = datetime.now(timezone.utc)
    stamp = (
        utc_stamp.replace(tzinfo=None)
        if db.get_bind().dialect.name == "sqlite"
        else utc_stamp
    )
    redacted_args = canonical_json(arguments)
    redacted_outcome = canonical_json(outcome)
    body = {"sequence": seq, "occurred_at": utc_stamp.replace(tzinfo=None).isoformat(),
            "request_id": request_id,
            "session_id": session_id, "tool_name": tool_name, "decision": decision,
            "redacted_arguments": redacted_args, "redacted_outcome": redacted_outcome,
            "previous_hash": previous_hash}
    item = AuditEvent(id=str(uuid.uuid4()), sequence=seq, occurred_at=stamp,
                      request_id=request_id, session_id=session_id,
                      tool_name=tool_name, decision=decision,
                      redacted_arguments=redacted_args,
                      redacted_outcome=redacted_outcome,
                      previous_hash=previous_hash, event_hash=event_digest(body))
    db.add(item)
    db.flush()
    updated = db.execute(
        update(AuditChainState)
        .where(
            AuditChainState.id == 1,
            AuditChainState.next_sequence == seq + 1,
            AuditChainState.head_hash == previous_hash,
        )
        .values(head_hash=item.event_hash)
    )
    if updated.rowcount != 1:
        raise AuditChainStateError("Audit chain head changed during event allocation")
    return item


def _iter_model_rows(db: DBSession, model, chunk_size: int):
    """Stream minimal audit columns in ascending (sequence, id) chunks."""
    cursor: tuple[int, str] | None = None
    while True:
        statement = (
            select(
                model.id,
                model.sequence,
                model.occurred_at,
                model.request_id,
                model.session_id,
                model.tool_name,
                model.decision,
                model.redacted_arguments,
                model.redacted_outcome,
                model.previous_hash,
                model.event_hash,
            )
            .order_by(model.sequence.asc(), model.id.asc())
            .limit(chunk_size)
        )
        if cursor is not None:
            last_seq, last_id = cursor
            statement = statement.where(
                or_(
                    model.sequence > last_seq,
                    and_(model.sequence == last_seq, model.id > last_id),
                )
            )
        batch = db.execute(statement).all()
        if not batch:
            break
        yield from batch
        cursor = (batch[-1].sequence, batch[-1].id)
        if len(batch) < chunk_size:
            break


def _iter_merged_audit_rows(db: DBSession, chunk_size: int):
    """Merge chunked archive and live streams in ascending sequence order."""
    archive_iter = _iter_model_rows(db, AuditEventArchive, chunk_size)
    live_iter = _iter_model_rows(db, AuditEvent, chunk_size)
    next_archive = next(archive_iter, None)
    next_live = next(live_iter, None)
    while next_archive is not None or next_live is not None:
        if next_live is None or (next_archive is not None and next_archive.sequence <= next_live.sequence):
            yield next_archive
            next_archive = next(archive_iter, None)
        else:
            yield next_live
            next_live = next(live_iter, None)


def _load_checkpoints_for_verification(
    db: DBSession,
    checkpoint_store: AuditCheckpointStore | None,
) -> list[AuditCheckpoint] | list | None:
    resolved_store = checkpoint_store or db.info.get("audit_checkpoint_store")
    if isinstance(resolved_store, AuditCheckpointStore):
        return resolved_store.verify_mirror(db)
    checkpoints = db.scalars(
        select(AuditCheckpoint).order_by(AuditCheckpoint.sequence)
    ).all()
    if checkpoints:
        return None
    return checkpoints


def verify_chain(
    db: DBSession,
    checkpoint_store: AuditCheckpointStore | None = None,
    *,
    chunk_size: int = DEFAULT_VERIFY_CHUNK_SIZE,
) -> tuple[bool, str]:
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")
    try:
        checkpoints = _load_checkpoints_for_verification(db, checkpoint_store)
    except AuditCheckpointError:
        return False, "checkpoint verification failed"
    if checkpoints is None:
        return False, "checkpoint verifier is not configured"

    state = db.scalar(
        select(AuditChainState)
        .where(AuditChainState.id == 1)
        .execution_options(populate_existing=True)
    )
    if state is None:
        return False, "audit chain state is not initialized"

    checkpoints_by_sequence = {
        checkpoint.sequence: checkpoint for checkpoint in checkpoints
    }
    row_iter = _iter_merged_audit_rows(db, chunk_size)
    first_item = next(row_iter, None)
    if first_item is None:
        if checkpoints:
            latest = checkpoints[-1]
            if state.next_sequence != latest.sequence + 1 or state.head_hash != latest.head_hash:
                return False, "audit chain state does not match the latest checkpoint"
        elif state.next_sequence != 1 or state.head_hash != GENESIS:
            return False, "audit chain state has no matching persisted events"
        return True, "ok"

    first_sequence = first_item.sequence
    if first_sequence == 1:
        previous = GENESIS
    else:
        anchor = checkpoints_by_sequence.get(first_sequence - 1)
        if anchor is None:
            return False, "checkpoint anchor missing before retained audit history"
        previous = anchor.head_hash

    expected_sequence = first_sequence
    last_sequence = first_sequence
    last_hash = first_item.event_hash

    def _check_row(item) -> str | None:
        nonlocal previous, expected_sequence, last_sequence, last_hash
        if item.sequence != expected_sequence:
            return f"sequence gap at {item.sequence}"
        if item.previous_hash != previous:
            return f"previous hash mismatch at {item.sequence}"
        occurred_at = item.occurred_at
        utc_occurred_at = (
            occurred_at.astimezone(timezone.utc).replace(tzinfo=None)
            if occurred_at.tzinfo is not None
            else occurred_at
        )
        body = {
            "sequence": item.sequence,
            "occurred_at": utc_occurred_at.isoformat(),
            "request_id": item.request_id,
            "session_id": item.session_id,
            "tool_name": item.tool_name,
            "decision": item.decision,
            "redacted_arguments": item.redacted_arguments,
            "redacted_outcome": item.redacted_outcome,
            "previous_hash": item.previous_hash,
        }
        if event_digest(body) != item.event_hash:
            # Prior PostgreSQL writers hashed naive UTC while PostgreSQL
            # interpreted that value using the inserting session timezone.
            legacy_body = dict(body)
            legacy_body["occurred_at"] = occurred_at.replace(tzinfo=None).isoformat()
            if event_digest(legacy_body) != item.event_hash:
                return f"event hash mismatch at {item.sequence}"
        checkpoint = checkpoints_by_sequence.get(item.sequence)
        if checkpoint is not None and checkpoint.head_hash != item.event_hash:
            return f"checkpoint head mismatch at {item.sequence}"
        previous = item.event_hash
        expected_sequence += 1
        last_sequence = item.sequence
        last_hash = item.event_hash
        return None

    failure = _check_row(first_item)
    if failure is not None:
        return False, failure
    for item in row_iter:
        failure = _check_row(item)
        if failure is not None:
            return False, failure

    if state.next_sequence != last_sequence + 1 or state.head_hash != last_hash:
        return False, "audit chain state does not match the persisted chain head"
    if checkpoints and checkpoints[-1].sequence > last_sequence:
        return False, "latest checkpoint is ahead of retained audit history"
    return True, "ok"

