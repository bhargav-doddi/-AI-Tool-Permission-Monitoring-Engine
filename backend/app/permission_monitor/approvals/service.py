"""Approval lifecycle and atomic one-time redemption."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session as DBSession

from ..audit.chain import AuditChainStateError, append_event
from ..storage.models import Approval, Session as ServerSession, ToolCall, User


class ApprovalError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def canonical_arguments_digest(arguments: dict[str, Any]) -> str:
    # Hash the actual canonical arguments, not redacted audit representations.
    wire = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(wire.encode("utf-8")).hexdigest()


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    """Normalize naive or offset-aware timestamps to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _db_timestamp(db: DBSession, value: datetime | None = None) -> datetime:
    """Format a UTC instant consistently for the active SQLAlchemy dialect."""
    aware = utc_now() if value is None else _as_utc(value)
    # SQLite stores DateTime values without offset metadata, so normalize to naive UTC there
    # while preserving explicit timezone-aware UTC timestamps for PostgreSQL TIMESTAMPTZ.
    if db.get_bind().dialect.name == "sqlite":
        return aware.replace(tzinfo=None)
    return aware


class ApprovalService:
    def __init__(self, db: DBSession):
        self.db = db

    def get(self, approval_id: str) -> Approval | None:
        return self.db.get(Approval, approval_id)

    def create_pending(self, *, request_id: str, principal_id: str, tool_name: str,
                       arguments: dict[str, Any], expiry_seconds: int) -> Approval:
        if expiry_seconds < 1 or expiry_seconds > 86400:
            raise ApprovalError("INVALID_APPROVAL_EXPIRY")
        if self.db.scalar(select(Approval.id).where(Approval.request_id == request_id)):
            raise ApprovalError("APPROVAL_ALREADY_EXISTS")
        expires_at = _db_timestamp(self.db, utc_now() + timedelta(seconds=expiry_seconds))
        item = Approval(id=str(uuid.uuid4()), request_id=request_id,
                        principal_id=principal_id, tool_name=tool_name,
                        arguments_digest=canonical_arguments_digest(arguments),
                        status="pending", expires_at=expires_at)
        try:
            self.db.add(item)
            self.db.flush()
            self._audit(item, "approval_created", request_id=request_id)
            self.db.commit()
        except IntegrityError as exc:
            self.db.rollback()
            raise ApprovalError("APPROVAL_ALREADY_EXISTS") from exc
        except (AuditChainStateError, SQLAlchemyError):
            self.db.rollback()
            raise
        return item

    def approve(self, approval_id: str, *, approver_session_id: str) -> Approval:
        return self._decide(
            approval_id,
            approver_session_id=approver_session_id,
            target_status="approved",
            audit_event="approval_approved",
        )

    def reject(self, approval_id: str, *, approver_session_id: str) -> Approval:
        return self._decide(
            approval_id,
            approver_session_id=approver_session_id,
            target_status="rejected",
            audit_event="approval_rejected",
        )

    def _decide(self, approval_id: str, *, approver_session_id: str,
                target_status: str, audit_event: str) -> Approval:
        approver_session, approver = self._active_identity(approver_session_id)
        item = self.db.get(Approval, approval_id)
        if item is None:
            raise ApprovalError("APPROVAL_NOT_FOUND")
        if item.principal_id == approver.id:
            raise ApprovalError("SELF_APPROVAL_FORBIDDEN")
        now_utc = utc_now()
        self._expire_if_past_due(item, now_utc)
        if item.status != "pending":
            raise ApprovalError("APPROVAL_NOT_PENDING")
        db_now = _db_timestamp(self.db, now_utc)
        result = self.db.execute(update(Approval).where(
            Approval.id == approval_id, Approval.status == "pending", Approval.expires_at > db_now
        ).values(status=target_status, decided_by=approver.id).execution_options(synchronize_session=False))
        if result.rowcount != 1:
            self.db.rollback()
            current = self.db.get(Approval, approval_id)
            if current is not None:
                self._expire_if_past_due(current, utc_now())
            raise ApprovalError("APPROVAL_NOT_PENDING")
        return self._finalize_transition(approval_id, audit_event, session_id=approver_session.id)

    def cancel(self, approval_id: str, *, requester_session_id: str) -> Approval:
        requester_session, requester = self._active_identity(requester_session_id, require_approver=False)
        item = self.db.get(Approval, approval_id)
        if item is None:
            raise ApprovalError("APPROVAL_NOT_FOUND")
        if item.principal_id != requester.id:
            raise ApprovalError("APPROVAL_PRINCIPAL_MISMATCH")
        now_utc = utc_now()
        self._expire_if_past_due(item, now_utc)
        if item.status not in {"pending", "approved"}:
            raise ApprovalError("APPROVAL_NOT_CANCELLABLE")
        db_now = _db_timestamp(self.db, now_utc)
        result = self.db.execute(update(Approval).where(
            Approval.id == approval_id, Approval.status.in_(["pending", "approved"]),
            Approval.expires_at > db_now
        ).values(status="cancelled").execution_options(synchronize_session=False))
        if result.rowcount != 1:
            self.db.rollback()
            current = self.db.get(Approval, approval_id)
            if current is not None:
                self._expire_if_past_due(current, utc_now())
            raise ApprovalError("APPROVAL_NOT_CANCELLABLE")
        return self._finalize_transition(approval_id, "approval_cancelled", session_id=requester_session.id)

    def consume(self, approval_id: str, *, request_id: str, principal_id: str,
                session_id: str, tool_name: str, arguments: dict[str, Any]) -> Approval:
        item = self.db.get(Approval, approval_id)
        if item is None:
            raise ApprovalError("APPROVAL_NOT_FOUND")
        digest = canonical_arguments_digest(arguments)
        if (item.request_id != request_id or item.principal_id != principal_id
                or item.tool_name != tool_name or item.arguments_digest != digest):
            raise ApprovalError("APPROVAL_BINDING_MISMATCH")
        if item.status == "consumed":
            raise ApprovalError("APPROVAL_ALREADY_USED")
        if item.status == "rejected":
            raise ApprovalError("APPROVAL_REJECTED")
        if item.status == "cancelled":
            raise ApprovalError("APPROVAL_CANCELLED")
        now_utc = utc_now()
        self._expire_if_past_due(item, now_utc)
        if item.status != "approved":
            raise ApprovalError("APPROVAL_NOT_APPROVED")
        db_now = _db_timestamp(self.db, now_utc)
        result = self.db.execute(update(Approval).where(
            Approval.id == approval_id, Approval.request_id == request_id,
            Approval.principal_id == principal_id, Approval.tool_name == tool_name,
            Approval.arguments_digest == digest, Approval.status == "approved",
            Approval.expires_at > db_now
        ).values(status="consumed", consumed_at=db_now).execution_options(synchronize_session=False))
        if result.rowcount != 1:
            self.db.rollback()
            current = self.db.get(Approval, approval_id)
            if current is not None:
                self._expire_if_past_due(current, utc_now())
                if current.status == "rejected":
                    raise ApprovalError("APPROVAL_REJECTED")
                if current.status == "cancelled":
                    raise ApprovalError("APPROVAL_CANCELLED")
            raise ApprovalError("APPROVAL_ALREADY_USED")
        return self._finalize_transition(
            approval_id,
            "approval_consumed",
            request_id=request_id,
            session_id=session_id,
        )

    def _expire_if_past_due(self, item: Approval, now_utc: datetime) -> None:
        if item.status == "expired":
            raise ApprovalError("APPROVAL_EXPIRED")
        if item.status in {"pending", "approved"} and _as_utc(item.expires_at) <= now_utc:
            self.db.execute(
                update(Approval)
                .where(Approval.id == item.id, Approval.status.in_(["pending", "approved"]))
                .values(status="expired")
                .execution_options(synchronize_session=False)
            )
            self.db.commit()
            raise ApprovalError("APPROVAL_EXPIRED")

    def _finalize_transition(self, approval_id: str, event: str, *,
                             request_id: str | None = None, session_id: str | None = None) -> Approval:
        self.db.expire_all()
        updated = self.db.get(Approval, approval_id)
        try:
            self._audit(updated, event, request_id=request_id, session_id=session_id)
            self.db.commit()
        except (AuditChainStateError, SQLAlchemyError):
            self.db.rollback()
            raise
        return updated

    def _active_identity(self, session_id: str, *, require_approver: bool = True) -> tuple[ServerSession, User]:
        session = self.db.get(ServerSession, session_id)
        now_utc = utc_now()
        if (
            session is None
            or session.revoked
            or _as_utc(session.expires_at) <= now_utc
            or session.user is None
            or not session.user.active
            or session.user.account_status != "active"
            or session.user.email_verified_at is None
            or session.user.admin_approved_at is None
        ):
            raise ApprovalError("INVALID_APPROVER_SESSION")
        roles = {link.role.name for link in session.user.role_links}
        if require_approver and not roles.intersection({"approver", "admin"}):
            raise ApprovalError("APPROVER_ROLE_REQUIRED")
        return session, session.user

    def _audit(self, item: Approval, event: str, *, request_id: str | None = None,
               session_id: str | None = None) -> None:
        call = self.db.get(ToolCall, item.request_id)
        resolved_session_id = session_id or (call.session_id if call else "system")
        append_event(self.db, request_id=request_id or item.request_id,
                     session_id=resolved_session_id, tool_name=item.tool_name,
                     decision=event, arguments={}, outcome={"approval_id": item.id, "status": item.status})
