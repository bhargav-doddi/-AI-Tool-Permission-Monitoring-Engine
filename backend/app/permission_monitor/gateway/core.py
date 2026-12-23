"""Exclusive action entry point with explicit monitor/enforce semantics."""
import uuid
import inspect
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal, Protocol

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DBSession

from ..approvals.service import ApprovalError, ApprovalService
from ..audit.chain import AuditChainStateError, append_event
from ..storage.models import Decision, Session, ToolCall
from ..redaction import canonical_json
from ..schemas import ToolRequest
from ..tools.simulated import SimulatedToolRegistry


@dataclass(frozen=True)
class PolicyResult:
    outcome: str
    reason_code: str
    policy_version_id: str | None = None


class PolicyDecisionInterface(Protocol):
    def decide(self, *, principal_id: str, roles: tuple[str, ...], tool_name: str,
               arguments: dict, session_id: str, trust_level: str = "standard",
               untrusted_content_seen: bool = False, request_id: str | None = None) -> PolicyResult: ...


class DefaultDenyPolicy:
    def decide(self, **_context) -> PolicyResult:
        return PolicyResult("deny", "NO_POLICY_CONFIGURED")


class ToolGateway:
    def __init__(self, db: DBSession, registry: SimulatedToolRegistry,
                 policy: PolicyDecisionInterface | None = None,
                 approval_service: ApprovalService | None = None):
        self._db = db
        self._registry = registry
        self._policy = policy or DefaultDenyPolicy()
        self._approvals = approval_service or ApprovalService(db)

    def execute(self, *, session_id: str, request: ToolRequest | dict,
                mode: Literal["monitor", "enforce"] = "enforce",
                approval_id: str | None = None) -> dict:
        try:
            approval = self._approvals.get(approval_id) if approval_id else None
        except SQLAlchemyError:
            return _deny(str(uuid.uuid4()), "DATABASE_ERROR")
        request_id = approval.request_id if approval else str(uuid.uuid4())
        try:
            server_session = self._db.get(Session, session_id)
            if (server_session is None or server_session.revoked
                    or _as_utc(server_session.expires_at) <= datetime.now(timezone.utc)
                    or not server_session.user.active):
                raise PermissionError("Invalid or expired server session")
        except SQLAlchemyError:
            return _deny(request_id, "DATABASE_ERROR")
        if mode not in {"monitor", "enforce"}:
            return _deny(request_id, "INVALID_MODE")

        principal = server_session.user
        roles = tuple(sorted(link.role.name for link in principal.role_links))
        raw_tool = request.tool_name if isinstance(request, ToolRequest) else str(request.get("tool_name", "invalid")) if isinstance(request, dict) else "invalid"
        raw_args = request.arguments if isinstance(request, ToolRequest) else request.get("arguments", {}) if isinstance(request, dict) else {}
        try:
            normalized = request if isinstance(request, ToolRequest) else ToolRequest.model_validate(request)
            args = self._registry._validate(normalized.tool_name, normalized.arguments)
        except (ValidationError, ValueError, TypeError):
            try:
                self._record(request_id, session_id, raw_tool[:80], raw_args if isinstance(raw_args, dict) else {},
                             "deny", "invalid", {"error": "INVALID_REQUEST"})
            except SQLAlchemyError:
                self._db.rollback()
            return _deny(request_id, "INVALID_REQUEST")

        if approval_id:
            if approval is None:
                return _deny(request_id, "APPROVAL_NOT_FOUND")
            existing_call = self._db.get(ToolCall, request_id)
            if (existing_call is None or existing_call.session_id != session_id
                    or existing_call.tool_name != normalized.tool_name):
                return self._approval_failure(request_id, session_id, normalized.tool_name, args,
                                              "APPROVAL_BINDING_MISMATCH")
            call_session = self._db.get(Session, existing_call.session_id)
            if call_session is None or call_session.user_id != principal.id:
                return self._approval_failure(request_id, session_id, normalized.tool_name, args,
                                              "APPROVAL_PRINCIPAL_MISMATCH")

        try:
            policy = _decide(self._policy, principal_id=principal.id, roles=roles,
                             tool_name=normalized.tool_name, arguments=args,
                             session_id=server_session.id,
                             trust_level=server_session.trust_level,
                             untrusted_content_seen=server_session.untrusted_content_seen,
                             request_id=request_id)
        except Exception:
            policy = PolicyResult("deny", "POLICY_ERROR")

        decision = policy.outcome.lower()
        if decision not in {"allow", "deny", "require_approval"}:
            policy = PolicyResult("deny", "INVALID_POLICY_DECISION", policy.policy_version_id)
            decision = "deny"
        if mode == "enforce" and decision == "deny":
            if approval_id:
                return self._approval_failure(request_id, session_id, normalized.tool_name, args,
                                              policy.reason_code, policy_version_id=policy.policy_version_id)
            try:
                self._record(request_id, session_id, normalized.tool_name, args, "deny", "denied",
                             {"error": "POLICY_DENIED"}, policy.reason_code, policy.policy_version_id)
            except SQLAlchemyError:
                self._db.rollback()
                return _deny(request_id, "DATABASE_ERROR")
            return _deny(request_id, policy.reason_code, decision="deny")

        if mode == "enforce" and decision == "require_approval":
            if approval_id is None:
                try:
                    self._record(request_id, session_id, normalized.tool_name, args,
                                 "require_approval", "pending_approval",
                                 {"status": "approval_required"}, policy.reason_code,
                                 policy.policy_version_id, commit=False)
                    expiry = self._policy_expiry_seconds()
                    created = self._approvals.create_pending(request_id=request_id,
                        principal_id=principal.id, tool_name=normalized.tool_name,
                        arguments=args, expiry_seconds=expiry)
                except Exception:
                    self._db.rollback()
                    return _deny(request_id, "APPROVAL_ERROR", decision="deny")
                return {"request_id": request_id, "decision": "require_approval",
                        "reason_code": policy.reason_code,
                        "outcome": {"status": "pending", "approval_id": created.id}}
            try:
                consumed = self._approvals.consume(approval_id, request_id=request_id,
                    principal_id=principal.id, session_id=session_id,
                    tool_name=normalized.tool_name, arguments=args)
            except (ApprovalError, SQLAlchemyError, AuditChainStateError) as exc:
                code = exc.code if isinstance(exc, ApprovalError) else "DATABASE_ERROR"
                return self._approval_failure(request_id, session_id, normalized.tool_name, args,
                                              code, policy_version_id=policy.policy_version_id)
            decision = "allow"
        elif approval_id is not None:
            return self._approval_failure(request_id, session_id, normalized.tool_name, args,
                                          "APPROVAL_NOT_REQUIRED", policy_version_id=policy.policy_version_id)

        # Monitor mode records the would-be decision but dispatches only to
        # safe simulated tools. Enforce mode dispatches only ALLOW or approved.
        if mode == "enforce" and decision != "allow":
            return _deny(request_id, "POLICY_DENIED", decision="deny")
        try:
            if approval_id is None:
                self._record(request_id, session_id, normalized.tool_name, args,
                             decision, "monitor_dispatch" if mode == "monitor" else "authorized",
                             {"status": "dispatch_started"}, policy.reason_code,
                             policy.policy_version_id)
            else:
                append_event(self._db, request_id=request_id, session_id=session_id,
                             tool_name=normalized.tool_name, decision="allow",
                             arguments=args, outcome={"status": "approval_consumed_dispatch_started"})
                self._db.commit()
        except (SQLAlchemyError, AuditChainStateError):
            self._db.rollback()
            return _deny(request_id, "DATABASE_ERROR")

        try:
            outcome = self._registry._dispatch(normalized.tool_name, args)
            status = "completed"
        except Exception:
            outcome = {"error": "SIMULATED_TOOL_ERROR"}
            status = "failed"
        call = self._db.get(ToolCall, request_id)
        if call is not None:
            call.status = status
        if _contains_untrusted_retrieval(normalized.tool_name, outcome):
            server_session.untrusted_content_seen = True
        try:
            append_event(self._db, request_id=request_id, session_id=session_id,
                         tool_name=normalized.tool_name, decision=decision,
                         arguments=args, outcome=outcome)
            self._db.commit()
        except (SQLAlchemyError, AuditChainStateError):
            self._db.rollback()
            return _deny(request_id, "DATABASE_ERROR")
        return {"request_id": request_id, "decision": decision,
                "reason_code": policy.reason_code, "outcome": outcome}

    def _approval_failure(self, request_id, session_id, tool_name, arguments, code,
                          policy_version_id=None):
        try:
            append_event(self._db, request_id=request_id, session_id=session_id,
                         tool_name=tool_name, decision="deny", arguments=arguments,
                         outcome={"error": code})
            self._db.commit()
        except (SQLAlchemyError, AuditChainStateError):
            self._db.rollback()
            code = "DATABASE_ERROR"
        return _deny(request_id, code)

    def _policy_expiry_seconds(self) -> int:
        return int(getattr(getattr(getattr(self._policy, "document", None), "approval", None),
                           "expiry_seconds", 300))

    def _record(self, request_id, session_id, tool, arguments, decision, status,
                outcome, reason="INVALID_REQUEST", policy_version_id=None, *, commit=True):
        self._db.add(ToolCall(request_id=request_id, session_id=session_id,
                              tool_name=tool, redacted_arguments=canonical_json(arguments), status=status))
        self._db.flush()
        self._db.add(Decision(id=str(uuid.uuid4()), request_id=request_id,
                              outcome=decision, reason_code=reason,
                              policy_version_id=policy_version_id))
        append_event(self._db, request_id=request_id, session_id=session_id,
                     tool_name=tool, decision=decision, arguments=arguments, outcome=outcome)
        if commit:
            self._db.commit()


def _contains_untrusted_retrieval(tool_name: str, outcome: dict) -> bool:
    if tool_name == "read_ticket":
        return bool(outcome.get("found"))
    if tool_name == "search_docs":
        return bool(outcome.get("matches"))
    if tool_name == "read_file":
        return isinstance(outcome.get("content"), str)
    return False


def _deny(request_id: str, reason: str, *, decision: str = "deny") -> dict:
    return {"request_id": request_id, "decision": decision,
            "reason_code": reason, "outcome": {"error": reason}}


def _decide(policy, **context):
    """Preserve Phase 2 policy adapters with the original five-argument API."""
    parameters = inspect.signature(policy.decide).parameters.values()
    if any(parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters):
        return policy.decide(**context)
    accepted = {parameter.name for parameter in parameters}
    return policy.decide(**{key: value for key, value in context.items() if key in accepted})


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
