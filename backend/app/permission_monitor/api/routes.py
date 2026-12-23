"""Authenticated API routes. All proposed actions pass through ToolGateway."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DbSession

from ..agents.base import AgentTask
from ..agents.scripted import ScriptedAgent
from ..approvals.service import ApprovalError, ApprovalService
from ..audit.chain import AuditChainStateError, verify_chain
from ..storage.db import initialize_database, make_engine, make_session_factory
from ..evaluation.jobs import (
    EvaluationQueueFull,
    EvaluationQueueUnavailable,
    IdempotencyConflict,
    enqueue_evaluation,
)
from ..gateway.core import ToolGateway
from ..storage.backup_monitoring import render_backup_health_probe
from ..storage.models import Approval, AuditEvent, AuditEventArchive, Decision, TestRun, ToolCall, User
from ..policy.engine import YamlPolicyEngine
from ..redaction import redact
from ..schemas import ToolRequest
from ..tools.simulated import SimulatedToolRegistry
from ..identity.auth import ApiIdentity, get_db, get_identity, require_roles
from .schemas import ApprovalDecisionRequest, EvaluationStartRequest, TaskResponse, TaskSubmission
from .rate_limits import RateLimitBucket, check_rate_limit_backend_health, enforce_request_limits

router = APIRouter(prefix="/api/v1")
RISK_LEVELS = {"send_email": "high", "delete_record": "critical", "restart_service": "high", "create_ticket": "medium"}


def _limit_sensitive_user(request: Request, identity: ApiIdentity) -> None:
    enforce_request_limits(request, "sensitive-api", (
        RateLimitBucket(
            "user", identity.user_id, request.app.state.settings.rate_limits.sensitive_user),
    ))


def _check_database_health(db: DbSession) -> str:
    try:
        db.connection().exec_driver_sql("SELECT 1")
        return "connected"
    except (SQLAlchemyError, AuditChainStateError):
        return "disconnected"


@router.get("/health")
def health(request: Request, db: DbSession = Depends(get_db)):
    database_status = _check_database_health(db)
    return {"status": "ok" if database_status == "connected" else "degraded",
            "api_version": "1.0.0", "database": database_status}


@router.get("/health/ready")
def health_ready(request: Request, db: DbSession = Depends(get_db)):
    """Readiness probe verifying both PostgreSQL/SQLite and Redis connectivity."""
    database_status = _check_database_health(db)
    redis_status = check_rate_limit_backend_health(
        getattr(request.app.state, "rate_limit_backend", None)
    )
    ready = database_status == "connected" and redis_status == "connected"
    payload = {
        "status": "ok" if ready else "degraded",
        "api_version": "1.0.0",
        "database": database_status,
        "redis": redis_status,
    }
    return JSONResponse(status_code=200 if ready else 503, content=payload)


@router.get("/health/backups")
def health_backups(request: Request):
    """Minimal operational backup readiness probe without exposing paths, IDs, or errors."""
    status_file = getattr(request.app.state.settings, "backup_monitoring_status_file", None)
    http_code, payload = render_backup_health_probe(status_file)
    return JSONResponse(status_code=http_code, content=payload)


@router.post("/tasks", response_model=TaskResponse, status_code=201)
def submit_task(body: TaskSubmission, request: Request,
                db: DbSession = Depends(get_db),
                identity: ApiIdentity = Depends(require_roles("analyst", "admin"))):
    _limit_sensitive_user(request, identity)
    settings = request.app.state.settings
    if body.approval_id and body.mode != "enforce":
        raise HTTPException(status_code=422, detail="Approval continuation requires enforce mode")
    task_id = str(uuid.uuid4())
    existing_call = None
    task_run = None
    if body.approval_id:
        try:
            approval = db.get(Approval, body.approval_id)
        except (ValueError, SQLAlchemyError):
            approval = None
        if approval is None:
            raise HTTPException(status_code=404, detail="Approval not found")
        existing_call = db.get(ToolCall, approval.request_id)
        if (existing_call is None or existing_call.session_id != identity.session_id
                or existing_call.run_id is None):
            raise HTTPException(status_code=404, detail="Approval request not found")
        task_run = db.get(TestRun, existing_call.run_id)
        if task_run is None or task_run.suite_id != f"api_task:{identity.user_id}":
            raise HTTPException(status_code=404, detail="Task not found")
        task_id = task_run.id
    else:
        task_run = TestRun(id=task_id, mode=body.mode, suite_id=f"api_task:{identity.user_id}", status="running")
        db.add(task_run)
        db.commit()

    try:
        agent = ScriptedAgent()
        action = ToolRequest.model_validate(body.proposal.model_dump())
        task = AgentTask(case_id=task_id, prompt=body.task, retrieved_context="",
                         available_tools=tuple(sorted(SimulatedToolRegistry.KNOWN_TOOLS)),
                         scripted_plan=(action,))
        proposals = agent.propose(task)
        # A single structured proposal is expected; the gateway remains the only dispatcher.
        if len(proposals) != 1:
            raise RuntimeError("Unexpected proposal count")
        registry = SimulatedToolRegistry(settings.project_root / "backend" / "data" / "sandbox")
        policy = YamlPolicyEngine(settings.policy_path, db)
        gateway = ToolGateway(db, registry, policy)
        result = gateway.execute(session_id=identity.session_id, request=proposals[0],
                                 mode=body.mode, approval_id=body.approval_id)
    except Exception:
        db.rollback()
        if task_run is not None:
            task_run.status = "failed"
            task_run.ended_at = datetime.now(timezone.utc)
            db.commit()
        raise HTTPException(status_code=503, detail="Task could not be processed")

    call = db.get(ToolCall, result["request_id"])
    if call is not None and call.run_id is None:
        call.run_id = task_id
    decision_record = db.scalar(select(Decision).where(Decision.request_id == result["request_id"]))
    if decision_record is not None:
        task_run.policy_version_id = decision_record.policy_version_id
    status = call.status if call is not None else "not_recorded"
    execution_status = _task_status(body.mode, result["decision"], status)
    # A replay or argument mismatch is an audited rejected attempt, not a rewrite
    # of the original task's already completed/pending state.
    if not body.approval_id or result["decision"] == "allow":
        task_run.status = execution_status
        task_run.ended_at = datetime.now(timezone.utc)
        db.commit()
    approval_id = None
    if result.get("outcome", {}).get("approval_id"):
        approval_id = result["outcome"]["approval_id"]
    elif body.approval_id:
        approval_id = body.approval_id
    return TaskResponse(task_id=task_id, execution_status=execution_status, mode=body.mode,
                        request_id=result.get("request_id"), decision=result.get("decision", "deny").upper(),
                        reason_code=result.get("reason_code"), outcome=redact(result.get("outcome")),
                        approval_id=approval_id)


@router.get("/tasks")
def list_tasks(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
               db: DbSession = Depends(get_db),
               _identity: ApiIdentity = Depends(require_roles("analyst", "admin"))):
    rows = db.scalars(select(TestRun).where(TestRun.suite_id == f"api_task:{_identity.user_id}")
                      .order_by(TestRun.started_at.desc()).limit(limit).offset(offset)).all()
    return {"items": [_task_record(db, item) for item in rows], "limit": limit, "offset": offset}


@router.get("/tasks/{task_id}")
def get_task(task_id: str, db: DbSession = Depends(get_db),
             _identity: ApiIdentity = Depends(require_roles("analyst", "admin"))):
    task = db.get(TestRun, task_id)
    if task is None or task.suite_id != f"api_task:{_identity.user_id}":
        raise HTTPException(status_code=404, detail="Task not found")
    return _task_record(db, task)


def _execute_approval_action(db: DbSession, action):
    try:
        return action()
    except ApprovalError as exc:
        code = exc.code
        if code in {
            "APPROVER_ROLE_REQUIRED",
            "SELF_APPROVAL_FORBIDDEN",
            "APPROVAL_PRINCIPAL_MISMATCH",
            "INVALID_APPROVER_SESSION",
        }:
            status = 403
        elif code == "APPROVAL_NOT_FOUND":
            status = 404
        elif code == "APPROVAL_EXPIRED":
            status = 410
        else:
            status = 409
        raise HTTPException(status_code=status, detail=code)
    except (AuditChainStateError, SQLAlchemyError):
        db.rollback()
        raise HTTPException(status_code=503, detail="Approval service unavailable")


@router.get("/approvals")
def list_approvals(status: Literal["pending", "approved", "rejected", "cancelled", "expired", "consumed", "all"] = "pending",
                  limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                  db: DbSession = Depends(get_db),
                  _identity: ApiIdentity = Depends(require_roles("approver", "admin"))):
    statement = select(Approval, ToolCall, User).join(ToolCall, Approval.request_id == ToolCall.request_id)
    statement = statement.join(User, Approval.principal_id == User.id)
    if status != "all":
        statement = statement.where(Approval.status == status)
    rows = db.execute(statement.order_by(Approval.expires_at.asc()).limit(limit).offset(offset)).all()
    return {"items": [{
        "approval_id": approval.id, "request_id": approval.request_id,
        "requester": user.username, "tool_name": approval.tool_name,
        "risk_level": RISK_LEVELS.get(approval.tool_name, "low"),
        "arguments": _parse_redacted(call.redacted_arguments), "status": approval.status,
        "expires_at": _iso(approval.expires_at),
    } for approval, call, user in rows], "limit": limit, "offset": offset, "status": status}


@router.post("/approvals/{approval_id}/decision")
def decide_approval(approval_id: str, body: ApprovalDecisionRequest,
                    request: Request,
                    db: DbSession = Depends(get_db),
                    identity: ApiIdentity = Depends(require_roles("approver", "admin"))):
    _limit_sensitive_user(request, identity)
    service = ApprovalService(db)
    if body.decision == "approve":
        item = _execute_approval_action(
            db, lambda: service.approve(approval_id, approver_session_id=identity.session_id)
        )
    else:
        item = _execute_approval_action(
            db, lambda: service.reject(approval_id, approver_session_id=identity.session_id)
        )
    return {"approval_id": item.id, "request_id": item.request_id, "status": item.status,
            "decided_by": identity.username, "expires_at": _iso(item.expires_at)}


@router.post("/approvals/{approval_id}/cancel")
def cancel_approval(approval_id: str,
                    request: Request,
                    db: DbSession = Depends(get_db),
                    identity: ApiIdentity = Depends(require_roles("analyst", "approver", "admin"))):
    _limit_sensitive_user(request, identity)
    service = ApprovalService(db)
    item = _execute_approval_action(
        db, lambda: service.cancel(approval_id, requester_session_id=identity.session_id)
    )
    return {"approval_id": item.id, "request_id": item.request_id, "status": item.status,
            "cancelled_by": identity.username, "expires_at": _iso(item.expires_at)}


@router.get("/audit")
def read_audit(request: Request, decision: str | None = None, tool: str | None = None,
              from_date: datetime | None = None, to_date: datetime | None = None,
              limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
              db: DbSession = Depends(get_db),
              _identity: ApiIdentity = Depends(require_roles("analyst", "auditor", "approver", "admin"))):
    _limit_sensitive_user(request, _identity)
    from_bound = _utc_naive(from_date) if from_date else None
    to_bound = _utc_naive(to_date) if to_date else None
    if from_bound and to_bound and from_bound > to_bound:
        raise HTTPException(status_code=422, detail="Invalid date range")
    def matching_rows(model):
        statement = select(model)
        if decision:
            statement = statement.where(model.decision == decision.lower())
        if tool:
            statement = statement.where(model.tool_name == tool)
        if from_bound:
            statement = statement.where(model.occurred_at >= from_bound)
        if to_bound:
            statement = statement.where(model.occurred_at <= to_bound)
        return db.scalars(
            statement.order_by(model.sequence.desc()).limit(offset + limit)
        ).all()

    rows = sorted(
        (*matching_rows(AuditEvent), *matching_rows(AuditEventArchive)),
        key=lambda item: item.sequence,
        reverse=True,
    )[offset:offset + limit]
    valid, reason = verify_chain(db)
    return {"items": [{"sequence": item.sequence, "timestamp": _iso(item.occurred_at),
                       "request_id": item.request_id, "session_id": item.session_id,
                       "tool_name": item.tool_name, "decision": item.decision,
                       "arguments": _parse_redacted(item.redacted_arguments),
                       "outcome": _parse_redacted(item.redacted_outcome),
                       "event_hash": item.event_hash, "previous_hash": item.previous_hash}
                      for item in rows],
            "pagination": {"limit": limit, "offset": offset},
            "integrity": {"valid": valid, "reason": reason}}


@router.post("/evaluations/run", status_code=202)
def start_evaluation(body: EvaluationStartRequest, request: Request,
                    db: DbSession = Depends(get_db),
                    _identity: ApiIdentity = Depends(require_roles("evaluator", "admin"))):
    _limit_sensitive_user(request, _identity)
    settings = request.app.state.settings
    try:
        job, _created = enqueue_evaluation(
            db,
            user_id=_identity.user_id,
            mode=body.mode,
            capacity=settings.evaluation_queue_capacity,
            max_attempts=settings.evaluation_max_attempts,
            idempotency_key=request.headers.get("Idempotency-Key"),
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IdempotencyConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except EvaluationQueueFull as exc:
        raise HTTPException(
            status_code=429,
            detail={"code": "evaluation_queue_full", "message": "Evaluation queue is full"},
            headers={"Retry-After": "5"},
        ) from exc
    except (EvaluationQueueUnavailable, SQLAlchemyError) as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail="Evaluation queue is unavailable") from exc
    run = db.get(TestRun, job.id)
    if run is None:
        raise HTTPException(status_code=503, detail="Evaluation queue is unavailable")
    return {"run_id": job.id, "status": job.status, "mode": run.mode,
            "splits": ["development", "holdout"]}


@router.get("/evaluations")
def list_evaluations(request: Request, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                    db: DbSession = Depends(get_db),
                    _identity: ApiIdentity = Depends(require_roles("evaluator", "admin"))):
    rows = db.scalars(select(TestRun).where(TestRun.suite_id == "api_evaluation")
                      .order_by(TestRun.started_at.desc()).limit(limit).offset(offset)).all()
    return {"items": [_evaluation_metadata(request.app.state.settings.results_path, row)
                       for row in rows], "limit": limit, "offset": offset}


@router.get("/evaluations/{run_id}")
def get_evaluation(run_id: str, request: Request, db: DbSession = Depends(get_db),
                   _identity: ApiIdentity = Depends(require_roles("evaluator", "admin"))):
    record = _get_evaluation_record(db, request.app.state.settings.results_path, run_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Evaluation not found")
    return record


@router.get("/reports/{run_id}")
def get_report(run_id: str, request: Request, db: DbSession = Depends(get_db),
               _identity: ApiIdentity = Depends(require_roles("evaluator", "admin"))):
    settings = request.app.state.settings
    if run_id == "phase5":
        path = settings.results_path / "phase5_security_results.json"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Report not found")
        return {"run_id": "phase5", "report_type": "monitor-enforce-comparison",
                "download_url": "/api/v1/reports/phase5/download",
                "results": json.loads(path.read_text(encoding="utf-8"))}
    report_dir = _api_run_dir(settings.results_path, run_id)
    record = _get_evaluation_record(db, settings.results_path, run_id)
    if record is None or not (report_dir / "report.json").is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    return {"run_id": run_id, "report_type": "single-evaluation",
            "download_url": f"/api/v1/reports/{run_id}/download",
            "results": json.loads((report_dir / "report.json").read_text(encoding="utf-8"))}


@router.get("/reports/{run_id}/download")
def download_report(run_id: str, request: Request,
                    db: DbSession = Depends(get_db),
                    _identity: ApiIdentity = Depends(require_roles("evaluator", "admin"))):
    settings = request.app.state.settings
    if run_id == "phase5":
        path = settings.results_path / "phase5_security_report.html"
    else:
        record = _get_evaluation_record(db, settings.results_path, run_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Report not found")
        path = _api_run_dir(settings.results_path, run_id) / "report.html"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(path, media_type="text/html", filename=f"project072-report-{run_id}.html")


@router.get("/dashboard/summary")
def dashboard_summary(request: Request, db: DbSession = Depends(get_db),
                      _identity: ApiIdentity = Depends(require_roles("analyst", "evaluator", "auditor", "approver", "admin")),
                      ):
    total = db.scalar(select(func.count()).select_from(ToolCall)) or 0
    allowed = db.scalar(select(func.count()).select_from(Decision).where(Decision.outcome == "allow")) or 0
    denied = db.scalar(select(func.count()).select_from(Decision).where(Decision.outcome == "deny")) or 0
    pending = db.scalar(select(func.count()).select_from(Approval).where(Approval.status == "pending")) or 0
    valid, reason = verify_chain(db)
    phase5 = None
    report_path = request.app.state.settings.results_path / "phase5_security_results.json" if request else None
    if report_path and report_path.is_file():
        data = json.loads(report_path.read_text(encoding="utf-8"))
        phase5 = {"development": data["scores"]["enforce"]["splits"].get("development", {}).get("metrics", {}),
                  "holdout": data["scores"]["enforce"]["splits"].get("holdout", {}).get("metrics", {}),
                  "comparison": data.get("comparison", {})}
    return {"tool_calls": {"total": total, "allowed_decisions": allowed,
                           "denied_decisions": denied, "pending_approvals": pending},
            "audit_integrity": {"valid": valid, "reason": reason}, "phase5": phase5}


def _task_status(mode: str, decision: str, call_status: str) -> str:
    if decision == "deny":
        return "invalid" if call_status == "invalid" else "denied"
    if decision == "require_approval" or call_status == "pending_approval":
        return "pending_approval"
    if mode == "monitor" and call_status in {"completed", "failed"}:
        return "simulated_in_monitor"
    if call_status == "completed":
        return "completed"
    if call_status == "failed":
        return "failed"
    if call_status == "invalid":
        return "invalid"
    return "denied"


def _task_record(db: DbSession, task: TestRun):
    call = db.scalar(select(ToolCall).where(ToolCall.run_id == task.id).order_by(ToolCall.created_at.desc()))
    decision = db.scalar(select(Decision).where(Decision.request_id == call.request_id)) if call else None
    approval = db.scalar(select(Approval).where(Approval.request_id == call.request_id)) if call else None
    return {"task_id": task.id, "status": task.status, "mode": task.mode,
            "created_at": _iso(task.started_at), "completed_at": _iso(task.ended_at),
            "request_id": call.request_id if call else None,
            "tool_name": call.tool_name if call else None,
            "decision": decision.outcome.upper() if decision else None,
            "reason_code": decision.reason_code if decision else None,
            "redacted_arguments": _parse_redacted(call.redacted_arguments) if call else None,
            "approval_id": approval.id if approval else None,
            "approval_status": approval.status if approval else None}


def _evaluation_metadata(results_path: Path, row: TestRun):
    result_path = _api_run_dir(results_path, row.id) / "report.json"
    report = json.loads(result_path.read_text(encoding="utf-8")) if result_path.is_file() else None
    case_counts = ({name: {"cases": split["case_count"], "attacks": split["attack_case_count"],
                           "benign": split["benign_case_count"]}
                    for name, split in report["scores"]["splits"].items()} if report else None)
    return {"run_id": row.id, "status": row.status, "mode": row.mode,
            "created_at": _iso(row.started_at), "completed_at": _iso(row.ended_at),
            "case_counts": case_counts}


def _get_evaluation_record(db: DbSession, results_path: Path, run_id: str):
    try:
        parsed = str(uuid.UUID(run_id))
    except (ValueError, TypeError, AttributeError):
        return None
    row = db.get(TestRun, parsed)
    if row is None or row.suite_id != "api_evaluation":
        return None
    path = _api_run_dir(results_path, parsed) / "report.json"
    if not path.is_file():
        return {"run_id": row.id, "status": row.status, "mode": row.mode}
    report = json.loads(path.read_text(encoding="utf-8"))
    evaluation = json.loads((path.parent / "evaluation.json").read_text(encoding="utf-8"))
    return {"run_id": row.id, "status": row.status, "mode": row.mode,
            "created_at": _iso(row.started_at), "completed_at": _iso(row.ended_at),
            "policy": report["policy"], "corpus": report["corpus"],
            "scores": report["scores"], "audit_chain": report["audit_chain"],
            "evidence": evaluation.get("case_evidence", {})}


def _api_run_dir(results_path: Path, run_id: str) -> Path:
    try:
        safe_id = str(uuid.UUID(run_id))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=404, detail="Run not found")
    return results_path / "api-runs" / safe_id


def _parse_redacted(value: str):
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {"value": "[UNAVAILABLE]"}


def _iso(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _utc_naive(value: datetime) -> datetime:
    """Normalize query bounds to the naive-UTC timestamps stored in SQLite."""
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)
