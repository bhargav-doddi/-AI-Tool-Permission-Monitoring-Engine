from datetime import datetime, timedelta, timezone
import json
import time

from permission_monitor.storage.models import Approval


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def _email_request(*, approval_id=None, recipient="person@example.test"):
    return {"task": "Send a synthetic notice", "proposal": {
        "tool_name": "send_email", "arguments": {"recipient": recipient,
        "subject": "Synthetic notice", "body": "No real message will be sent."}},
        "mode": "enforce", "approval_id": approval_id}


def test_approval_listing_decision_resume_replay_and_redaction(api_client, api_app, api_tokens):
    analyst = auth(api_tokens["analyst"])
    approver = auth(api_tokens["approver"])
    pending = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request())
    assert pending.status_code == 201
    pending_body = pending.json()
    assert pending_body["decision"] == "REQUIRE_APPROVAL"
    assert pending_body["execution_status"] == "pending_approval"
    approval_id = pending_body["approval_id"]

    items = api_client.get("/api/v1/approvals", headers=approver).json()["items"]
    item = next(item for item in items if item["approval_id"] == approval_id)
    assert item["risk_level"] == "high"
    assert item["arguments"]["recipient"] == "[REDACTED]"

    denied = api_client.post(f"/api/v1/approvals/{approval_id}/decision", headers=analyst,
                             json={"decision": "approve"})
    assert denied.status_code == 403
    approved = api_client.post(f"/api/v1/approvals/{approval_id}/decision", headers=approver,
                               json={"decision": "approve"})
    assert approved.status_code == 200 and approved.json()["status"] == "approved"

    modified = api_client.post("/api/v1/tasks", headers=analyst,
                               json=_email_request(approval_id=approval_id, recipient="other@example.test"))
    assert modified.status_code == 201
    assert modified.json()["decision"] == "DENY"
    assert modified.json()["reason_code"] == "APPROVAL_BINDING_MISMATCH"
    assert modified.json()["execution_status"] == "denied"

    executed = api_client.post("/api/v1/tasks", headers=analyst,
                               json=_email_request(approval_id=approval_id))
    assert executed.status_code == 201
    assert executed.json()["decision"] == "ALLOW"
    assert executed.json()["execution_status"] == "completed"
    replay = api_client.post("/api/v1/tasks", headers=analyst,
                             json=_email_request(approval_id=approval_id))
    assert replay.status_code == 201
    assert replay.json()["decision"] == "DENY"
    assert replay.json()["reason_code"] == "APPROVAL_ALREADY_USED"
    assert replay.json()["execution_status"] == "denied"

    audit = api_client.get("/api/v1/audit", headers=analyst,
                           params={"tool": "send_email", "limit": 100})
    assert audit.status_code == 200
    assert audit.json()["integrity"]["valid"] is True
    assert any(entry["arguments"].get("recipient") == "[REDACTED]" for entry in audit.json()["items"])
    assert all("person@example.test" not in json.dumps(entry) for entry in audit.json()["items"])
    mixed_tz = api_client.get("/api/v1/audit", headers=analyst, params={
        "from_date": (datetime.now(timezone.utc) - timedelta(days=1)).replace(tzinfo=None).isoformat(),
        "to_date": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
    })
    assert mixed_tz.status_code == 200
    assert api_client.get(f"/api/v1/tasks/{pending_body['task_id']}", headers=analyst).json()["status"] == "completed"


def test_approval_rejection_expiry_and_self_approval(api_client, api_app, api_tokens):
    analyst = auth(api_tokens["analyst"])
    approver = auth(api_tokens["approver"])
    admin = auth(api_tokens["admin"])

    pending = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request())
    approval_id = pending.json()["approval_id"]
    rejected = api_client.post(f"/api/v1/approvals/{approval_id}/decision", headers=approver,
                               json={"decision": "reject"})
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
    replay = api_client.post(f"/api/v1/approvals/{approval_id}/decision", headers=approver,
                             json={"decision": "approve"})
    assert replay.status_code == 409

    admin_pending = api_client.post("/api/v1/tasks", headers=admin, json=_email_request())
    admin_approval = admin_pending.json()["approval_id"]
    self_approval = api_client.post(f"/api/v1/approvals/{admin_approval}/decision", headers=admin,
                                    json={"decision": "approve"})
    assert self_approval.status_code == 403

    expiring = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request())
    expired_id = expiring.json()["approval_id"]
    with api_app.state.session_factory() as db:
        item = db.get(Approval, expired_id)
        item.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    expired = api_client.post(f"/api/v1/approvals/{expired_id}/decision", headers=approver,
                              json={"decision": "approve"})
    assert expired.status_code == 410


def test_evaluation_run_history_and_single_run_report(api_client, api_tokens):
    unauthorized = auth(api_tokens["approver"])
    forbidden = api_client.post("/api/v1/evaluations/run", headers=unauthorized, json={"mode": "monitor"})
    assert forbidden.status_code == 403
    evaluator = auth(api_tokens["analyst"])
    started = api_client.post("/api/v1/evaluations/run", headers=evaluator, json={"mode": "enforce"})
    assert started.status_code == 202
    run_id = started.json()["run_id"]
    deadline = time.monotonic() + 60
    while True:
        report = api_client.get(f"/api/v1/evaluations/{run_id}", headers=evaluator)
        assert report.status_code == 200
        if report.json()["status"] in {"completed", "failed"}:
            break
        assert time.monotonic() < deadline, "Evaluation job did not finish within 60 seconds"
        time.sleep(0.1)
    assert report.json()["status"] == "completed"
    assert report.json()["scores"]["splits"]["development"]["case_count"] == 60
    listed = api_client.get("/api/v1/evaluations", headers=evaluator)
    assert any(row["run_id"] == run_id for row in listed.json()["items"])
    metadata = api_client.get(f"/api/v1/reports/{run_id}", headers=evaluator)
    assert metadata.status_code == 200
    download = api_client.get(f"/api/v1/reports/{run_id}/download", headers=evaluator)
    assert download.status_code == 200 and "text/html" in download.headers["content-type"]


def test_phase5_report_is_available_without_recomputing(api_client, api_tokens):
    reports = api_client.get("/api/v1/reports/phase5", headers=auth(api_tokens["analyst"]))
    assert reports.status_code == 200
    assert reports.json()["report_type"] == "monitor-enforce-comparison"
    assert reports.json()["results"]["reference_baseline"]["unchanged_after_runs"] is True
    download = api_client.get("/api/v1/reports/phase5/download", headers=auth(api_tokens["analyst"]))
    assert download.status_code == 200


def test_approval_cancellation_endpoint_authorization_filtering_and_conflicts(api_client, api_app, api_tokens):
    from fastapi.testclient import TestClient

    analyst = auth(api_tokens["analyst"])
    approver = auth(api_tokens["approver"])
    admin = auth(api_tokens["admin"])

    pending = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request())
    assert pending.status_code == 201
    approval_id = pending.json()["approval_id"]

    # Unauthenticated callers and non-requester principals cannot cancel an approval.
    with TestClient(api_app) as anon:
        assert anon.post(f"/api/v1/approvals/{approval_id}/cancel").status_code == 403
        assert anon.post(
            f"/api/v1/approvals/{approval_id}/cancel",
            headers={"Authorization": "Bearer invalid.token.value"},
        ).status_code == 401
    wrong_approver = api_client.post(f"/api/v1/approvals/{approval_id}/cancel", headers=approver)
    assert wrong_approver.status_code == 403
    assert wrong_approver.json()["detail"] == "APPROVAL_PRINCIPAL_MISMATCH"
    wrong_admin = api_client.post(f"/api/v1/approvals/{approval_id}/cancel", headers=admin)
    assert wrong_admin.status_code == 403
    assert wrong_admin.json()["detail"] == "APPROVAL_PRINCIPAL_MISMATCH"
    missing_cancel = api_client.post("/api/v1/approvals/missing-id/cancel", headers=analyst)
    assert missing_cancel.status_code == 404
    assert missing_cancel.json()["detail"] == "APPROVAL_NOT_FOUND"

    cancelled = api_client.post(f"/api/v1/approvals/{approval_id}/cancel", headers=analyst)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    assert cancelled.json()["cancelled_by"] == "test-analyst@gmail.com"
    assert cancelled.json()["expires_at"].endswith("Z")

    # Repeated cancellation returns conflict; decision after cancel also conflicts.
    repeat_cancel = api_client.post(f"/api/v1/approvals/{approval_id}/cancel", headers=analyst)
    assert repeat_cancel.status_code == 409
    assert repeat_cancel.json()["detail"] == "APPROVAL_NOT_CANCELLABLE"
    decide_after_cancel = api_client.post(
        f"/api/v1/approvals/{approval_id}/decision", headers=approver, json={"decision": "approve"}
    )
    assert decide_after_cancel.status_code == 409
    assert decide_after_cancel.json()["detail"] == "APPROVAL_NOT_PENDING"

    # Cancelled filter includes cancelled item and pending filter excludes it.
    cancelled_list = api_client.get("/api/v1/approvals", headers=approver, params={"status": "cancelled"})
    assert cancelled_list.status_code == 200
    assert any(item["approval_id"] == approval_id and item["status"] == "cancelled" for item in cancelled_list.json()["items"])
    pending_list = api_client.get("/api/v1/approvals", headers=approver, params={"status": "pending"})
    assert pending_list.status_code == 200
    assert all(item["approval_id"] != approval_id for item in pending_list.json()["items"])

    # Executing a cancelled approval denies cleanly.
    resumed = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request(approval_id=approval_id))
    assert resumed.status_code == 201
    assert resumed.json()["decision"] == "DENY"
    assert resumed.json()["reason_code"] == "APPROVAL_CANCELLED"

    # Requester can also cancel an approved-but-unconsumed approval.
    approved_pending = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request())
    approved_id = approved_pending.json()["approval_id"]
    assert api_client.post(
        f"/api/v1/approvals/{approved_id}/decision", headers=approver, json={"decision": "approve"}
    ).status_code == 200
    cancelled_approved = api_client.post(f"/api/v1/approvals/{approved_id}/cancel", headers=analyst)
    assert cancelled_approved.status_code == 200
    assert cancelled_approved.json()["status"] == "cancelled"


def test_approval_decision_audit_failure_returns_503_and_preserves_pending(api_client, api_app, api_tokens, monkeypatch):
    from permission_monitor.approvals import service as approval_service_module
    from permission_monitor.audit.chain import AuditChainStateError

    analyst = auth(api_tokens["analyst"])
    approver = auth(api_tokens["approver"])
    pending = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request())
    approval_id = pending.json()["approval_id"]

    def failing_append(*_args, **_kwargs):
        raise AuditChainStateError("Simulated audit chain unavailability")

    monkeypatch.setattr(approval_service_module, "append_event", failing_append)
    failed = api_client.post(
        f"/api/v1/approvals/{approval_id}/decision", headers=approver, json={"decision": "approve"}
    )
    assert failed.status_code == 503
    assert failed.json()["detail"] == "Approval service unavailable"

    failed_cancel = api_client.post(f"/api/v1/approvals/{approval_id}/cancel", headers=analyst)
    assert failed_cancel.status_code == 503

    with api_app.state.session_factory() as db:
        row = db.get(Approval, approval_id)
        assert row.status == "pending"
        assert row.decided_by is None


def test_expired_approval_reject_and_cancel_return_410_and_persist_expired(api_client, api_app, api_tokens):
    analyst = auth(api_tokens["analyst"])
    approver = auth(api_tokens["approver"])

    for endpoint_call in ("reject", "cancel"):
        approval_id = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request()).json()["approval_id"]
        with api_app.state.session_factory() as db:
            item = db.get(Approval, approval_id)
            item.expires_at = datetime.now(timezone.utc) - timedelta(seconds=2)
            db.commit()

        if endpoint_call == "reject":
            resp = api_client.post(
                f"/api/v1/approvals/{approval_id}/decision", headers=approver, json={"decision": "reject"}
            )
        else:
            resp = api_client.post(f"/api/v1/approvals/{approval_id}/cancel", headers=analyst)
        assert resp.status_code == 410
        assert resp.json()["detail"] == "APPROVAL_EXPIRED"

        with api_app.state.session_factory() as db:
            assert db.get(Approval, approval_id).status == "expired"


def test_unverified_or_suspended_identity_rejected_on_approval_endpoints(api_client, api_app, api_tokens):
    from sqlalchemy import select
    from permission_monitor.storage.models import User

    analyst = auth(api_tokens["analyst"])
    approver = auth(api_tokens["approver"])
    approval_id = api_client.post("/api/v1/tasks", headers=analyst, json=_email_request()).json()["approval_id"]

    with api_app.state.session_factory() as db:
        approver_user = db.scalar(select(User).where(User.email == "test-approver@gmail.com"))
        approver_user.account_status = "suspended"
        db.commit()
    try:
        denied = api_client.post(
            f"/api/v1/approvals/{approval_id}/decision", headers=approver, json={"decision": "approve"}
        )
        assert denied.status_code in {401, 403}
    finally:
        with api_app.state.session_factory() as db:
            approver_user = db.scalar(select(User).where(User.email == "test-approver@gmail.com"))
            approver_user.account_status = "active"
            db.commit()

