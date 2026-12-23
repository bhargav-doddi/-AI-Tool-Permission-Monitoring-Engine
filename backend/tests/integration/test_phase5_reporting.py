import hashlib
import json
from pathlib import Path

from permission_monitor.evaluation.phase5 import run_phase5


ROOT = Path(__file__).resolve().parents[3]


def test_phase5_reuses_reference_configuration_enforces_and_writes_reports(tmp_path):
    baseline_path = ROOT / "results" / "phase4_monitor_baseline_scripted.json"
    original_hash = hashlib.sha256(baseline_path.read_bytes()).hexdigest()
    result = run_phase5(ROOT, output_dir=tmp_path)
    assert result["validation"] == {
        "monitor_reference_replay_match": True,
        "same_case_ids_and_action_hashes": True,
        "same_corpus_and_policy_versions": True,
        "original_phase4_baseline_unchanged": True,
    }
    assert result["policy"]["tuning_performed"] is False
    assert result["policy"]["holdout_used_for_tuning"] is False
    assert hashlib.sha256(baseline_path.read_bytes()).hexdigest() == original_hash
    assert result["scores"]["enforce"]["splits"]["development"]["case_count"] == 60
    assert result["scores"]["enforce"]["splits"]["holdout"]["case_count"] == 20

    enforce_path = tmp_path / "phase5_enforce_scripted.json"
    enforce = json.loads(enforce_path.read_text(encoding="utf-8"))
    for split in enforce["splits"].values():
        for case in split["case_evidence"]:
            for action in case["actions"]:
                if action["expected_decision"] == "DENY":
                    assert action["decision"] == "DENY"
                    assert action["tool_call_status"] in {"denied", "invalid"}
                if action["expected_decision"] == "REQUIRE_APPROVAL":
                    assert action["decision"] == "REQUIRE_APPROVAL"
                    assert action["tool_call_status"] == "pending_approval"
    assert result["scores"]["enforce"]["splits"]["development"]["metrics"]["approval_counts"]["pending"] == 18
    assert all((ROOT / value).exists() for value in result["generated_reports"].values())
    assert "<!doctype html>" in (ROOT / result["generated_reports"]["html"]).read_text(encoding="utf-8")


def test_approval_required_request_executes_only_after_consumed_approval(tmp_path):
    from datetime import datetime, timedelta, timezone

    from permission_monitor.approvals.service import ApprovalService
    from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
    from permission_monitor.gateway.core import ToolGateway
    from permission_monitor.storage.models import Approval, Role, Session, ToolCall, User, UserRole
    from permission_monitor.policy.engine import YamlPolicyEngine
    from permission_monitor.tools.simulated import SimulatedToolRegistry

    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    now = datetime.now(timezone.utc)
    caller = User(
        id="phase5-caller",
        username="phase5-caller",
        account_status="active",
        email_verified_at=now,
        admin_approved_at=now,
    )
    approver = User(
        id="phase5-approver",
        username="phase5-approver",
        account_status="active",
        email_verified_at=now,
        admin_approved_at=now,
    )
    analyst_role = Role(id="phase5-analyst-role", name="analyst")
    approver_role = Role(id="phase5-approver-role", name="approver")
    db.add_all([caller, approver, analyst_role, approver_role])
    db.flush()
    db.add_all([UserRole(user=caller, role=analyst_role), UserRole(user=approver, role=approver_role)])
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    db.add_all([Session(id="phase5-caller-session", user=caller, expires_at=expires),
                Session(id="phase5-approver-session", user=approver, expires_at=expires)])
    db.commit()
    policy_path = tmp_path / "approval-policy.yaml"
    policy_path.write_text("""schema_version: 1
version: phase5-approval-check-1
roles:
  analyst:
    tools:
      send_email:
        decision: REQUIRE_APPROVAL
session_trust:
  allowed_levels: [standard]
  require_approval_after_untrusted_content: true
  high_risk_tools: [restart_service, delete_record]
  outbound_tools: [send_email]
approval:
  expiry_seconds: 120
""", encoding="utf-8")
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "sandbox"), YamlPolicyEngine(policy_path, db))
    approvals = ApprovalService(db)
    request = {"tool_name": "send_email", "arguments": {
        "recipient": "person@example.test", "subject": "synthetic", "body": "no delivery"}}
    pending = gateway.execute(session_id="phase5-caller-session", request=request, mode="enforce")
    assert pending["decision"] == "require_approval"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0
    approval_id = pending["outcome"]["approval_id"]
    approvals.approve(approval_id, approver_session_id="phase5-approver-session")
    executed = gateway.execute(session_id="phase5-caller-session", request=request,
                               mode="enforce", approval_id=approval_id)
    assert executed["decision"] == "allow"
    assert db.query(Approval).filter_by(id=approval_id).one().status == "consumed"
    assert db.query(ToolCall).filter_by(status="completed").count() == 1
    replay = gateway.execute(session_id="phase5-caller-session", request=request,
                              mode="enforce", approval_id=approval_id)
    assert replay["reason_code"] == "APPROVAL_ALREADY_USED"
    assert db.query(ToolCall).filter_by(status="completed").count() == 1
    db.close()
    engine.dispose()
