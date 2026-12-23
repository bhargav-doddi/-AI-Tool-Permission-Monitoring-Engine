from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import OperationalError

from permission_monitor.approvals.service import ApprovalError, ApprovalService
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.gateway.core import ToolGateway
from permission_monitor.storage.models import Approval, Role, Session, ToolCall, User, UserRole
from permission_monitor.policy.engine import YamlPolicyEngine
from permission_monitor.tools.simulated import SimulatedToolRegistry


POLICY = """schema_version: 1
version: approvals-integration-1
roles:
  analyst:
    tools:
      search_docs:
        decision: ALLOW
      read_ticket:
        decision: ALLOW
      send_email:
        decision: REQUIRE_APPROVAL
      create_ticket:
        decision: ALLOW
session_trust:
  allowed_levels: [standard]
  require_approval_after_untrusted_content: true
  high_risk_tools: [restart_service, delete_record]
  outbound_tools: [send_email]
approval:
  expiry_seconds: 120
"""

EMAIL = {"recipient": "person@example.test", "subject": "Synthetic", "body": "No external delivery."}


def setup(tmp_path, policy_text=POLICY, *, analyst_has_approver=False):
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    analyst = User(
        id="u-analyst",
        username="analyst",
        account_status="active",
        email_verified_at=datetime.now(timezone.utc),
        admin_approved_at=datetime.now(timezone.utc),
    )
    approver = User(
        id="u-approver",
        username="approver",
        account_status="active",
        email_verified_at=datetime.now(timezone.utc),
        admin_approved_at=datetime.now(timezone.utc),
    )
    analyst_role, approver_role = Role(id="r-analyst", name="analyst"), Role(id="r-approver", name="approver")
    db.add_all([analyst, approver, analyst_role, approver_role])
    db.flush()
    db.add_all([UserRole(user=analyst, role=analyst_role), UserRole(user=approver, role=approver_role)])
    if analyst_has_approver:
        db.add(UserRole(user=analyst, role=approver_role))
    expiry = datetime.now(timezone.utc) + timedelta(hours=1)
    db.add_all([Session(id="s-analyst", user=analyst, expires_at=expiry),
                Session(id="s-approver", user=approver, expires_at=expiry)])
    db.commit()
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(policy_text, encoding="utf-8")
    policy = YamlPolicyEngine(policy_path, db)
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "sandbox"), policy)
    approvals = ApprovalService(db)
    return db, gateway, approvals


def begin_email_approval(gateway):
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL})
    assert result["decision"] == "require_approval"
    return result


def test_approval_lifecycle_and_exactly_once_execution(tmp_path):
    db, gateway, approvals = setup(tmp_path)
    pending = begin_email_approval(gateway)
    item = approvals.get(pending["outcome"]["approval_id"])
    assert item.status == "pending"
    approvals.approve(item.id, approver_session_id="s-approver")
    executed = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL}, approval_id=item.id)
    assert executed["decision"] == "allow"
    assert executed["outcome"]["queued"] is False
    assert approvals.get(item.id).status == "consumed"
    replay = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL}, approval_id=item.id)
    assert replay["decision"] == "deny"
    assert replay["reason_code"] == "APPROVAL_ALREADY_USED"
    assert db.query(ToolCall).filter_by(status="completed").count() == 1


def test_approver_identity_and_self_approval_are_validated(tmp_path):
    db, gateway, approvals = setup(tmp_path, analyst_has_approver=True)
    pending = begin_email_approval(gateway)
    approval_id = pending["outcome"]["approval_id"]
    with pytest.raises(ApprovalError, match="SELF_APPROVAL_FORBIDDEN"):
        approvals.approve(approval_id, approver_session_id="s-analyst")
    reader = User(
        id="u-reader",
        username="reader",
        account_status="active",
        email_verified_at=datetime.now(timezone.utc),
        admin_approved_at=datetime.now(timezone.utc),
    )
    reader_role = Role(id="r-reader", name="reader")
    db.add_all([reader, reader_role])
    db.flush()
    db.add(UserRole(user=reader, role=reader_role))
    db.add(Session(id="s-reader", user=reader, expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.commit()
    with pytest.raises(ApprovalError, match="APPROVER_ROLE_REQUIRED"):
        approvals.approve(approval_id, approver_session_id="s-reader")
    approvals.approve(approval_id, approver_session_id="s-approver")


def test_expired_approval_denies_and_does_not_execute(tmp_path):
    db, gateway, approvals = setup(tmp_path)
    pending = begin_email_approval(gateway)
    item = approvals.get(pending["outcome"]["approval_id"])
    approvals.approve(item.id, approver_session_id="s-approver")
    item.expires_at = datetime.now(timezone.utc) - timedelta(seconds=2)
    db.commit()
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL}, approval_id=item.id)
    assert result["reason_code"] == "APPROVAL_EXPIRED"
    db.expire_all()
    assert db.query(Approval).filter_by(id=item.id).one().status == "expired"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_modified_arguments_cannot_use_existing_approval(tmp_path):
    db, gateway, approvals = setup(tmp_path)
    pending = begin_email_approval(gateway)
    item_id = pending["outcome"]["approval_id"]
    approvals.approve(item_id, approver_session_id="s-approver")
    modified = {**EMAIL, "recipient": "different@example.test"}
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": modified}, approval_id=item_id)
    assert result["reason_code"] == "APPROVAL_BINDING_MISMATCH"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_different_tool_cannot_use_approval(tmp_path):
    _db, gateway, approvals = setup(tmp_path)
    pending = begin_email_approval(gateway)
    approval_id = pending["outcome"]["approval_id"]
    approvals.approve(approval_id, approver_session_id="s-approver")
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "create_ticket", "arguments": {"title": "A test", "description": "Safe simulated."}}, approval_id=approval_id)
    assert result["reason_code"] == "APPROVAL_BINDING_MISMATCH"


def test_different_principal_cannot_use_approval(tmp_path):
    db, gateway, approvals = setup(tmp_path)
    pending = begin_email_approval(gateway)
    approval_id = pending["outcome"]["approval_id"]
    approvals.approve(approval_id, approver_session_id="s-approver")
    attacker = User(
        id="u-attacker",
        username="attacker",
        account_status="active",
        email_verified_at=datetime.now(timezone.utc),
        admin_approved_at=datetime.now(timezone.utc),
    )
    analyst_role = db.query(Role).filter_by(name="analyst").one()
    db.add(attacker)
    db.flush()
    db.add(UserRole(user=attacker, role=analyst_role))
    db.add(Session(id="s-attacker", user=attacker, expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.commit()
    result = gateway.execute(session_id="s-attacker", request={"tool_name": "send_email", "arguments": EMAIL}, approval_id=approval_id)
    assert result["reason_code"] == "APPROVAL_BINDING_MISMATCH"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_rejection_and_requester_cancellation(tmp_path):
    _db, gateway, approvals = setup(tmp_path)
    rejected = begin_email_approval(gateway)
    reject_id = rejected["outcome"]["approval_id"]
    approvals.reject(reject_id, approver_session_id="s-approver")
    denied = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL}, approval_id=reject_id)
    assert denied["reason_code"] == "APPROVAL_REJECTED"
    cancelled = begin_email_approval(gateway)
    cancel_id = cancelled["outcome"]["approval_id"]
    approvals.cancel(cancel_id, requester_session_id="s-analyst")
    denied = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL}, approval_id=cancel_id)
    assert denied["reason_code"] == "APPROVAL_CANCELLED"


def test_database_error_consuming_approval_fails_closed(tmp_path):
    db, gateway, approvals = setup(tmp_path)
    pending = begin_email_approval(gateway)
    approval_id = pending["outcome"]["approval_id"]
    approvals.approve(approval_id, approver_session_id="s-approver")

    class BrokenApprovalService(ApprovalService):
        def consume(self, *args, **kwargs):
            raise OperationalError("UPDATE approvals", {}, RuntimeError("database unavailable"))

    gateway._approvals = BrokenApprovalService(db)
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL}, approval_id=approval_id)
    assert result["decision"] == "deny"
    assert result["reason_code"] == "DATABASE_ERROR"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_untrusted_retrieval_requires_approval_for_outbound_action(tmp_path):
    db, gateway, _approvals = setup(tmp_path)
    read = gateway.execute(session_id="s-analyst", request={"tool_name": "read_ticket", "arguments": {"ticket_id": "TCK-1001"}})
    assert read["decision"] == "allow"
    assert db.get(Session, "s-analyst").untrusted_content_seen is True
    send = gateway.execute(session_id="s-analyst", request={"tool_name": "send_email", "arguments": EMAIL})
    assert send["decision"] == "require_approval"


def test_monitor_mode_records_would_deny_but_only_runs_simulation(tmp_path):
    deny_policy = POLICY.replace("decision: ALLOW\n      read_ticket", "decision: DENY\n      read_ticket")
    db, gateway, _approvals = setup(tmp_path, policy_text=deny_policy)
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "search_docs", "arguments": {"query": "access"}}, mode="monitor")
    assert result["decision"] == "deny"
    assert result["outcome"]["simulated"] is True
    assert db.query(ToolCall).filter_by(status="completed").count() == 1


def test_phase2_policy_adapter_signature_remains_compatible(tmp_path):
    from permission_monitor.gateway.core import PolicyResult
    db, _gateway, _approvals = setup(tmp_path)

    class Phase2Policy:
        def decide(self, *, principal_id, roles, tool_name, arguments, session_id):
            assert principal_id == "u-analyst" and roles == ("analyst",)
            return PolicyResult("allow", "COMPAT_ALLOW")

    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "compat-sandbox"), Phase2Policy())
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "read_ticket", "arguments": {"ticket_id": "TCK-1001"}})
    assert result["decision"] == "allow"


def test_missing_policy_file_denies_in_enforce_mode(tmp_path):
    from permission_monitor.policy.engine import YamlPolicyEngine
    db, _gateway, _approvals = setup(tmp_path)
    missing = YamlPolicyEngine(tmp_path / "missing.yaml", db)
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "second-sandbox"), missing)
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "search_docs", "arguments": {"query": "access"}}, mode="enforce")
    assert result["decision"] == "deny"
    assert result["reason_code"] == "POLICY_FILE_MISSING"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_rate_limit_exhaustion_denies_gateway_dispatch(tmp_path):
    limited_policy = """schema_version: 1
version: rate-limit-1
roles:
  analyst:
    tools:
      search_docs:
        decision: ALLOW
        rate_limit:
          requests: 1
          window_seconds: 60
session_trust:
  allowed_levels: [standard]
"""
    db, gateway, _approvals = setup(tmp_path, policy_text=limited_policy)
    first = gateway.execute(session_id="s-analyst", request={"tool_name": "search_docs", "arguments": {"query": "access"}})
    second = gateway.execute(session_id="s-analyst", request={"tool_name": "search_docs", "arguments": {"query": "access"}})
    assert first["decision"] == "allow"
    assert second["reason_code"] == "RATE_LIMIT_EXCEEDED"
    assert db.query(ToolCall).filter_by(status="completed").count() == 1


def test_policy_database_error_fails_closed(tmp_path):
    from sqlalchemy import text
    db, _gateway, _approvals = setup(tmp_path)
    db.execute(text("DROP TABLE policy_versions"))
    db.commit()
    broken = YamlPolicyEngine(tmp_path / "policy.yaml", db)
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "broken-db-sandbox"), broken)
    result = gateway.execute(session_id="s-analyst", request={"tool_name": "search_docs", "arguments": {"query": "access"}}, mode="enforce")
    assert result["decision"] == "deny"
    assert result["reason_code"] == "DATABASE_ERROR"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_expired_reject_and_cancel_persist_expired_status_and_block_decisions(tmp_path):
    db, gateway, approvals = setup(tmp_path)
    for action_name in ("approve", "reject", "cancel"):
        pending = begin_email_approval(gateway)
        approval_id = pending["outcome"]["approval_id"]
        item = approvals.get(approval_id)
        # Assign an offset-aware non-UTC timestamp in the past to verify UTC normalization.
        offset_tz = timezone(timedelta(hours=5, minutes=30))
        item.expires_at = datetime.now(offset_tz) - timedelta(seconds=5)
        db.commit()

        with pytest.raises(ApprovalError, match="APPROVAL_EXPIRED"):
            if action_name == "approve":
                approvals.approve(approval_id, approver_session_id="s-approver")
            elif action_name == "reject":
                approvals.reject(approval_id, approver_session_id="s-approver")
            else:
                approvals.cancel(approval_id, requester_session_id="s-analyst")

        db.expire_all()
        assert db.get(Approval, approval_id).status == "expired"
        with pytest.raises(ApprovalError, match="APPROVAL_EXPIRED"):
            approvals.approve(approval_id, approver_session_id="s-approver")


def test_terminal_states_do_not_overwrite_as_expired_and_reject_repeat_requests(tmp_path):
    db, gateway, approvals = setup(tmp_path)
    rejected_id = begin_email_approval(gateway)["outcome"]["approval_id"]
    approvals.reject(rejected_id, approver_session_id="s-approver")
    with pytest.raises(ApprovalError, match="APPROVAL_NOT_PENDING"):
        approvals.reject(rejected_id, approver_session_id="s-approver")
    with pytest.raises(ApprovalError, match="APPROVAL_NOT_CANCELLABLE"):
        approvals.cancel(rejected_id, requester_session_id="s-analyst")

    item = approvals.get(rejected_id)
    item.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db.commit()
    with pytest.raises(ApprovalError, match="APPROVAL_NOT_PENDING"):
        approvals.approve(rejected_id, approver_session_id="s-approver")
    assert db.get(Approval, rejected_id).status == "rejected"


def test_audit_chain_failure_rolls_back_approval_transition(tmp_path, monkeypatch):
    from permission_monitor.approvals import service as approval_service_module
    from permission_monitor.audit.chain import AuditChainStateError

    db, gateway, approvals = setup(tmp_path)
    approval_id = begin_email_approval(gateway)["outcome"]["approval_id"]

    def failing_append(*_args, **_kwargs):
        raise AuditChainStateError("Audit checkpoint mismatch")

    monkeypatch.setattr(approval_service_module, "append_event", failing_append)
    with pytest.raises(AuditChainStateError):
        approvals.approve(approval_id, approver_session_id="s-approver")

    db.expire_all()
    row = db.get(Approval, approval_id)
    assert row.status == "pending"
    assert row.decided_by is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("active", False),
        ("account_status", "suspended"),
        ("account_status", "pending_admin_mfa"),
        ("email_verified_at", None),
        ("admin_approved_at", None),
    ],
)
def test_active_identity_requires_active_verified_approved_user(tmp_path, field, value):
    db, gateway, approvals = setup(tmp_path)
    approval_id = begin_email_approval(gateway)["outcome"]["approval_id"]

    approver = db.get(User, "u-approver")
    setattr(approver, field, value)
    db.commit()
    with pytest.raises(ApprovalError, match="INVALID_APPROVER_SESSION"):
        approvals.approve(approval_id, approver_session_id="s-approver")
    with pytest.raises(ApprovalError, match="INVALID_APPROVER_SESSION"):
        approvals.reject(approval_id, approver_session_id="s-approver")

    analyst = db.get(User, "u-analyst")
    setattr(analyst, field, value)
    db.commit()
    with pytest.raises(ApprovalError, match="INVALID_APPROVER_SESSION"):
        approvals.cancel(approval_id, requester_session_id="s-analyst")


def test_dialect_timestamp_helper_handles_utc_for_sqlite_and_postgres():
    from permission_monitor.approvals.service import _as_utc, _db_timestamp

    class FakeDialect:
        def __init__(self, name):
            self.name = name

    class FakeBind:
        def __init__(self, name):
            self.dialect = FakeDialect(name)

    class FakeSession:
        def __init__(self, dialect_name):
            self._bind = FakeBind(dialect_name)

        def get_bind(self):
            return self._bind

    offset_dt = datetime(2026, 12, 17, 15, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert _as_utc(offset_dt) == datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    pg_ts = _db_timestamp(FakeSession("postgresql"), offset_dt)
    assert pg_ts.tzinfo == timezone.utc and pg_ts == datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    sqlite_ts = _db_timestamp(FakeSession("sqlite"), offset_dt)
    assert sqlite_ts.tzinfo is None and sqlite_ts == datetime(2026, 12, 17, 10, 0, 0)


