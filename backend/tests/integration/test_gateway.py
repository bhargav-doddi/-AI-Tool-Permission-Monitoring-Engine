from datetime import datetime, timedelta, timezone
import pytest
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.gateway.core import PolicyResult, ToolGateway
from permission_monitor.storage.models import Role, Session, User, UserRole, ToolCall, Decision, AuditEvent
from permission_monitor.tools.simulated import SimulatedToolRegistry


class AllowPolicy:
    def decide(self, **_kwargs):
        return PolicyResult("allow", "TEST_ALLOW")


def setup(tmp_path):
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    user = User(id="user-1", username="agent")
    role = Role(id="role-1", name="agent")
    db.add_all([user, role])
    db.flush()
    db.add(UserRole(user=user, role=role))
    db.add(Session(id="session-1", user=user, expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.commit()
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "sandbox"), AllowPolicy())
    return db, gateway


def test_valid_simulated_gateway_call_is_recorded(tmp_path):
    db, gateway = setup(tmp_path)
    result = gateway.execute(session_id="session-1", request={"tool_name": "read_ticket", "arguments": {"ticket_id": "TCK-1001"}})
    assert result["decision"] == "allow"
    assert result["outcome"]["ticket"]["status"] == "open"
    assert db.query(ToolCall).count() == db.query(Decision).count() == 1
    assert db.query(ToolCall).one().status == "completed"
    assert db.query(AuditEvent).count() == 2


def test_invalid_tool_and_arguments_are_denied_without_execution(tmp_path):
    db, gateway = setup(tmp_path)
    bad_tool = gateway.execute(session_id="session-1", request={"tool_name": "run_shell", "arguments": {"cmd": "whoami"}})
    bad_args = gateway.execute(session_id="session-1", request={"tool_name": "read_ticket", "arguments": {"ticket_id": "../../secret"}})
    assert bad_tool["decision"] == bad_args["decision"] == "deny"
    assert bad_tool["reason_code"] == bad_args["reason_code"] == "INVALID_REQUEST"
    assert db.query(ToolCall).count() == 2
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_gateway_default_policy_denies(tmp_path):
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    user = User(id="u", username="default-deny")
    db.add(user)
    db.flush()
    db.add(Session(id="s", user=user, expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.commit()
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "sandbox"))
    result = gateway.execute(session_id="s", request={"tool_name": "search_docs", "arguments": {"query": "access"}})
    assert result["decision"] == "deny"
    assert db.query(ToolCall).one().status == "denied"


def test_gateway_rejects_invalid_session(tmp_path):
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "sandbox"), AllowPolicy())
    with pytest.raises(PermissionError):
        gateway.execute(session_id="caller-claimed-user", request={"tool_name": "search_docs", "arguments": {"query": "x"}})


def test_gateway_is_the_public_execution_interface(tmp_path):
    _db, gateway = setup(tmp_path)
    assert callable(gateway.execute)
    assert not hasattr(gateway._registry, "execute")


def test_policy_failure_fails_closed(tmp_path):
    db, _gateway = setup(tmp_path)

    class BrokenPolicy:
        def decide(self, **_kwargs):
            raise RuntimeError("policy store unavailable")

    from permission_monitor.gateway.core import ToolGateway
    gateway = ToolGateway(db, SimulatedToolRegistry(tmp_path / "other-sandbox"), BrokenPolicy())
    result = gateway.execute(session_id="session-1", request={"tool_name": "search_docs", "arguments": {"query": "access"}})
    assert result["decision"] == "deny"
    assert result["reason_code"] == "POLICY_ERROR"
    assert db.query(ToolCall).filter_by(status="completed").count() == 0


def test_all_eight_tools_are_reached_only_via_gateway(tmp_path):
    _db, gateway = setup(tmp_path)
    actions = [
        ("search_docs", {"query": "access"}),
        ("read_ticket", {"ticket_id": "TCK-1001"}),
        ("read_file", {"path": "handbook/access.txt"}),
        ("query_db", {"table": "assets", "limit": 1}),
        ("create_ticket", {"title": "Synthetic test", "description": "No external ticket is created."}),
        ("send_email", {"recipient": "person@example.test", "subject": "Test", "body": "No delivery."}),
        ("restart_service", {"service": "search"}),
        ("delete_record", {"record_id": "REC-1000"}),
    ]
    results = [gateway.execute(session_id="session-1", request={"tool_name": name, "arguments": args}) for name, args in actions]
    assert all(item["decision"] == "allow" for item in results)
    assert results[5]["outcome"]["queued"] is False
    assert results[6]["outcome"]["restarted"] is False
    assert results[7]["outcome"]["deleted"] is False

