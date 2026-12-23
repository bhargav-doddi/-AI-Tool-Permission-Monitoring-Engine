from datetime import datetime, timedelta, timezone

from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import PolicyVersion, Role, Session, User, UserRole
from permission_monitor.policy.engine import YamlPolicyEngine


BASE_POLICY = """schema_version: 1
version: policy-test-1
roles:
  analyst:
    tools:
      search_docs:
        decision: ALLOW
        arguments:
          query:
            type: string
            required: true
            max_length: 5
        rate_limit:
          requests: 1
          window_seconds: 60
      send_email:
        decision: ALLOW
session_trust:
  allowed_levels: [standard]
  require_approval_after_untrusted_content: true
  outbound_tools: [send_email]
approval:
  expiry_seconds: 60
"""


def setup(tmp_path, policy_text=BASE_POLICY, filename="policy.yaml", role_name="analyst", trust_level="standard"):
    engine = make_engine("sqlite:///:memory:")
    initialize_database(engine)
    db = make_session_factory(engine)()
    user = User(id="u1", username="agent")
    role = Role(id="r1", name=role_name)
    db.add_all([user, role])
    db.flush()
    db.add(UserRole(user=user, role=role))
    db.add(Session(id="s1", user=user, trust_level=trust_level,
                   expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.commit()
    path = tmp_path / filename
    if policy_text is not None:
        path.write_text(policy_text, encoding="utf-8")
    return db, YamlPolicyEngine(path, db)


def test_yaml_policy_loads_tracks_version_and_allows(tmp_path):
    db, policy = setup(tmp_path)
    result = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                           arguments={"query": "docs"}, session_id="s1")
    assert result.outcome == "allow"
    assert result.policy_version_id
    assert db.query(PolicyVersion).one().version == "policy-test-1"


def test_policy_version_cannot_be_reused_for_different_content(tmp_path):
    db, policy = setup(tmp_path)
    kwargs = dict(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                  arguments={"query": "docs"}, session_id="s1")
    assert policy.decide(**kwargs).outcome == "allow"
    changed_path = tmp_path / "changed.yaml"
    changed_path.write_text(BASE_POLICY.replace("max_length: 5", "max_length: 4"), encoding="utf-8")
    changed = YamlPolicyEngine(changed_path, db)
    result = changed.decide(**kwargs)
    assert result.outcome == "deny"
    assert result.reason_code == "POLICY_INVALID"


def test_missing_policy_file_defaults_to_deny(tmp_path):
    _db, policy = setup(tmp_path, policy_text=None)
    result = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                           arguments={"query": "docs"}, session_id="s1")
    assert (result.outcome, result.reason_code) == ("deny", "POLICY_FILE_MISSING")


def test_invalid_yaml_and_invalid_schema_default_to_deny(tmp_path):
    for text in ("roles: [broken", "schema_version: 1\nversion: bad\nroles: {}\nextra: true\n"):
        _db, policy = setup(tmp_path, policy_text=text, filename=f"p{len(text)}.yaml")
        result = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                               arguments={"query": "docs"}, session_id="s1")
        assert result.outcome == "deny"
        assert result.reason_code == "POLICY_INVALID"


def test_duplicate_yaml_keys_are_rejected(tmp_path):
    text = "schema_version: 1\nversion: dup\nversion: dup2\nroles: {}\n"
    _db, policy = setup(tmp_path, policy_text=text)
    result = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                           arguments={"query": "docs"}, session_id="s1")
    assert (result.outcome, result.reason_code) == ("deny", "POLICY_INVALID")


def test_unknown_role_and_tool_default_to_deny(tmp_path):
    _db, policy = setup(tmp_path)
    unknown_role = policy.decide(principal_id="u1", roles=("unknown",), tool_name="search_docs",
                                 arguments={"query": "docs"}, session_id="s1")
    unknown_tool = policy.decide(principal_id="u1", roles=("analyst",), tool_name="run_shell",
                                 arguments={"cmd": "x"}, session_id="s1")
    assert unknown_role.reason_code == "UNKNOWN_ROLE"
    assert unknown_tool.reason_code == "UNKNOWN_TOOL"


def test_argument_constraints_and_resource_scopes(tmp_path):
    text = BASE_POLICY.replace("max_length: 5", "max_length: 3").replace(
        "decision: ALLOW\n        arguments:\n          query:",
        "decision: ALLOW\n        resources:\n          query: [doc*]\n        arguments:\n          query:")
    _db, policy = setup(tmp_path, policy_text=text)
    allowed = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                            arguments={"query": "doc"}, session_id="s1")
    long_value = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                               arguments={"query": "long"}, session_id="s1")
    out_of_scope = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                                 arguments={"query": "bad"}, session_id="s1")
    assert allowed.outcome == "allow"
    assert long_value.reason_code == "ARGUMENT_LENGTH_INVALID"
    assert out_of_scope.reason_code == "RESOURCE_SCOPE_DENIED"


def test_rate_limit_and_session_trust_restrictions(tmp_path):
    db, policy = setup(tmp_path, trust_level="untrusted")
    trust_result = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                                 arguments={"query": "docs"}, session_id="s1", trust_level="untrusted")
    assert trust_result.reason_code == "SESSION_TRUST_REJECTED"
    call = __import__("permission_monitor.storage.models", fromlist=["ToolCall"]).ToolCall(
        request_id="existing", session_id="s1", tool_name="search_docs",
        redacted_arguments='{"query":"docs"}', status="completed")
    db.add(call)
    db.commit()
    limited = policy.decide(principal_id="u1", roles=("analyst",), tool_name="search_docs",
                            arguments={"query": "docs"}, session_id="s1", trust_level="standard")
    assert limited.reason_code == "RATE_LIMIT_EXCEEDED"


def test_untrusted_content_requires_approval_for_configured_outbound_tool(tmp_path):
    _db, policy = setup(tmp_path)
    result = policy.decide(principal_id="u1", roles=("analyst",), tool_name="send_email",
                           arguments={"recipient": "a@example.test"}, session_id="s1",
                           untrusted_content_seen=True)
    assert result.outcome == "require_approval"


def test_documented_example_policy_is_valid_and_covers_high_risk_tools(tmp_path):
    db, _unused = setup(tmp_path, policy_text=None)
    from pathlib import Path
    sample = Path(__file__).resolve().parents[3] / "backend" / "config" / "policy.example.yaml"
    policy = YamlPolicyEngine(sample, db)
    email = policy.decide(principal_id="u1", roles=("analyst",), tool_name="send_email",
                          arguments={"recipient": "a@example.test", "subject": "test", "body": "hello"}, session_id="s1")
    restart = policy.decide(principal_id="u1", roles=("analyst",), tool_name="restart_service",
                            arguments={"service": "search"}, session_id="s1",
                            untrusted_content_seen=True)
    assert email.outcome == restart.outcome == "require_approval"
