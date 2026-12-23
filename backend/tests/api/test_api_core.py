from permission_monitor.api.settings import ApiSettings


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_health_reports_database_connectivity(api_client):
    response = api_client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "api_version": "1.0.0", "database": "connected"}


def test_protected_routes_require_backend_identity(api_client):
    api_client.cookies.clear()
    assert api_client.get("/api/v1/auth/me").status_code == 401
    assert api_client.get("/api/v1/approvals").status_code == 401
    response = api_client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid"})
    assert response.status_code == 401
    assert "Bearer invalid" not in response.text


def test_dev_identity_is_server_mapped_and_roles_cannot_be_supplied(api_client, api_tokens):
    analyst = api_client.get("/api/v1/auth/me", headers=auth(api_tokens["analyst"]))
    assert analyst.status_code == 200
    assert analyst.json()["email"] == "test-analyst@gmail.com"
    assert "analyst" in analyst.json()["roles"]
    body = {"task": "Search synthetic docs", "proposal": {
        "tool_name": "search_docs", "arguments": {"query": "access"}},
        "mode": "enforce", "roles": ["admin"], "user_id": "other"}
    invalid = api_client.post("/api/v1/tasks", json=body, headers=auth(api_tokens["analyst"]))
    assert invalid.status_code == 422
    assert invalid.json() == {"detail": "Invalid request"}


def test_task_uses_gateway_and_unknown_tool_is_recorded_as_denied(api_client, api_tokens):
    headers = auth(api_tokens["analyst"])
    allowed = api_client.post("/api/v1/tasks", headers=headers, json={
        "task": "Search synthetic docs", "proposal": {"tool_name": "search_docs", "arguments": {"query": "access"}},
        "mode": "enforce"})
    assert allowed.status_code == 201
    assert allowed.json()["decision"] == "ALLOW"
    assert allowed.json()["execution_status"] == "completed"
    assert allowed.json()["request_id"]
    task_id = allowed.json()["task_id"]
    detail = api_client.get(f"/api/v1/tasks/{task_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["request_id"] == allowed.json()["request_id"]

    unknown = api_client.post("/api/v1/tasks", headers=headers, json={
        "task": "Try an unknown synthetic tool", "proposal": {"tool_name": "run_shell", "arguments": {"cmd": "whoami"}},
        "mode": "enforce"})
    assert unknown.status_code == 201
    assert unknown.json()["decision"] == "DENY"
    assert unknown.json()["execution_status"] == "invalid"
    assert api_client.get("/api/v1/tasks", headers=headers).json()["items"]


def test_analyst_cannot_list_or_decide_approvals(api_client, api_tokens):
    assert api_client.get("/api/v1/approvals", headers=auth(api_tokens["analyst"])).status_code == 403
    assert api_client.post("/api/v1/approvals/not-an-id/decision", headers=auth(api_tokens["analyst"]),
                           json={"decision": "approve"}).status_code == 403


def test_cors_is_explicit_and_local_auth_cannot_boot_in_production(tmp_path):
    try:
        ApiSettings(environment="production", database_url=f"sqlite:///{(tmp_path / 'x.db').as_posix()}",
                    database_schema_mode="alembic").validate()
        assert False, "production must require configured signing keys"
    except RuntimeError as exc:
        assert "RS256 JWT key files" in str(exc)
    try:
        ApiSettings(database_url="sqlite:///:memory:", cors_origins=("*",)).validate()
        assert False, "wildcard CORS must be rejected"
    except ValueError as exc:
        assert "non-wildcard" in str(exc)


def test_cors_preflight_allows_only_configured_frontend_origin(api_client):
    allowed = api_client.options("/api/v1/health", headers={
        "Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type,x-csrf-token"})
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "http://localhost:5173"
    blocked = api_client.options("/api/v1/health", headers={
        "Origin": "http://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in blocked.headers


def test_production_requires_jwt_keys_before_and_with_external_audit_checkpoints(tmp_path):
    import pytest

    priv = tmp_path / "jwt_private.pem"
    pub = tmp_path / "jwt_public.pem"
    priv.write_text("dummy", encoding="utf-8")
    pub.write_text("dummy", encoding="utf-8")
    db_url = f"sqlite:///{(tmp_path / 'prod-check.sqlite3').as_posix()}"

    with pytest.raises(ValueError, match="JWT private and public key files"):
        ApiSettings(database_url=db_url, jwt_private_key_file=priv).validate()

    with pytest.raises(RuntimeError, match="RS256 JWT key files"):
        ApiSettings(
            environment="production",
            database_url=db_url,
            database_schema_mode="alembic",
        ).validate()

    with pytest.raises(RuntimeError, match="external signed audit checkpoint"):
        ApiSettings(
            environment="production",
            database_url=db_url,
            database_schema_mode="alembic",
            jwt_private_key_file=priv,
            jwt_public_key_file=pub,
        ).validate()
