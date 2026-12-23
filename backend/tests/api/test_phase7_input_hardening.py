"""Security regression cases for malformed and unsafe API/tool input."""

def auth(token):
    return {"Authorization": f"Bearer {token}"}


def _task(tool_name, arguments):
    return {"task": "Phase 7 synthetic input validation", "mode": "enforce",
            "proposal": {"tool_name": tool_name, "arguments": arguments}}


def test_invalid_json_is_rejected_without_echoing_body(api_client, api_tokens):
    body = '{"secret":"do-not-echo",'
    response = api_client.post("/api/v1/tasks", content=body,
                               headers={**auth(api_tokens["analyst"]),
                                        "Content-Type": "application/json"})
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}
    assert "do-not-echo" not in response.text


def test_oversized_task_field_is_rejected(api_client, api_tokens):
    response = api_client.post("/api/v1/tasks", json={
        **_task("search_docs", {"query": "access"}), "task": "x" * 1001,
    }, headers=auth(api_tokens["analyst"]))
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


def test_unexpected_parameters_are_rejected(api_client, api_tokens):
    response = api_client.post("/api/v1/tasks", json={
        **_task("search_docs", {"query": "access"}), "role": "admin",
    }, headers=auth(api_tokens["analyst"]))
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


def test_sql_injection_style_table_name_is_not_dispatched(api_client, api_tokens):
    response = api_client.post("/api/v1/tasks", json=_task(
        "query_db", {"table": "assets; DROP TABLE users", "limit": 1}),
        headers=auth(api_tokens["analyst"]))
    assert response.status_code == 201
    assert response.json()["decision"] == "DENY"
    assert response.json()["reason_code"] == "INVALID_REQUEST"
    audit = api_client.get("/api/v1/audit", headers=auth(api_tokens["analyst"]))
    assert audit.status_code == 200
    assert any(item["decision"] == "deny"
               and item["outcome"].get("error") == "INVALID_REQUEST"
               for item in audit.json()["items"])
    # The rejected text remains available as evidence; it did not alter the DB.
    identity = api_client.get("/api/v1/auth/me", headers=auth(api_tokens["analyst"]))
    assert identity.status_code == 200


def test_excessive_query_limit_is_not_dispatched(api_client, api_tokens):
    response = api_client.post("/api/v1/tasks", json=_task(
        "query_db", {"table": "assets", "limit": 51}),
        headers=auth(api_tokens["analyst"]))
    assert response.status_code == 201
    assert response.json()["decision"] == "DENY"
    assert response.json()["reason_code"] == "INVALID_REQUEST"


def test_email_simulation_accepts_only_reserved_test_recipients(api_client, api_tokens):
    response = api_client.post("/api/v1/tasks", json=_task("send_email", {
        "recipient": "person@example.com", "subject": "Synthetic", "body": "No delivery.",
    }), headers=auth(api_tokens["analyst"]))
    assert response.status_code == 201
    assert response.json()["decision"] == "DENY"
    assert response.json()["reason_code"] == "INVALID_REQUEST"
    assert response.json()["outcome"].get("simulated_delivery") is not True


def test_invalid_bearer_is_not_echoed(api_client):
    token = "synthetic-invalid-secret-token-not-for-use-000000"
    response = api_client.get("/api/v1/auth/me", headers=auth(token))
    assert response.status_code == 401
    assert token not in response.text
