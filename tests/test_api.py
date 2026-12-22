from __future__ import annotations

import itertools
from pathlib import Path

from agentgate.api import create_app
from agentgate.config import Config
from fastapi.testclient import TestClient
from tests.conftest import PASSWORD, Env


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client: TestClient, username: str, password: str = PASSWORD) -> str:
    response = client.post("/api/session/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return str(response.json()["csrf_token"])


_KEYS = itertools.count(1)


def _submit(
    env: Env, client: TestClient, *, tool: str = "fs.write", args: dict[str, object] | None = None
) -> dict[str, object]:
    response = client.post(
        "/api/requests",
        headers={**_bearer(env.tokens["operator"]), "Idempotency-Key": f"api-{next(_KEYS)}"},
        json={"tool": tool, "args": args if args is not None else {"path": "/sandbox/x"}},
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


# ------------------------------------------------------------------ basics


def test_health(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["db"] == "ok"
    assert body["version"] == "1.0.0"


def test_unauthenticated_requests_are_401(client: TestClient) -> None:
    for method, path in (
        ("get", "/api/me"),
        ("get", "/api/requests"),
        ("get", "/api/policies"),
        ("get", "/api/audit"),
        ("get", "/api/metrics"),
        ("post", "/api/requests"),
    ):
        response = getattr(client, method)(path)
        assert response.status_code == 401, (method, path, response.text)
        assert response.json()["error"]["code"] == "unauthorized"


def test_login_me_logout(client: TestClient) -> None:
    csrf = _login(client, "operator")
    response = client.get("/api/me")
    assert response.status_code == 200
    assert response.json()["username"] == "operator"

    logout = client.delete("/api/session", headers={"X-CSRF-Token": csrf})
    assert logout.status_code == 204
    assert client.get("/api/me").status_code == 401


def test_login_sets_hardened_cookie(client: TestClient) -> None:
    response = client.post(
        "/api/session/login", json={"username": "operator", "password": PASSWORD}
    )
    cookie = response.headers.get("set-cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=lax" in cookie or "SameSite=Lax" in cookie
    assert "Path=/" in cookie


def test_login_wrong_password(client: TestClient) -> None:
    response = client.post("/api/session/login", json={"username": "operator", "password": "nope"})
    assert response.status_code == 401


def test_bearer_auth(client: TestClient, env: Env) -> None:
    response = client.get("/api/me", headers=_bearer(env.tokens["admin"]))
    assert response.status_code == 200
    assert response.json()["role"] == "admin"


def test_invalid_bearer(client: TestClient) -> None:
    assert client.get("/api/me", headers=_bearer("nope")).status_code == 401


# ------------------------------------------------------------------ submission


def test_submit_and_replay(client: TestClient, env: Env) -> None:
    headers = {**_bearer(env.tokens["operator"]), "Idempotency-Key": "replay-1"}
    body = {"tool": "fs.write", "args": {"path": "/sandbox/x"}}
    first = client.post("/api/requests", headers=headers, json=body)
    assert first.status_code == 201
    assert first.headers["location"].startswith("/api/requests/req_")
    second = client.post("/api/requests", headers=headers, json=body)
    assert second.status_code == 200
    assert second.json()["id"] == first.json()["id"]


def test_submit_requires_idempotency_key(client: TestClient, env: Env) -> None:
    response = client.post(
        "/api/requests",
        headers=_bearer(env.tokens["operator"]),
        json={"tool": "fs.write", "args": {}},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_submit_validation(client: TestClient, env: Env) -> None:
    headers = {**_bearer(env.tokens["operator"]), "Idempotency-Key": "v-1"}
    for body in (
        {"tool": "bad tool!", "args": {}},
        {"tool": "fs.write", "args": {}, "unknown": 1},
        {"args": {}},
        {"tool": "fs.write", "args": "not-an-object"},
        {"tool": "fs.write", "args": {}, "ttl_seconds": 5},
    ):
        response = client.post("/api/requests", headers=headers, json=body)
        assert response.status_code == 422, (body, response.text)
        assert response.json()["error"]["code"] == "validation_error"


def test_submit_wrong_role(client: TestClient, env: Env) -> None:
    response = client.post(
        "/api/requests",
        headers={**_bearer(env.tokens["approver"]), "Idempotency-Key": "role-1"},
        json={"tool": "fs.write", "args": {}},
    )
    assert response.status_code == 403


def test_csrf_required_for_cookie_posts(client: TestClient) -> None:
    csrf = _login(client, "operator")
    body = {"tool": "fs.write", "args": {"path": "/sandbox/x"}}
    missing = client.post("/api/requests", headers={"Idempotency-Key": "csrf-1"}, json=body)
    assert missing.status_code == 403
    wrong = client.post(
        "/api/requests",
        headers={"Idempotency-Key": "csrf-2", "X-CSRF-Token": "wrong"},
        json=body,
    )
    assert wrong.status_code == 403
    ok = client.post(
        "/api/requests",
        headers={"Idempotency-Key": "csrf-3", "X-CSRF-Token": csrf},
        json=body,
    )
    assert ok.status_code == 201


def test_bearer_posts_do_not_need_csrf(client: TestClient, env: Env) -> None:
    response = client.post(
        "/api/requests",
        headers={**_bearer(env.tokens["operator"]), "Idempotency-Key": "no-csrf"},
        json={"tool": "fs.write", "args": {}},
    )
    assert response.status_code == 201


# ------------------------------------------------------------------ decisions


def test_full_approval_and_execution_flow(client: TestClient, env: Env) -> None:
    request = _submit(env, client)
    request_id = request["id"]

    forbidden = client.post(
        f"/api/requests/{request_id}/approve", headers=_bearer(env.tokens["operator"])
    )
    assert forbidden.status_code == 403

    approved = client.post(
        f"/api/requests/{request_id}/approve",
        headers=_bearer(env.tokens["approver"]),
        json={"note": "fine"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "APPROVED"
    assert approved.json()["decided_by"] == env.users["approver"].id

    forbidden_exec = client.post(
        f"/api/requests/{request_id}/execute", headers=_bearer(env.tokens["operator"])
    )
    assert forbidden_exec.status_code == 403

    executed = client.post(
        f"/api/requests/{request_id}/execute", headers=_bearer(env.tokens["approver"])
    )
    assert executed.status_code == 200
    assert executed.json()["status"] == "EXECUTED"
    assert executed.json()["execution_result"] is not None

    again = client.post(
        f"/api/requests/{request_id}/execute", headers=_bearer(env.tokens["approver"])
    )
    assert again.status_code == 409


def test_deny_validation_and_effect(client: TestClient, env: Env) -> None:
    request_id = _submit(env, client)["id"]
    empty = client.post(
        f"/api/requests/{request_id}/deny",
        headers=_bearer(env.tokens["approver"]),
        json={"note": ""},
    )
    assert empty.status_code == 422
    denied = client.post(
        f"/api/requests/{request_id}/deny",
        headers=_bearer(env.tokens["approver"]),
        json={"note": "unsafe"},
    )
    assert denied.status_code == 200
    assert denied.json()["status"] == "DENIED"


def test_cancel_flow(client: TestClient, env: Env) -> None:
    request_id = _submit(env, client)["id"]
    response = client.post(
        f"/api/requests/{request_id}/cancel", headers=_bearer(env.tokens["operator"])
    )
    assert response.status_code == 200
    assert response.json()["status"] == "CANCELLED"


# ------------------------------------------------------------------ scoping / IDOR


def test_idor_protection(client: TestClient, env: Env) -> None:
    request_id = _submit(env, client)["id"]
    assert (
        client.get(
            f"/api/requests/{request_id}", headers=_bearer(env.tokens["operator"])
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/requests/{request_id}", headers=_bearer(env.tokens["operator2"])
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/requests/{request_id}", headers=_bearer(env.tokens["other_approver"])
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/requests/{request_id}", headers=_bearer(env.tokens["approver"])
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/requests/{request_id}/audit", headers=_bearer(env.tokens["operator2"])
        ).status_code
        == 404
    )


def test_list_scoping(client: TestClient, env: Env) -> None:
    _submit(env, client, tool="fs.write", args={"a": 1})
    _submit(env, client, tool="fs.write", args={"a": 2})
    own = client.get("/api/requests", headers=_bearer(env.tokens["operator"])).json()
    assert own["total"] == 2
    other = client.get("/api/requests", headers=_bearer(env.tokens["operator2"])).json()
    assert other["total"] == 0
    approver = client.get("/api/requests", headers=_bearer(env.tokens["approver"])).json()
    assert approver["total"] == 2
    assert set(approver) == {"items", "total", "limit", "offset"}


def test_list_query_validation(client: TestClient, env: Env) -> None:
    headers = _bearer(env.tokens["admin"])
    assert client.get("/api/requests?limit=0", headers=headers).status_code == 422
    assert client.get("/api/requests?limit=201", headers=headers).status_code == 422
    assert client.get("/api/requests?offset=-1", headers=headers).status_code == 422
    assert client.get("/api/requests?status=NOPE", headers=headers).status_code == 422


def test_request_audit_endpoint(client: TestClient, env: Env) -> None:
    request_id = _submit(env, client)["id"]
    response = client.get(
        f"/api/requests/{request_id}/audit", headers=_bearer(env.tokens["operator"])
    )
    assert response.status_code == 200
    assert response.json()["items"][0]["event_type"] == "request_submitted"


# ------------------------------------------------------------------ policies / admin


def test_policies_api_permissions(client: TestClient, env: Env) -> None:
    for token in (env.tokens["operator"], env.tokens["approver"]):
        assert client.get("/api/policies", headers=_bearer(token)).status_code == 403
    admin = _bearer(env.tokens["admin"])
    listed = client.get("/api/policies", headers=admin)
    assert listed.status_code == 200
    assert len(listed.json()["items"]) == 3
    created = client.post(
        "/api/policies",
        headers=admin,
        json={
            "name": "api policy",
            "priority": 5,
            "effect": "DENY",
            "tool_pattern": "x.*",
            "arg_rules": [{"field": "a", "op": "prefix", "value": "/x"}],
        },
    )
    assert created.status_code == 201
    assert created.json()["version"] == 1
    duplicate = client.post(
        "/api/policies",
        headers=admin,
        json={"name": "api policy", "priority": 5, "effect": "DENY", "tool_pattern": "x.*"},
    )
    assert duplicate.status_code == 409
    invalid = client.post(
        "/api/policies",
        headers=admin,
        json={
            "name": "bad",
            "priority": 5,
            "effect": "DENY",
            "tool_pattern": "x.*",
            "arg_rules": [{"field": "a", "op": "regex", "value": "("}],
        },
    )
    assert invalid.status_code == 422
    patched = client.patch(
        f"/api/policies/{created.json()['id']}", headers=admin, json={"enabled": False}
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False
    assert patched.json()["version"] == 2


def test_audit_metrics_users_api(client: TestClient, env: Env) -> None:
    admin = _bearer(env.tokens["admin"])
    audit = client.get("/api/audit", headers=admin)
    assert audit.status_code == 200
    assert audit.json()["total"] >= 3
    verify = client.get("/api/audit/verify", headers=admin)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    metrics = client.get("/api/metrics", headers=admin)
    assert metrics.status_code == 200
    assert metrics.json()["submitted"] == 0
    users = client.get("/api/users", headers=admin)
    assert users.status_code == 200
    assert len(users.json()["items"]) == 4
    for path in ("/api/audit", "/api/audit/verify", "/api/metrics", "/api/users"):
        assert client.get(path, headers=_bearer(env.tokens["approver"])).status_code == 403


# ------------------------------------------------------------------ errors / limits


def test_unknown_api_route_is_json_404(client: TestClient) -> None:
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_payload_too_large(client: TestClient, env: Env) -> None:
    response = client.post(
        "/api/requests",
        headers={**_bearer(env.tokens["operator"]), "Idempotency-Key": "big"},
        content=b"x" * 1_000_001,
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


def test_database_unavailable(tmp_path: Path) -> None:
    app = create_app(Config(db_path=tmp_path))  # a directory is not a database file
    with TestClient(app) as broken:
        health = broken.get("/healthz")
        assert health.status_code == 503
        assert health.json()["db"] == "error"
        login = broken.post("/api/session/login", json={"username": "x", "password": "y"})
        assert login.status_code == 503
        assert login.json()["error"]["code"] == "database_unavailable"


def test_request_id_header(client: TestClient) -> None:
    response = client.get("/healthz", headers={"X-Request-ID": "my-id"})
    assert response.headers["X-Request-ID"] == "my-id"
    generated = client.get("/healthz")
    assert len(generated.headers["X-Request-ID"]) == 32
