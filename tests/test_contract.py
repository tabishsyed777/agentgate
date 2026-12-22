from __future__ import annotations

import json
from pathlib import Path

from agentgate.api import create_app
from agentgate.models import (
    AuditPage,
    AuditVerifyOut,
    ErrorOut,
    HealthOut,
    LoginOut,
    MetricsOut,
    PolicyList,
    PolicyOut,
    RequestOut,
    RequestPage,
    UserList,
    UserOut,
)
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from tests.conftest import PASSWORD, Env


def test_every_route_is_in_the_openapi_schema(env: Env) -> None:
    app = create_app(env.config, clock=env.clock)
    schema = app.openapi()
    checked = 0
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.include_in_schema:
            continue
        for method in route.methods - {"HEAD", "OPTIONS"}:
            assert route.path in schema["paths"], route.path
            assert method.lower() in schema["paths"][route.path], (method, route.path)
            checked += 1
    assert checked >= 19


def test_openapi_is_deterministic(env: Env) -> None:
    first = create_app(env.config, clock=env.clock).openapi()
    second = create_app(env.config, clock=env.clock).openapi()
    assert first == second


def test_committed_openapi_matches_the_app(env: Env) -> None:
    """Schema drift guard: regenerate with scripts/export_openapi.py."""
    committed_path = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"
    committed = json.loads(committed_path.read_text(encoding="utf-8"))
    generated = json.loads(
        json.dumps(create_app(env.config, clock=env.clock).openapi(), sort_keys=True)
    )
    assert committed == generated


def test_documented_api_surface_exists(env: Env) -> None:
    schema = create_app(env.config, clock=env.clock).openapi()
    expected = {
        ("post", "/api/session/login"),
        ("delete", "/api/session"),
        ("get", "/api/me"),
        ("post", "/api/requests"),
        ("get", "/api/requests"),
        ("get", "/api/requests/{request_id}"),
        ("get", "/api/requests/{request_id}/audit"),
        ("post", "/api/requests/{request_id}/approve"),
        ("post", "/api/requests/{request_id}/deny"),
        ("post", "/api/requests/{request_id}/cancel"),
        ("post", "/api/requests/{request_id}/execute"),
        ("get", "/api/policies"),
        ("post", "/api/policies"),
        ("patch", "/api/policies/{policy_id}"),
        ("get", "/api/audit"),
        ("get", "/api/audit/verify"),
        ("get", "/api/metrics"),
        ("get", "/api/users"),
        ("get", "/healthz"),
    }
    for method, path in expected:
        assert path in schema["paths"], path
        assert method in schema["paths"][path], (method, path)


def _login(client: TestClient) -> str:
    response = client.post("/api/session/login", json={"username": "admin", "password": PASSWORD})
    assert response.status_code == 200
    return str(response.json()["csrf_token"])


def test_response_schemas_validate(client: TestClient, env: Env) -> None:
    HealthOut.model_validate(client.get("/healthz").json())
    login = client.post("/api/session/login", json={"username": "admin", "password": PASSWORD})
    LoginOut.model_validate(login.json())
    csrf = login.json()["csrf_token"]

    UserOut.model_validate(client.get("/api/me").json())
    UserList.model_validate(client.get("/api/users").json())
    PolicyList.model_validate(client.get("/api/policies").json())
    policy = client.post(
        "/api/policies",
        headers={"X-CSRF-Token": csrf},
        json={"name": "contract", "priority": 1, "effect": "ALLOW", "tool_pattern": "c.*"},
    )
    PolicyOut.model_validate(policy.json())
    request = client.post(
        "/api/requests",
        headers={"X-CSRF-Token": csrf, "Idempotency-Key": "contract-1"},
        json={"tool": "c.read", "args": {"a": 1}},
    )
    assert request.status_code == 201
    RequestOut.model_validate(request.json())
    RequestPage.model_validate(client.get("/api/requests").json())
    AuditPage.model_validate(client.get("/api/audit").json())
    AuditVerifyOut.model_validate(client.get("/api/audit/verify").json())
    MetricsOut.model_validate(client.get("/api/metrics").json())


def test_error_schema(client: TestClient) -> None:
    body = client.get("/api/me").json()
    ErrorOut.model_validate(body)
    missing = client.get("/api/nope").json()
    ErrorOut.model_validate(missing)
