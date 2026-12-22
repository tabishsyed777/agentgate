from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest
from agentgate.api import create_app
from agentgate.clock import to_iso
from agentgate.executor import FakeExecutor
from agentgate.models import Effect
from agentgate.service import RateLimiter, Service
from agentgate.store import open_store
from fastapi.testclient import TestClient
from tests.conftest import PASSWORD, Env


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client: TestClient, username: str = "operator") -> str:
    response = client.post("/api/session/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return str(response.json()["csrf_token"])


# ------------------------------------------------------------------ sessions


def test_forged_cookie_is_rejected(client: TestClient, env: Env) -> None:
    _login(client)
    name = env.config.security.cookie_name
    value = client.cookies.get(name)
    assert value is not None
    client.cookies.set(name, value + "tampered")
    assert client.get("/api/me").status_code == 401


def test_revoked_session_is_rejected(client: TestClient, env: Env) -> None:
    csrf = _login(client)
    name = env.config.security.cookie_name
    captured = client.cookies.get(name)
    assert captured is not None
    assert client.delete("/api/session", headers={"X-CSRF-Token": csrf}).status_code == 204
    client.cookies.set(name, captured)
    assert client.get("/api/me").status_code == 401


# ------------------------------------------------------------------ ID tampering


def test_cross_org_policy_id_tampering(client: TestClient, env: Env) -> None:
    with open_store(env.db_path) as store, store.transaction(immediate=True):
        store.insert_policy(
            policy_id="pol_other_org",
            org_id="org_other",
            name="other",
            description="",
            priority=1,
            effect=Effect.ALLOW,
            tool_pattern="*",
            arg_rules=[],
            enabled=True,
            created_by=env.users["other_approver"].id,
            now=to_iso(env.clock.now()),
        )
    response = client.patch(
        "/api/policies/pol_other_org", headers=_bearer(env.tokens["admin"]), json={"priority": 2}
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_unknown_and_weird_request_ids_are_404(client: TestClient, env: Env) -> None:
    headers = _bearer(env.tokens["operator"])
    assert client.get("/api/requests/req_missing", headers=headers).status_code == 404
    assert client.get("/api/requests/..%2F..%2Fetc%2Fpasswd", headers=headers).status_code == 404
    assert client.get("/api/requests/'%20OR%201=1%20--", headers=headers).status_code == 404


# ------------------------------------------------------------------ injection


def test_sql_injection_attempts_are_data(client: TestClient, env: Env) -> None:
    payloads = ["' OR 1=1 --", "'; DROP TABLE requests; --", 'x" OR "1"="1']
    for payload in payloads:
        response = client.post(
            "/api/requests",
            headers={**_bearer(env.tokens["operator"]), "Idempotency-Key": payload},
            json={"tool": "fs.write", "args": {"note": payload}},
        )
        assert response.status_code == 201, response.text
        assert response.json()["args"]["note"] == payload
    listing = client.get("/api/requests", headers=_bearer(env.tokens["operator"]))
    assert listing.status_code == 200
    assert listing.json()["total"] == 3
    # a different user reusing the same key gets their own row
    other = client.post(
        "/api/requests",
        headers={
            **_bearer(env.tokens["operator2"]),
            "Idempotency-Key": payloads[0],
        },
        json={"tool": "fs.write", "args": {}},
    )
    assert other.status_code == 201
    assert (
        client.get("/api/requests", headers=_bearer(env.tokens["operator2"])).json()["total"] == 1
    )


def test_status_filter_rejects_injection(client: TestClient, env: Env) -> None:
    response = client.get(
        "/api/requests?status=PENDING%27%20OR%201=1%20--", headers=_bearer(env.tokens["operator"])
    )
    assert response.status_code == 422


# ------------------------------------------------------------------ XSS data


def test_xss_payload_is_stored_as_data(client: TestClient, env: Env) -> None:
    payload = "<script>alert(1)</script>"
    created = client.post(
        "/api/policies",
        headers=_bearer(env.tokens["admin"]),
        json={"name": payload, "priority": 5, "effect": "DENY", "tool_pattern": "x.*"},
    )
    assert created.status_code == 201
    assert created.json()["name"] == payload
    assert created.headers["content-type"].startswith("application/json")
    # tool names cannot carry markup at all
    bad_tool = client.post(
        "/api/requests",
        headers={**_bearer(env.tokens["operator"]), "Idempotency-Key": "xss"},
        json={"tool": payload, "args": {}},
    )
    assert bad_tool.status_code == 422


# ------------------------------------------------------------------ secrets in logs


def test_secrets_never_reach_logs(
    client: TestClient, env: Env, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    secret = "sk-live-supersecret123456"
    _login(client)
    response = client.post(
        "/api/requests",
        headers={
            **_bearer(env.tokens["operator"]),
            "Idempotency-Key": "log-secret",
            "X-CSRF-Token": "",
        },
        json={"tool": "fs.read", "args": {"path": "/sandbox/x", "password": secret}},
    )
    assert response.status_code == 201
    for record in caplog.records:
        dumped = str(record.__dict__)
        assert PASSWORD not in dumped
        assert secret not in dumped


# ------------------------------------------------------------------ rate limit


@pytest.fixture
def limited_client(env: Env) -> Iterator[TestClient]:
    service = Service(
        db_path=env.db_path,
        config=env.config,
        clock=env.clock,
        executor=FakeExecutor(),
        rate_limiter=RateLimiter(limit=1, clock=env.clock),
    )
    app = create_app(env.config, clock=env.clock, service=service)
    with TestClient(app) as client:
        yield client


def test_api_rate_limit_headers(limited_client: TestClient, env: Env) -> None:
    headers = _bearer(env.tokens["operator"])
    first = limited_client.post(
        "/api/requests",
        headers={**headers, "Idempotency-Key": "rl-1"},
        json={"tool": "fs.write", "args": {}},
    )
    assert first.status_code == 201
    second = limited_client.post(
        "/api/requests",
        headers={**headers, "Idempotency-Key": "rl-2"},
        json={"tool": "fs.write", "args": {}},
    )
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) >= 1
    assert second.json()["error"]["code"] == "rate_limited"
