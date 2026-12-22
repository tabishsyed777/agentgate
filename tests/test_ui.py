from __future__ import annotations

import itertools
import re
from html.parser import HTMLParser
from pathlib import Path

from agentgate.api import create_app
from agentgate.auth import create_user
from agentgate.config import Config, SecurityConfig
from agentgate.db import connect
from agentgate.migrate import up
from agentgate.models import ArgOp, ArgRule, Effect, PolicyIn, Role
from fastapi.testclient import TestClient
from tests.conftest import BASE_TIME, PASSWORD, Env, make_config

# ------------------------------------------------------------------ helpers


def _api_login(client: TestClient, username: str = "admin") -> str:
    response = client.post("/api/session/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return str(response.json()["csrf_token"])


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None, "page has no csrf token"
    return match.group(1)


_KEYS = itertools.count(1)


def _submit(
    env: Env,
    *,
    actor: str = "operator",
    tool: str = "fs.write",
    args: dict[str, object] | None = None,
    key: str | None = None,
) -> str:
    request, _ = env.service.submit(
        env.users[actor],
        tool=tool,
        args=args if args is not None else {"path": "/sandbox/x"},
        idempotency_key=key or f"ui-key-{next(_KEYS)}",
    )
    return request.id


def _page(client: TestClient, path: str) -> str:
    response = client.get(path)
    assert response.status_code == 200, (path, response.status_code, response.text[:300])
    return response.text


class Inspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.html_attrs: dict[str, str | None] = {}
        self.fields: list[tuple[str, dict[str, str | None]]] = []
        self.labels: list[str | None] = []
        self.inline_styles = 0
        self.inline_scripts = 0
        self.script_srcs: list[str] = []
        self._in_script = False
        self._script_buffer: list[str] = []
        self.main_count = 0
        self.th_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = dict(attrs)
        if tag == "html":
            self.html_attrs = data
        if tag in {"input", "select", "textarea"}:
            self.fields.append((tag, data))
        if tag == "label":
            self.labels.append(data.get("for"))
        if "style" in data:
            self.inline_styles += 1
        if tag == "main":
            self.main_count += 1
        if tag == "th":
            self.th_count += 1
        if tag == "script":
            self._in_script = True
            self._script_buffer = []
            if data.get("src"):
                self.script_srcs.append(str(data["src"]))

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            self._in_script = False
            if "".join(self._script_buffer).strip():
                self.inline_scripts += 1

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buffer.append(data)


def _inspect(html: str) -> Inspector:
    inspector = Inspector()
    inspector.feed(html)
    return inspector


def _assert_accessible(html: str) -> None:
    inspector = _inspect(html)
    assert inspector.html_attrs.get("lang") == "en"
    assert inspector.main_count == 1
    assert inspector.inline_styles == 0
    assert inspector.inline_scripts == 0
    labelled = {label for label in inspector.labels if label}
    for tag, attrs in inspector.fields:
        if attrs.get("type") in {"hidden", "submit", "button"}:
            continue
        assert attrs.get("id"), (tag, attrs)
        assert attrs["id"] in labelled, (tag, attrs)
    assert "/static/app.js" in inspector.script_srcs


# ------------------------------------------------------------------ login / session


def test_login_page(client: TestClient, env: Env) -> None:
    response = client.get("/login")
    assert response.status_code == 200
    html = response.text
    assert "Sign in" in html
    _assert_accessible(html)
    assert client.get("/login", headers={}).status_code == 200

    _api_login(client)
    redirected = client.get("/login")
    assert redirected.status_code == 303
    assert redirected.headers["location"] == "/requests"


def test_login_form_journey(client: TestClient) -> None:
    bad = client.post("/login", data={"username": "operator", "password": "wrong"})
    assert bad.status_code == 401
    assert "Invalid username or password" in bad.text

    good = client.post(
        "/login",
        data={"username": "operator", "password": PASSWORD, "next": "/requests"},
    )
    assert good.status_code == 303
    assert good.headers["location"] == "/requests"
    assert client.get("/requests").status_code == 200


def test_login_next_is_not_an_open_redirect(client: TestClient) -> None:
    response = client.post(
        "/login",
        data={
            "username": "operator",
            "password": PASSWORD,
            "next": "//evil.example/phish",
        },
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/requests"


def test_logout_requires_csrf_and_revokes(client: TestClient, env: Env) -> None:
    csrf = _api_login(client)
    missing = client.post("/logout", data={})
    assert missing.status_code == 403
    ok = client.post("/logout", data={"csrf_token": csrf})
    assert ok.status_code == 303
    assert ok.headers["location"] == "/login"
    assert client.get("/requests").status_code == 303


# ------------------------------------------------------------------ requests


def test_requests_requires_login(client: TestClient) -> None:
    response = client.get("/requests")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?next=")


def test_requests_empty_and_populated(client: TestClient, env: Env) -> None:
    _api_login(client, "operator2")
    empty = _page(client, "/requests")
    assert "No requests" in empty
    assert "data-loading-indicator" in empty
    assert "data-refresh" in empty
    _api_login(client, "operator")
    _submit(env, key="ui-list-1")
    populated = _page(client, "/requests")
    assert "fs.write" in populated
    assert "No requests" not in populated


def test_requests_filter_and_errors(client: TestClient, env: Env) -> None:
    _api_login(client, "approver")
    _submit(env, key="ui-filter-1")
    filtered = _page(client, "/requests?status=PENDING")
    assert "PENDING" in filtered
    unknown = client.get("/requests?status=NOPE")
    assert unknown.status_code == 400
    assert "Unknown status filter" in unknown.text
    bad_page = client.get("/requests?page=abc")
    assert bad_page.status_code == 400
    assert "Invalid page number" in bad_page.text


def test_requests_pagination(client: TestClient, env: Env) -> None:
    _api_login(client, "approver")
    for index in range(21):
        _submit(env, key=f"ui-page-{index}")
    first = _page(client, "/requests")
    assert "Next" in first
    assert "Page 1" in first
    second = _page(client, "/requests?page=2")
    assert "Previous" in second
    assert "Page 2" in second


# ------------------------------------------------------------------ detail


def test_detail_views_by_role(client: TestClient, env: Env) -> None:
    request_id = _submit(
        env,
        tool="fs.write",
        args={"path": "/sandbox/x", "api_key": "sk-live-abc123456789"},
        key="ui-detail",
    )
    _api_login(client, "operator")
    own = _page(client, f"/requests/{request_id}")
    assert "sk-live-abc123456789" in own
    assert re.search(r">\s*Cancel\s*<", own)
    assert not re.search(r">\s*Approve\s*<", own)
    _assert_accessible(own)

    client.post("/api/session")
    _api_login(client, "approver")
    staff = _page(client, f"/requests/{request_id}")
    assert "sk-live-abc123456789" not in staff
    assert "••••" in staff
    assert re.search(r">\s*Approve\s*<", staff)
    assert re.search(r">\s*Deny\s*<", staff)
    assert not re.search(r">\s*Cancel\s*<", staff)

    client.post("/api/session")
    _api_login(client, "admin")
    admin = _page(client, f"/requests/{request_id}")
    assert re.search(r">\s*Cancel\s*<", admin)


def test_detail_404s(client: TestClient) -> None:
    _api_login(client, "operator")
    missing = client.get("/requests/req_missing")
    assert missing.status_code == 404
    assert "Page not found" in missing.text or "request not found" in missing.text


# ------------------------------------------------------------------ actions


def test_approve_deny_execute_journey(client: TestClient, env: Env) -> None:
    request_id = _submit(env, key="ui-actions")
    csrf = _api_login(client, "approver")

    missing_csrf = client.post(f"/requests/{request_id}/approve", data={})
    assert missing_csrf.status_code == 403
    wrong_csrf = client.post(f"/requests/{request_id}/approve", data={"csrf_token": "wrong"})
    assert wrong_csrf.status_code == 403

    approved = client.post(
        f"/requests/{request_id}/approve",
        data={"csrf_token": csrf, "note": "ok"},
    )
    assert approved.status_code == 303
    assert approved.headers["location"].endswith("flash=approved")
    detail = _page(client, f"/requests/{request_id}?flash=approved")
    assert "Request approved." in detail
    assert "APPROVED" in detail
    assert re.search(r">\s*Execute\s*<", detail)

    executed = client.post(f"/requests/{request_id}/execute", data={"csrf_token": csrf})
    assert executed.status_code == 303
    assert executed.headers["location"].endswith("flash=executed")
    again = client.post(f"/requests/{request_id}/execute", data={"csrf_token": csrf})
    assert again.status_code == 409
    assert "cannot execute" in again.text


def test_deny_requires_note_in_form_journey(client: TestClient, env: Env) -> None:
    request_id = _submit(env, key="ui-deny")
    csrf = _api_login(client, "approver")
    rejected = client.post(f"/requests/{request_id}/deny", data={"csrf_token": csrf, "note": ""})
    assert rejected.status_code == 422
    assert "note" in rejected.text.lower()
    denied = client.post(
        f"/requests/{request_id}/deny",
        data={"csrf_token": csrf, "note": "unsafe"},
    )
    assert denied.status_code == 303
    assert "DENIED" in _page(client, f"/requests/{request_id}")


def test_unknown_action_is_404(client: TestClient, env: Env) -> None:
    request_id = _submit(env, key="ui-unknown")
    csrf = _api_login(client, "approver")
    response = client.post(f"/requests/{request_id}/explode", data={"csrf_token": csrf})
    assert response.status_code == 404


def test_execute_failure_redirects_with_flash(client: TestClient, env: Env) -> None:
    env.service.create_policy(
        env.users["admin"],
        PolicyIn(name="allow fail ui", priority=50, effect=Effect.ALLOW, tool_pattern="test.fail"),
    )
    request_id = _submit(env, tool="test.fail", args={}, key="ui-fail")
    csrf = _api_login(client, "approver")
    response = client.post(f"/requests/{request_id}/execute", data={"csrf_token": csrf})
    assert response.status_code == 303
    assert "flash=execute_failed" in response.headers["location"]
    page = _page(client, f"/requests/{request_id}?flash=execute_failed")
    assert "Execution failed" in page
    assert "EXECUTION_FAILED" in page


# ------------------------------------------------------------------ admin pages


def test_permission_denied_pages(client: TestClient, env: Env) -> None:
    _api_login(client, "operator")
    for path in ("/policies", "/audit", "/metrics"):
        response = client.get(path)
        assert response.status_code == 403, path
        assert "Permission denied" in response.text
        assert "admin role required" in response.text


def test_unauthenticated_admin_pages_redirect(client: TestClient) -> None:
    for path in ("/policies", "/audit", "/metrics"):
        response = client.get(path)
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login?next=")


def test_admin_pages_render(client: TestClient, env: Env) -> None:
    _api_login(client, "admin")
    for path in ("/policies", "/audit", "/metrics"):
        html = _page(client, path)
        _assert_accessible(html)


def test_policies_create_form(client: TestClient, env: Env) -> None:
    csrf = _api_login(client, "admin")
    html = _page(client, "/policies")
    assert "block shell" in html
    created = client.post(
        "/policies",
        data={
            "csrf_token": csrf,
            "name": "ui policy",
            "priority": "42",
            "effect": "DENY",
            "tool_pattern": "ui.*",
            "description": "made in the ui",
        },
    )
    assert created.status_code == 303
    assert "flash=policy_created" in created.headers["location"]
    assert "ui policy" in _page(client, "/policies?flash=policy_created")

    duplicate = client.post(
        "/policies",
        data={
            "csrf_token": csrf,
            "name": "ui policy",
            "priority": "1",
            "effect": "DENY",
            "tool_pattern": "ui.*",
        },
    )
    assert duplicate.status_code == 422
    assert "already exists" in duplicate.text

    bad_priority = client.post(
        "/policies",
        data={
            "csrf_token": csrf,
            "name": "bad priority",
            "priority": "not-a-number",
            "effect": "DENY",
            "tool_pattern": "ui.*",
        },
    )
    assert bad_priority.status_code == 422


def test_non_admin_cannot_post_policy(client: TestClient) -> None:
    csrf = _api_login(client, "approver")
    response = client.post(
        "/policies",
        data={
            "csrf_token": csrf,
            "name": "nope",
            "priority": "1",
            "effect": "ALLOW",
            "tool_pattern": "*",
        },
    )
    assert response.status_code == 403


def test_audit_verify_button(client: TestClient, env: Env) -> None:
    _api_login(client, "admin")
    page = _page(client, "/audit")
    assert "request_submitted" not in page  # no requests yet
    assert "session_login" in page
    valid = _page(client, "/audit?verify=1")
    assert "Audit chain valid" in valid
    conn = connect(env.db_path)
    try:
        conn.execute("UPDATE audit_events SET detail_json = '{\"x\": 1}' WHERE seq = 1")
    finally:
        conn.close()
    broken = _page(client, "/audit?verify=1")
    assert "BROKEN at sequence 1" in broken


def test_metrics_page(client: TestClient, env: Env) -> None:
    _api_login(client, "admin")
    empty = _page(client, "/metrics")
    assert "No requests yet" in empty
    _submit(env, key="ui-metrics")
    populated = _page(client, "/metrics")
    assert "No requests yet" not in populated
    assert "Submitted" in populated


def test_policies_empty_state(tmp_path: Path) -> None:
    db = tmp_path / "empty.db"
    up(db)
    config = make_config(db)
    conn = connect(db)
    try:
        conn.execute(
            "INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)",
            ("org_main", "Main", "2026-01-01T00:00:00+00:00"),
        )
        create_user(
            conn,
            org_id="org_main",
            username="admin",
            password=PASSWORD,
            role=Role.ADMIN,
            iterations=1000,
            now=BASE_TIME,
            min_password_length=8,
        )
    finally:
        conn.close()
    app = create_app(config)
    with TestClient(app) as client:
        response = client.post(
            "/api/session/login", json={"username": "admin", "password": PASSWORD}
        )
        assert response.status_code == 200
        html = _page(client, "/policies")
        assert "No policies" in html
        assert "Every request is denied" in html


# ------------------------------------------------------------------ static / security


def test_static_assets(client: TestClient) -> None:
    css = client.get("/static/app.css")
    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]
    js = client.get("/static/app.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert "data-loading-indicator" in js.text
    assert "data-refresh" in js.text
    assert client.get("/static/nope.css").status_code == 404


def test_security_headers(client: TestClient) -> None:
    response = client.get("/login")
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_xss_is_escaped(client: TestClient, env: Env) -> None:
    payload = "<script>alert(1)</script>"
    env.service.create_policy(
        env.users["admin"],
        PolicyIn(name=payload, priority=5, effect=Effect.DENY, tool_pattern="x.*"),
    )
    request_id = _submit(env, tool="fs.write", args={"note": payload}, key="ui-xss")
    csrf = _api_login(client, "admin")
    policies = _page(client, "/policies")
    assert payload not in policies
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in policies

    denied = client.post(
        f"/requests/{request_id}/deny",
        data={"csrf_token": csrf, "note": payload},
    )
    assert denied.status_code == 303
    detail = _page(client, f"/requests/{request_id}")
    assert payload not in detail
    assert "&lt;script&gt;" in detail


def test_404_page(client: TestClient) -> None:
    response = client.get("/nope")
    assert response.status_code == 404
    assert "Page not found" in response.text


def test_loading_and_error_state_markup(client: TestClient, env: Env) -> None:
    _api_login(client, "admin")
    html = _page(client, "/requests")
    assert "data-loading-indicator hidden" in html
    assert 'data-toast role="alert" hidden' in html
    assert 'form method="get" action="/requests" class="inline" data-loading' in html


def test_arg_rules_render_in_policy_table(client: TestClient, env: Env) -> None:
    env.service.create_policy(
        env.users["admin"],
        PolicyIn(
            name="with rules",
            priority=3,
            effect=Effect.REQUIRE_APPROVAL,
            tool_pattern="r.*",
            arg_rules=[ArgRule(field="path", op=ArgOp.PREFIX, value="/sandbox")],
        ),
    )
    _api_login(client, "admin")
    page = _page(client, "/policies")
    assert "with rules" in page
    assert "REQUIRE_APPROVAL" in page


def test_config_defaults_smoke(tmp_path: Path) -> None:
    config = Config(db_path=tmp_path / "x.db", security=SecurityConfig(secret="s"))
    assert config.app_name == "AgentGate"


def test_cancel_from_ui(client: TestClient, env: Env) -> None:
    request_id = _submit(env, key="ui-cancel")
    csrf = _api_login(client, "operator")
    response = client.post(f"/requests/{request_id}/cancel", data={"csrf_token": csrf})
    assert response.status_code == 303
    page = _page(client, f"/requests/{request_id}")
    assert "CANCELLED" in page
