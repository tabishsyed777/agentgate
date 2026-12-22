from __future__ import annotations

import itertools
import json
from typing import Any

import pytest
from agentgate.db import connect
from agentgate.errors import (
    Conflict,
    ExecutorError,
    Forbidden,
    NotFound,
    RateLimited,
    Unauthorized,
    ValidationError,
)
from agentgate.executor import FakeExecutor
from agentgate.logging import REDACTED
from agentgate.models import Action, Effect, PolicyIn, PolicyPatch, RequestStatus, Role
from agentgate.service import RateLimiter, Service
from tests.conftest import PASSWORD, Env

_KEYS = itertools.count(1)


def _key() -> str:
    return f"key-{next(_KEYS)}"


def _submit(
    env: Env,
    *,
    actor: str = "operator",
    tool: str = "fs.write",
    args: dict[str, Any] | None = None,
    ttl: int | None = None,
    idempotency_key: str | None = None,
) -> Any:
    request, _ = env.service.submit(
        env.users[actor],
        tool=tool,
        args=args if args is not None else {"path": "/sandbox/x"},
        idempotency_key=idempotency_key or _key(),
        ttl_seconds=ttl,
    )
    return request


def _allow(env: Env, pattern: str, name: str = "allow") -> None:
    env.service.create_policy(
        env.users["admin"],
        PolicyIn(name=f"{name}-{pattern}", priority=50, effect=Effect.ALLOW, tool_pattern=pattern),
    )


# ------------------------------------------------------------------ submission


def test_submit_requires_approval(env: Env) -> None:
    request = _submit(env)
    assert request.status is RequestStatus.PENDING
    assert request.initial_decision is Effect.REQUIRE_APPROVAL
    assert request.risk_score == 30
    assert request.matched_policy_id is not None


def test_submit_auto_allow(env: Env) -> None:
    request = _submit(env, tool="fs.read", args={"path": "/sandbox/a.txt"})
    assert request.status is RequestStatus.APPROVED
    assert request.initial_decision is Effect.ALLOW


def test_submit_default_deny(env: Env) -> None:
    request = _submit(env, tool="http.get", args={"url": "https://example.com"})
    assert request.status is RequestStatus.DENIED
    assert request.initial_decision is Effect.DENY
    assert request.decision_reason == "no matching policy"


def test_submit_policy_deny(env: Env) -> None:
    request = _submit(env, tool="shell.run", args={"command": "ls"})
    assert request.status is RequestStatus.DENIED
    assert request.matched_policy_id is not None


def test_idempotent_replay(env: Env) -> None:
    first, created = env.service.submit(
        env.users["operator"], tool="fs.write", args={"path": "/sandbox/a"}, idempotency_key="same"
    )
    second, created_again = env.service.submit(
        env.users["operator"], tool="fs.write", args={"path": "/sandbox/a"}, idempotency_key="same"
    )
    assert created is True
    assert created_again is False
    assert first.id == second.id
    page = env.service.list_requests(env.users["operator"])
    assert page.total == 1


def test_idempotent_replay_with_different_args_returns_original(env: Env) -> None:
    first, _ = env.service.submit(
        env.users["operator"], tool="fs.write", args={"path": "/sandbox/a"}, idempotency_key="k"
    )
    second, created = env.service.submit(
        env.users["operator"], tool="fs.read", args={"path": "/sandbox/b"}, idempotency_key="k"
    )
    assert created is False
    assert second.id == first.id
    assert second.tool == "fs.write"


@pytest.mark.parametrize("bad_key", ["", "a" * 129, "line\nbreak", "héllo"])
def test_idempotency_key_validation(env: Env, bad_key: str) -> None:
    with pytest.raises(ValidationError):
        env.service.submit(env.users["operator"], tool="fs.write", args={}, idempotency_key=bad_key)


def test_args_size_limit(env: Env) -> None:
    with pytest.raises(ValidationError, match="serialized characters"):
        env.service.submit(
            env.users["operator"],
            tool="fs.write",
            args={"x": "a" * 10001},
            idempotency_key=_key(),
        )


def test_args_depth_limit(env: Env) -> None:
    nested: dict[str, Any] = {}
    cursor = nested
    for _ in range(10):
        child: dict[str, Any] = {}
        cursor["a"] = child
        cursor = child
    with pytest.raises(ValidationError, match="nesting"):
        env.service.submit(
            env.users["operator"], tool="fs.write", args=nested, idempotency_key=_key()
        )


def test_args_must_be_json(env: Env) -> None:
    with pytest.raises(ValidationError, match="JSON-serializable"):
        env.service.submit(
            env.users["operator"],
            tool="fs.write",
            args={"x": object()},
            idempotency_key=_key(),
        )


def test_ttl_validation(env: Env) -> None:
    with pytest.raises(ValidationError, match="ttl_seconds"):
        env.service.submit(
            env.users["operator"], tool="fs.write", args={}, idempotency_key=_key(), ttl_seconds=30
        )
    with pytest.raises(ValidationError, match="ttl_seconds"):
        env.service.submit(
            env.users["operator"],
            tool="fs.write",
            args={},
            idempotency_key=_key(),
            ttl_seconds=604801,
        )


def test_rate_limit(env: Env) -> None:
    service = Service(
        db_path=env.db_path,
        config=env.config,
        clock=env.clock,
        executor=FakeExecutor(),
        rate_limiter=RateLimiter(limit=2, clock=env.clock),
    )
    service.submit(env.users["operator"], tool="fs.write", args={}, idempotency_key="r1")
    service.submit(env.users["operator"], tool="fs.write", args={}, idempotency_key="r2")
    with pytest.raises(RateLimited) as excinfo:
        service.submit(env.users["operator"], tool="fs.write", args={}, idempotency_key="r3")
    assert excinfo.value.retry_after >= 1


# ------------------------------------------------------------------ scoping


def test_get_scope(env: Env) -> None:
    request = _submit(env)
    assert env.service.get(env.users["operator"], request.id).id == request.id
    assert env.service.get(env.users["approver"], request.id).id == request.id
    assert env.service.get(env.users["admin"], request.id).id == request.id
    with pytest.raises(NotFound):
        env.service.get(env.users["operator2"], request.id)
    with pytest.raises(NotFound):
        env.service.get(env.users["other_approver"], request.id)
    with pytest.raises(NotFound):
        env.service.get(env.users["operator"], "req_missing")


def test_list_scope(env: Env) -> None:
    _submit(env)
    _submit(env, actor="operator2")
    assert env.service.list_requests(env.users["operator"]).total == 1
    assert env.service.list_requests(env.users["operator2"]).total == 1
    assert env.service.list_requests(env.users["approver"]).total == 2
    assert env.service.list_requests(env.users["other_approver"]).total == 0
    filtered = env.service.list_requests(env.users["approver"], status=RequestStatus.PENDING)
    assert filtered.total == 2
    paged = env.service.list_requests(env.users["approver"], limit=1, offset=1)
    assert paged.total == 2
    assert len(paged.items) == 1


def test_redaction_by_viewer(env: Env) -> None:
    request = _submit(
        env,
        tool="fs.read",
        args={
            "path": "/sandbox/creds",
            "api_key": "sk-live-abc123456789",
            "nested": {"token": "t"},
        },
    )
    own = env.service.get(env.users["operator"], request.id)
    assert own.args["api_key"] == "sk-live-abc123456789"
    for viewer in ("approver", "admin"):
        seen = env.service.get(env.users[viewer], request.id)
        assert seen.args["api_key"] == REDACTED
        assert seen.args["nested"] == {"token": REDACTED}
        assert seen.args["path"] == "/sandbox/creds"


def test_audit_detail_has_no_secret(env: Env) -> None:
    request = _submit(env, tool="fs.read", args={"path": "/sandbox/x", "password": "hunter2"})
    audit = env.service.request_audit(env.users["admin"], request.id)
    dumped = json.dumps([event.detail for event in audit.items])
    assert "hunter2" not in dumped
    assert "args_digest" in dumped


# ------------------------------------------------------------------ decisions


def test_approve_permissions_and_effect(env: Env) -> None:
    request = _submit(env)
    with pytest.raises(Forbidden):
        env.service.decide(env.users["operator"], request.id, Action.APPROVE)
    with pytest.raises(NotFound):
        env.service.decide(env.users["other_approver"], request.id, Action.APPROVE)
    approved = env.service.decide(
        env.users["approver"], request.id, Action.APPROVE, note="looks fine"
    )
    assert approved.status is RequestStatus.APPROVED
    assert approved.decided_by == env.users["approver"].id
    assert approved.decided_at is not None
    assert approved.decision_note == "looks fine"


def test_deny_requires_note(env: Env) -> None:
    request = _submit(env)
    with pytest.raises(ValidationError):
        env.service.decide(env.users["approver"], request.id, Action.DENY, note="")
    with pytest.raises(ValidationError):
        env.service.decide(env.users["approver"], request.id, Action.DENY, note=None)
    denied = env.service.decide(env.users["approver"], request.id, Action.DENY, note="unsafe")
    assert denied.status is RequestStatus.DENIED


def test_approve_note_too_long(env: Env) -> None:
    request = _submit(env)
    with pytest.raises(ValidationError):
        env.service.decide(env.users["approver"], request.id, Action.APPROVE, note="x" * 501)


def test_cancel_permissions(env: Env) -> None:
    request = _submit(env)
    # another operator cannot even see it (no existence leak)
    with pytest.raises(NotFound):
        env.service.decide(env.users["operator2"], request.id, Action.CANCEL)
    # an approver can see it but is neither requester nor admin
    with pytest.raises(Forbidden):
        env.service.decide(env.users["approver"], request.id, Action.CANCEL)
    cancelled = env.service.decide(env.users["operator"], request.id, Action.CANCEL)
    assert cancelled.status is RequestStatus.CANCELLED


def test_admin_can_cancel_anyones_request(env: Env) -> None:
    request = _submit(env)
    assert (
        env.service.decide(env.users["admin"], request.id, Action.CANCEL).status
        is RequestStatus.CANCELLED
    )


def test_illegal_transitions(env: Env) -> None:
    request = _submit(env)
    env.service.decide(env.users["approver"], request.id, Action.APPROVE)
    with pytest.raises(Conflict):
        env.service.decide(env.users["approver"], request.id, Action.APPROVE)
    with pytest.raises(Conflict):
        env.service.decide(env.users["operator"], request.id, Action.CANCEL)
    denied = _submit(env, tool="shell.run", args={"command": "ls"})
    with pytest.raises(Conflict):
        env.service.execute(env.users["approver"], denied.id)


def test_expire_action_is_not_a_user_action(env: Env) -> None:
    request = _submit(env)
    with pytest.raises(ValidationError):
        env.service.decide(env.users["admin"], request.id, Action.EXPIRE)


# ------------------------------------------------------------------ execution


def test_execute_flow(env: Env) -> None:
    request = _submit(env)
    with pytest.raises(Conflict):
        env.service.execute(env.users["approver"], request.id)
    env.service.decide(env.users["approver"], request.id, Action.APPROVE)
    executed = env.service.execute(env.users["approver"], request.id)
    assert executed.status is RequestStatus.EXECUTED
    assert executed.executed_at is not None
    assert executed.execution_result is not None
    with pytest.raises(Conflict):
        env.service.execute(env.users["approver"], request.id)


def test_execute_failure_is_recorded_and_raised(env: Env) -> None:
    _allow(env, "test.fail")
    request = _submit(env, tool="test.fail", args={})
    assert request.status is RequestStatus.APPROVED
    with pytest.raises(ExecutorError):
        env.service.execute(env.users["approver"], request.id)
    stored = env.service.get(env.users["approver"], request.id)
    assert stored.status is RequestStatus.EXECUTION_FAILED
    assert stored.execution_error == "simulated executor failure"


def test_execute_permissions(env: Env) -> None:
    request = _submit(env)
    env.service.decide(env.users["approver"], request.id, Action.APPROVE)
    with pytest.raises(Forbidden):
        env.service.execute(env.users["operator"], request.id)
    with pytest.raises(NotFound):
        env.service.execute(env.users["other_approver"], request.id)


# ------------------------------------------------------------------ expiry


def test_lazy_expiry(env: Env) -> None:
    request = _submit(env, ttl=60)
    env.clock.advance(61)
    expired = env.service.get(env.users["approver"], request.id)
    assert expired.status is RequestStatus.EXPIRED
    with pytest.raises(Conflict):
        env.service.decide(env.users["approver"], request.id, Action.APPROVE)


def test_expire_command(env: Env) -> None:
    _submit(env, ttl=60)
    _submit(env, ttl=60)
    env.clock.advance(61)
    assert env.service.expire() == 2
    assert env.service.expire() == 0


def test_expiry_of_approved_request(env: Env) -> None:
    request = _submit(env)
    env.service.decide(env.users["approver"], request.id, Action.APPROVE)
    env.clock.advance(3601)
    assert env.service.get(env.users["approver"], request.id).status is RequestStatus.EXPIRED


# ------------------------------------------------------------------ identity


def test_login_and_logout(env: Env) -> None:
    user, csrf, cookie = env.service.login(username="operator", password=PASSWORD)
    assert user.username == "operator"
    assert csrf
    session = env.service.session_from_cookie(cookie)
    assert session is not None
    assert session.user.id == user.id
    env.service.logout(session)
    assert env.service.session_from_cookie(cookie) is None


def test_login_wrong_password(env: Env) -> None:
    with pytest.raises(Unauthorized):
        env.service.login(username="operator", password="wrong")


def test_api_token_auth(env: Env) -> None:
    user = env.service.user_from_token(env.tokens["approver"])
    assert user is not None
    assert user.role is Role.APPROVER
    assert env.service.user_from_token("nope") is None


def test_me(env: Env) -> None:
    me = env.service.me(env.users["admin"])
    assert me.role is Role.ADMIN
    assert me.org_id == "org_main"


def test_list_users_permissions(env: Env) -> None:
    users = env.service.list_users(env.users["admin"])
    assert {user.username for user in users} == {"admin", "approver", "operator", "operator2"}
    with pytest.raises(Forbidden):
        env.service.list_users(env.users["operator"])


# ------------------------------------------------------------------ policies


def test_policy_create_permissions_and_duplicates(env: Env) -> None:
    payload = PolicyIn(name="new policy", priority=5, effect=Effect.DENY, tool_pattern="x.*")
    with pytest.raises(Forbidden):
        env.service.create_policy(env.users["operator"], payload)
    created = env.service.create_policy(env.users["admin"], payload)
    assert created.name == "new policy"
    with pytest.raises(Conflict):
        env.service.create_policy(env.users["admin"], payload)


def test_policy_validation(env: Env) -> None:
    with pytest.raises(ValidationError):
        env.service.create_policy(
            env.users["admin"],
            PolicyIn(name="bad glob", priority=1, effect=Effect.ALLOW, tool_pattern="bad pattern"),
        )
    with pytest.raises(ValidationError):
        env.service.create_policy(
            env.users["admin"],
            PolicyIn(
                name="bad regex",
                priority=1,
                effect=Effect.ALLOW,
                tool_pattern="x.*",
                arg_rules=[{"field": "a", "op": "regex", "value": "("}],
            ),
        )


def test_policy_update(env: Env) -> None:
    created = env.service.create_policy(
        env.users["admin"],
        PolicyIn(name="updatable", priority=5, effect=Effect.DENY, tool_pattern="x.*"),
    )
    updated = env.service.update_policy(
        env.users["admin"], created.id, PolicyPatch(priority=7, enabled=False)
    )
    assert updated.priority == 7
    assert updated.enabled is False
    assert updated.version == created.version + 1
    with pytest.raises(ValidationError):
        env.service.update_policy(env.users["admin"], created.id, PolicyPatch())
    with pytest.raises(NotFound):
        env.service.update_policy(env.users["admin"], "pol_missing", PolicyPatch(priority=1))
    with pytest.raises(Forbidden):
        env.service.update_policy(env.users["approver"], created.id, PolicyPatch(priority=1))


def test_policy_update_duplicate_name(env: Env) -> None:
    env.service.create_policy(
        env.users["admin"],
        PolicyIn(name="first", priority=1, effect=Effect.ALLOW, tool_pattern="a.*"),
    )
    second = env.service.create_policy(
        env.users["admin"],
        PolicyIn(name="second", priority=1, effect=Effect.ALLOW, tool_pattern="b.*"),
    )
    with pytest.raises(Conflict):
        env.service.update_policy(env.users["admin"], second.id, PolicyPatch(name="first"))


def test_policy_list_permissions(env: Env) -> None:
    assert len(env.service.list_policies(env.users["admin"])) == 3
    with pytest.raises(Forbidden):
        env.service.list_policies(env.users["approver"])


# ------------------------------------------------------------------ audit / metrics


def test_audit_verify_and_tamper(env: Env) -> None:
    _submit(env)
    with pytest.raises(Forbidden):
        env.service.verify_audit(env.users["operator"])
    assert env.service.verify_audit(env.users["admin"]).valid
    conn = connect(env.db_path)
    try:
        conn.execute("UPDATE audit_events SET detail_json = ? WHERE seq = 1", ('{"x": 1}',))
    finally:
        conn.close()
    result = env.service.verify_audit(env.users["admin"])
    assert not result.valid
    assert result.first_broken_seq == 1


def test_audit_list_permissions(env: Env) -> None:
    page = env.service.list_audit(env.users["admin"])
    assert page.total == len(page.items)
    with pytest.raises(Forbidden):
        env.service.list_audit(env.users["approver"])


def test_metrics_permissions(env: Env) -> None:
    assert env.service.metrics(env.users["admin"]).submitted == 0
    with pytest.raises(Forbidden):
        env.service.metrics(env.users["operator"])


def test_login_unknown_user_same_error(env: Env) -> None:
    with pytest.raises(Unauthorized) as wrong:
        env.service.login(username="operator", password="wrong")
    with pytest.raises(Unauthorized) as unknown:
        env.service.login(username="ghost", password="wrong")
    assert str(wrong.value) == str(unknown.value)
