from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from agentgate.audit import append_event, verify_chain
from agentgate.db import transaction
from agentgate.errors import Conflict
from agentgate.logging import REDACTED, redact_args
from agentgate.models import Action, ArgRule, Effect, RequestStatus
from agentgate.policies import evaluate
from agentgate.state_machine import is_allowed, is_terminal, resolve
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

NOW = datetime(2026, 1, 1, tzinfo=UTC)


# ------------------------------------------------------------------ state machine


@given(st.lists(st.sampled_from(list(Action)), max_size=12))
@settings(max_examples=40, deadline=None)
def test_state_machine_never_executes_without_approval(actions: list[Action]) -> None:
    status = RequestStatus.PENDING
    for action in actions:
        if is_terminal(status):
            assert not is_allowed(status, action)
            continue
        try:
            target = resolve(status, action)
        except Conflict:
            continue
        if action is Action.EXECUTE:
            assert status is RequestStatus.APPROVED
            assert target in (RequestStatus.EXECUTED, RequestStatus.EXECUTION_FAILED)
        status = target


# ------------------------------------------------------------------ policy engine


@dataclass(frozen=True)
class Policy:
    id: str
    priority: int
    effect: Effect
    tool_pattern: str
    arg_rules: list[ArgRule] = field(default_factory=list)
    enabled: bool = True
    name: str = "p"


_effects = st.sampled_from(list(Effect))
_patterns = st.sampled_from(["*", "fs.*", "http.get", "db.*", "fs.read"])
_tools = st.sampled_from(["fs.read", "fs.write", "http.get", "db.query", "shell.run"])
_args = st.dictionaries(st.sampled_from(["path", "url", "sql"]), st.text(max_size=20), max_size=3)


@st.composite
def _policy_lists(draw: st.DrawFn) -> list[Policy]:
    count = draw(st.integers(min_value=0, max_value=6))
    ids = draw(
        st.lists(st.text(min_size=1, max_size=8), min_size=count, max_size=count, unique=True)
    )
    return [
        Policy(
            id=ids[index],
            priority=draw(st.integers(min_value=0, max_value=10)),
            effect=draw(_effects),
            tool_pattern=draw(_patterns),
            enabled=draw(st.booleans()),
        )
        for index in range(count)
    ]


@given(policies=_policy_lists(), tool=_tools, args=_args, shuffle_seed=st.integers())
@settings(max_examples=60, deadline=None)
def test_evaluation_is_order_independent(
    policies: list[Policy], tool: str, args: dict[str, Any], shuffle_seed: int
) -> None:
    import random

    shuffled = list(policies)
    random.Random(shuffle_seed).shuffle(shuffled)
    assert evaluate(policies, tool, args) == evaluate(shuffled, tool, args)


@given(policies=_policy_lists(), tool=_tools, args=_args)
@settings(max_examples=40, deadline=None)
def test_evaluation_is_deterministic(
    policies: list[Policy], tool: str, args: dict[str, Any]
) -> None:
    assert evaluate(policies, tool, args) == evaluate(policies, tool, args)


def test_no_allow_without_an_allowing_policy() -> None:
    policies = [
        Policy(id="a", priority=1, effect=Effect.DENY, tool_pattern="*"),
        Policy(id="b", priority=2, effect=Effect.REQUIRE_APPROVAL, tool_pattern="*"),
    ]
    assert evaluate(policies, "fs.read", {}) is not None
    assert evaluate(policies, "fs.read", {}).effect is not Effect.ALLOW


@given(tool=_tools, args=_args)
@settings(max_examples=20, deadline=None)
def test_empty_policy_set_always_denies(tool: str, args: dict[str, Any]) -> None:
    assert evaluate([], tool, args).effect is Effect.DENY


# ------------------------------------------------------------------ redaction


_json_scalar = st.one_of(
    st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False), st.text(max_size=20)
)
_json_value = st.recursive(
    _json_scalar,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(st.text(max_size=10), children, max_size=3),
    ),
    max_leaves=10,
)


@given(value=_json_value)
@settings(max_examples=40, deadline=None)
def test_redaction_output_is_json_serializable(value: Any) -> None:
    json.dumps(redact_args(value))


@given(value=_json_value)
@settings(max_examples=30, deadline=None)
def test_secret_keys_are_always_redacted(value: Any) -> None:
    for key in ("password", "api_key", "Authorization", "client_secret", "token"):
        assert redact_args({key: value})[key] == REDACTED


# ------------------------------------------------------------------ audit chain


@given(details=st.lists(st.text(max_size=20), min_size=1, max_size=5))
@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_audit_chain_always_verifies_after_appends(
    conn: sqlite3.Connection, details: list[str]
) -> None:
    with transaction(conn, immediate=True):
        for detail in details:
            append_event(
                conn,
                event_id=f"aud_{uuid.uuid4().hex}",
                org_id="org_x",
                actor_id=None,
                event_type="property",
                subject_type="request",
                subject_id="req_x",
                detail={"detail": detail},
                now=NOW,
            )
    result = verify_chain(conn)
    assert result.valid
    assert result.first_broken_seq is None
