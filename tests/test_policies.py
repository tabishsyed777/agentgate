from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest
from agentgate.errors import PolicyValidationError
from agentgate.models import ArgOp, ArgRule, Effect
from agentgate.policies import (
    Decision,
    evaluate,
    parse_arg_rules,
    resolve_field,
    validate_arg_rules,
    validate_tool_pattern,
)


@dataclass
class Policy:
    id: str
    name: str = "p"
    priority: int = 0
    effect: Effect = Effect.ALLOW
    tool_pattern: str = "*"
    arg_rules: list[ArgRule] = field(default_factory=list)
    enabled: bool = True


def _policy(
    policy_id: str,
    *,
    priority: int = 0,
    effect: Effect = Effect.ALLOW,
    tool_pattern: str = "*",
    rules: list[ArgRule] | None = None,
    enabled: bool = True,
) -> Policy:
    return Policy(
        id=policy_id,
        name=f"policy-{policy_id}",
        priority=priority,
        effect=effect,
        tool_pattern=tool_pattern,
        arg_rules=rules or [],
        enabled=enabled,
    )


def _rule(field_name: str, op: ArgOp, value: Any = None) -> ArgRule:
    return ArgRule(field=field_name, op=op, value=value)


# ------------------------------------------------------------------ ordering


def test_first_match_wins_by_priority_then_id() -> None:
    policies = [
        _policy("pol_b", priority=5, effect=Effect.DENY),
        _policy("pol_a", priority=5, effect=Effect.ALLOW),
        _policy("pol_z", priority=9, effect=Effect.REQUIRE_APPROVAL),
    ]
    decision = evaluate(policies, "fs.read", {})
    assert decision.effect is Effect.REQUIRE_APPROVAL
    assert decision.policy_id == "pol_z"


def test_equal_priority_breaks_ties_by_id() -> None:
    policies = [
        _policy("pol_b", priority=5, effect=Effect.DENY),
        _policy("pol_a", priority=5, effect=Effect.ALLOW),
    ]
    decision = evaluate(policies, "fs.read", {})
    assert decision.effect is Effect.ALLOW
    assert decision.policy_id == "pol_a"


def test_disabled_policy_is_skipped() -> None:
    policies = [
        _policy("pol_a", priority=9, effect=Effect.DENY, enabled=False),
        _policy("pol_b", priority=1, effect=Effect.ALLOW),
    ]
    assert evaluate(policies, "x", {}).effect is Effect.ALLOW


def test_default_deny_when_nothing_matches() -> None:
    decision = evaluate([_policy("pol_a", tool_pattern="fs.*")], "http.get", {})
    assert decision.effect is Effect.DENY
    assert decision.policy_id is None
    assert decision.reason == "no matching policy"


def test_empty_policy_list_denies() -> None:
    assert evaluate([], "anything", {}).effect is Effect.DENY


# ------------------------------------------------------------------ glob


@pytest.mark.parametrize(
    ("pattern", "tool", "expected"),
    [
        ("*", "a.b", True),
        ("fs.*", "fs.read", True),
        ("fs.*", "fs.read.deep", True),
        ("fs.*", "http.get", False),
        ("fs.?ead", "fs.read", True),
        ("fs.?ead", "fs.reead", False),
        ("fs.read", "fs.read", True),
        ("fs.read", "fs.reader", False),
        ("fs.read", "xfs.read", False),
    ],
)
def test_tool_glob(pattern: str, tool: str, expected: bool) -> None:
    decision = evaluate([_policy("p", tool_pattern=pattern)], tool, {})
    assert (decision.effect is Effect.ALLOW) is expected


# ------------------------------------------------------------------ arg ops


@pytest.mark.parametrize(
    ("rule", "args", "expected"),
    [
        (_rule("a", ArgOp.EQUALS, "x"), {"a": "x"}, True),
        (_rule("a", ArgOp.EQUALS, "x"), {"a": "y"}, False),
        (_rule("a", ArgOp.EQUALS, 3), {"a": 3.0}, True),
        (_rule("a", ArgOp.EQUALS, True), {"a": 1}, False),
        (_rule("a", ArgOp.EQUALS, None), {"a": None}, True),
        (_rule("a", ArgOp.PREFIX, "/sandbox"), {"a": "/sandbox/x"}, True),
        (_rule("a", ArgOp.PREFIX, "/sandbox"), {"a": "/etc/x"}, False),
        (_rule("a", ArgOp.PREFIX, "/sandbox"), {"a": 1}, False),
        (_rule("a", ArgOp.SUFFIX, ".txt"), {"a": "x.txt"}, True),
        (_rule("a", ArgOp.SUFFIX, ".txt"), {"a": "x.md"}, False),
        (_rule("a", ArgOp.CONTAINS, "se"), {"a": "secret"}, True),
        (_rule("a", ArgOp.CONTAINS, "zz"), {"a": "secret"}, False),
        (_rule("a", ArgOp.REGEX, "^ab+c$"), {"a": "abbbc"}, True),
        (_rule("a", ArgOp.REGEX, "^ab+c$"), {"a": "ac"}, False),
        (_rule("a", ArgOp.REGEX, "^x"), {"a": 1}, False),
        (_rule("a", ArgOp.ONE_OF, ["x", "y"]), {"a": "y"}, True),
        (_rule("a", ArgOp.ONE_OF, ["x", "y"]), {"a": "z"}, False),
        (_rule("a", ArgOp.EXISTS, True), {"a": 0}, True),
        (_rule("a", ArgOp.EXISTS, True), {}, False),
        (_rule("a", ArgOp.EXISTS, False), {}, True),
        (_rule("a", ArgOp.EXISTS, False), {"a": 1}, False),
        (_rule("a", ArgOp.GT, 3), {"a": 4}, True),
        (_rule("a", ArgOp.GT, 3), {"a": 3}, False),
        (_rule("a", ArgOp.LT, 3), {"a": 2.5}, True),
        (_rule("a", ArgOp.GTE, 3), {"a": 3}, True),
        (_rule("a", ArgOp.LTE, 3), {"a": 4}, False),
        (_rule("a", ArgOp.GT, 3), {"a": "4"}, False),
        (_rule("a", ArgOp.GT, 3), {"a": True}, False),
    ],
)
def test_arg_ops(rule: ArgRule, args: dict[str, Any], expected: bool) -> None:
    decision = evaluate([_policy("p", rules=[rule])], "tool", args)
    assert (decision.effect is Effect.ALLOW) is expected


def test_all_rules_must_match() -> None:
    rules = [_rule("a", ArgOp.PREFIX, "/s"), _rule("b", ArgOp.EXISTS, True)]
    policy = _policy("p", rules=rules)
    assert evaluate([policy], "t", {"a": "/s/x", "b": 1}).effect is Effect.ALLOW
    assert evaluate([policy], "t", {"a": "/s/x"}).effect is Effect.DENY


def test_regex_input_is_truncated() -> None:
    rule = _rule("a", ArgOp.REGEX, "z$")
    decision = evaluate([_policy("p", rules=[rule])], "t", {"a": "a" * 1000 + "z"})
    assert decision.effect is Effect.DENY


# ------------------------------------------------------------------ paths


def test_resolve_field_nested() -> None:
    args = {"a": {"b": [{"c": 5}, {"c": 6}]}, "d": [1, 2]}
    assert resolve_field(args, "a.b[0].c") == 5
    assert resolve_field(args, "a.b[1].c") == 6
    assert resolve_field(args, "d[1]") == 2
    assert resolve_field(args, "a.missing") != 5


def test_resolve_field_missing_and_malformed() -> None:
    from agentgate.policies import _SENTINEL

    assert resolve_field({}, "a") is _SENTINEL
    assert resolve_field({"a": 1}, "a[0]") is _SENTINEL
    assert resolve_field({"a": [1]}, "a[5]") is _SENTINEL
    assert resolve_field({"a": 1}, "a.") is _SENTINEL


# ------------------------------------------------------------------ validation


@pytest.mark.parametrize(
    "rule",
    [
        _rule("a", ArgOp.EXISTS, "yes"),
        _rule("a", ArgOp.ONE_OF, []),
        _rule("a", ArgOp.ONE_OF, [1] * 51),
        _rule("a", ArgOp.REGEX, "("),
        _rule("a", ArgOp.REGEX, "a" * 201),
        _rule("a", ArgOp.REGEX, 3),
        _rule("a", ArgOp.GT, "3"),
        _rule("a", ArgOp.PREFIX, 3),
    ],
)
def test_invalid_rules_rejected(rule: ArgRule) -> None:
    with pytest.raises(PolicyValidationError):
        validate_arg_rules([rule])


def test_valid_rules_accepted() -> None:
    validate_arg_rules(
        [
            _rule("a", ArgOp.EQUALS, None),
            _rule("a", ArgOp.EXISTS, True),
            _rule("a", ArgOp.ONE_OF, [1, "x"]),
            _rule("a", ArgOp.REGEX, "^x+$"),
            _rule("a", ArgOp.GT, 1),
            _rule("a", ArgOp.PREFIX, "x"),
        ]
    )


@pytest.mark.parametrize("pattern", ["", "a" * 201, "fs;rm", "fs read", "$(id)"])
def test_invalid_tool_patterns(pattern: str) -> None:
    with pytest.raises(PolicyValidationError):
        validate_tool_pattern(pattern)


def test_valid_tool_pattern() -> None:
    validate_tool_pattern("fs.*")
    validate_tool_pattern("db:query?")


def test_parse_arg_rules() -> None:
    rules = parse_arg_rules('[{"field": "a", "op": "prefix", "value": "/x"}]')
    assert rules == [_rule("a", ArgOp.PREFIX, "/x")]
    with pytest.raises(ValueError):
        parse_arg_rules('{"not": "a list"}')


def test_decision_dataclass() -> None:
    decision = Decision(Effect.DENY, None, None, "no matching policy")
    assert decision.effect is Effect.DENY


def test_policy_values_are_literal_not_code() -> None:
    rule = _rule("a", ArgOp.EQUALS, "$(id)")
    policy = _policy("p", rules=[rule])
    assert evaluate([policy], "t", {"a": "$(id)"}).effect is Effect.ALLOW
    assert evaluate([policy], "t", {"a": "uid=0(root)"}).effect is Effect.DENY
