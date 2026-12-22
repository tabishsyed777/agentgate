"""Ordered, declarative policy engine.

Policies are data. Matching never evaluates code: the tool pattern is a bounded
glob and argument rules are a fixed set of comparisons. Invalid policies are
rejected at creation time and can therefore never match.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Protocol

from agentgate.errors import PolicyValidationError
from agentgate.models import ArgOp, ArgRule, Effect

MAX_PATTERN_LENGTH = 200
MAX_REGEX_LENGTH = 200
MAX_MATCH_INPUT = 1000
_SENTINEL = object()
_SEGMENT_RE = re.compile(r"^([^\[\]]+)((?:\[\d+\])*)$")
_INDEX_RE = re.compile(r"\[(\d+)\]")
_TOOL_PATTERN_RE = re.compile(r"^[A-Za-z0-9_.:*?-]+$")


class PolicyLike(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def name(self) -> str: ...

    @property
    def priority(self) -> int: ...

    @property
    def effect(self) -> Effect: ...

    @property
    def tool_pattern(self) -> str: ...

    @property
    def arg_rules(self) -> Sequence[ArgRule]: ...

    @property
    def enabled(self) -> bool: ...


@dataclass(frozen=True)
class Decision:
    effect: Effect
    policy_id: str | None
    policy_name: str | None
    reason: str


# ------------------------------------------------------------------ validation


def validate_tool_pattern(pattern: str) -> None:
    if not 1 <= len(pattern) <= MAX_PATTERN_LENGTH:
        raise PolicyValidationError(
            f"tool_pattern must be 1-{MAX_PATTERN_LENGTH} characters", field="tool_pattern"
        )
    if not _TOOL_PATTERN_RE.match(pattern):
        raise PolicyValidationError(
            "tool_pattern may only contain letters, digits, _ . : * ? -",
            field="tool_pattern",
        )


def validate_arg_rules(rules: Sequence[ArgRule]) -> None:
    for index, rule in enumerate(rules):
        field = f"arg_rules[{index}]"
        if rule.op is ArgOp.EXISTS:
            if not isinstance(rule.value, bool):
                raise PolicyValidationError("exists requires a boolean value", field=field)
        elif rule.op is ArgOp.ONE_OF:
            if not isinstance(rule.value, list) or not rule.value:
                raise PolicyValidationError("one_of requires a non-empty list value", field=field)
            if len(rule.value) > 50:
                raise PolicyValidationError("one_of accepts at most 50 values", field=field)
        elif rule.op is ArgOp.REGEX:
            if not isinstance(rule.value, str):
                raise PolicyValidationError("regex requires a string value", field=field)
            if len(rule.value) > MAX_REGEX_LENGTH:
                raise PolicyValidationError(
                    f"regex is limited to {MAX_REGEX_LENGTH} characters", field=field
                )
            try:
                re.compile(rule.value)
            except re.error as exc:
                raise PolicyValidationError(
                    f"invalid regular expression: {exc}", field=field
                ) from exc
        elif rule.op in {ArgOp.GT, ArgOp.LT, ArgOp.GTE, ArgOp.LTE}:
            if not _is_number(rule.value):
                raise PolicyValidationError(
                    f"{rule.op.value} requires a numeric value", field=field
                )
        elif rule.op in {ArgOp.PREFIX, ArgOp.SUFFIX, ArgOp.CONTAINS}:
            if not isinstance(rule.value, str):
                raise PolicyValidationError(f"{rule.op.value} requires a string value", field=field)
        elif rule.op is ArgOp.EQUALS and rule.value is None:
            # null is a legitimate JSON value to compare against
            continue


# ------------------------------------------------------------------ matching


@lru_cache(maxsize=512)
def _tool_regex(pattern: str) -> re.Pattern[str]:
    escaped = re.escape(pattern)
    return re.compile("^" + escaped.replace(r"\*", ".*").replace(r"\?", ".") + "$")


@lru_cache(maxsize=256)
def _simple_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def resolve_field(args: dict[str, Any], path: str) -> Any:
    """Resolve a dotted path like ``a.b[0].c``; returns the sentinel when absent."""
    current: Any = args
    for segment in path.split("."):
        match = _SEGMENT_RE.match(segment)
        if match is None:
            return _SENTINEL
        key = match.group(1)
        if not isinstance(current, dict) or key not in current:
            return _SENTINEL
        current = current[key]
        for index_raw in _INDEX_RE.findall(match.group(2)):
            if not isinstance(current, list):
                return _SENTINEL
            index = int(index_raw)
            if index >= len(current):
                return _SENTINEL
            current = current[index]
    return current


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if _is_number(left) and _is_number(right):
        return float(left) == float(right)
    return bool(left == right)


def _match_one_of(actual: Any, expected: Any) -> bool:
    return isinstance(expected, list) and any(_json_equal(actual, option) for option in expected)


def _match_prefix(actual: Any, expected: Any) -> bool:
    return isinstance(actual, str) and isinstance(expected, str) and actual.startswith(expected)


def _match_suffix(actual: Any, expected: Any) -> bool:
    return isinstance(actual, str) and isinstance(expected, str) and actual.endswith(expected)


def _match_contains(actual: Any, expected: Any) -> bool:
    return isinstance(actual, str) and isinstance(expected, str) and expected in actual


def _match_regex(actual: Any, expected: Any) -> bool:
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    return _simple_regex(expected).search(actual[:MAX_MATCH_INPUT]) is not None


def _numeric_pair(actual: Any, expected: Any) -> tuple[float, float] | None:
    if not _is_number(actual) or not _is_number(expected):
        return None
    return float(actual), float(expected)


def _match_gt(actual: Any, expected: Any) -> bool:
    pair = _numeric_pair(actual, expected)
    return pair is not None and pair[0] > pair[1]


def _match_lt(actual: Any, expected: Any) -> bool:
    pair = _numeric_pair(actual, expected)
    return pair is not None and pair[0] < pair[1]


def _match_gte(actual: Any, expected: Any) -> bool:
    pair = _numeric_pair(actual, expected)
    return pair is not None and pair[0] >= pair[1]


def _match_lte(actual: Any, expected: Any) -> bool:
    pair = _numeric_pair(actual, expected)
    return pair is not None and pair[0] <= pair[1]


_MATCHERS: dict[ArgOp, Callable[[Any, Any], bool]] = {
    ArgOp.EQUALS: _json_equal,
    ArgOp.ONE_OF: _match_one_of,
    ArgOp.PREFIX: _match_prefix,
    ArgOp.SUFFIX: _match_suffix,
    ArgOp.CONTAINS: _match_contains,
    ArgOp.REGEX: _match_regex,
    ArgOp.GT: _match_gt,
    ArgOp.LT: _match_lt,
    ArgOp.GTE: _match_gte,
    ArgOp.LTE: _match_lte,
}


def _match_rule(rule: ArgRule, args: dict[str, Any]) -> bool:
    actual = resolve_field(args, rule.field)
    present = actual is not _SENTINEL
    if rule.op is ArgOp.EXISTS:
        return present is bool(rule.value)
    if not present:
        return False
    matcher = _MATCHERS.get(rule.op)
    if matcher is None:
        return False
    return matcher(actual, rule.value)


def _policy_matches(policy: PolicyLike, tool: str, args: dict[str, Any]) -> bool:
    if _tool_regex(policy.tool_pattern).match(tool) is None:
        return False
    return all(_match_rule(rule, args) for rule in policy.arg_rules)


def _rule_summary(rule: ArgRule) -> str:
    # Never echo argument values: they may be secrets.
    return f"{rule.field} {rule.op.value}"


def evaluate(policies: Iterable[PolicyLike], tool: str, args: dict[str, Any]) -> Decision:
    """First enabled policy by (priority desc, id asc) wins; no match means deny."""
    ordered = sorted(
        (policy for policy in policies if policy.enabled),
        key=lambda policy: (-policy.priority, policy.id),
    )
    for policy in ordered:
        if _policy_matches(policy, tool, args):
            matched = [rule for rule in policy.arg_rules if _match_rule(rule, args)]
            detail = ",".join(_rule_summary(rule) for rule in matched)
            reason = f"policy '{policy.name}' ({policy.effect.value})"
            if detail:
                reason += f" matched {detail}"
            return Decision(
                effect=policy.effect,
                policy_id=policy.id,
                policy_name=policy.name,
                reason=reason,
            )
    return Decision(
        effect=Effect.DENY,
        policy_id=None,
        policy_name=None,
        reason="no matching policy",
    )


def parse_arg_rules(raw: str) -> list[ArgRule]:
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("arg_rules_json must encode a list")
    return [ArgRule.model_validate(item) for item in data]
