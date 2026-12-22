from __future__ import annotations

from typing import Any

import pytest
from agentgate.risk import capability, score_risk
from hypothesis import given, settings
from hypothesis import strategies as st

TOOLS = [
    "fs.read",
    "fs.write",
    "http.get",
    "shell.run",
    "db.query",
    "email.send",
    "mystery.tool",
]


@pytest.mark.parametrize(
    ("tool", "expected"),
    [
        ("fs.read", ("READ", 10)),
        ("file.open", ("READ", 10)),
        ("fs.write", ("WRITE", 30)),
        ("db.delete", ("WRITE", 30)),
        ("http.get", ("NETWORK", 40)),
        ("email.send", ("NETWORK", 40)),
        ("shell.run", ("EXEC", 60)),
        ("mystery.tool", ("UNKNOWN", 25)),
        # the most dangerous capability wins
        ("fs.read.and.shell.run", ("EXEC", 60)),
    ],
)
def test_capability(tool: str, expected: tuple[str, int]) -> None:
    assert capability(tool) == expected


def test_risk_base_only() -> None:
    assert score_risk("fs.read", {"path": "/sandbox/a.txt"}) == 10
    assert score_risk("http.get", {"url": "http://localhost:8000/x"}) == 40


def test_path_outside_sandbox_adds_fifteen() -> None:
    assert score_risk("fs.read", {"path": "/etc/passwd"}) == 25
    assert score_risk("fs.read", {"path": "/sandbox/../etc/passwd"}) == 25
    assert score_risk("fs.read", {"path": "../outside"}) == 25
    assert score_risk("fs.read", {"path": "/sandboxx/a"}) == 25
    assert score_risk("fs.read", {"path": "/sandbox/a"}) == 10


def test_shell_metacharacters_add_fifteen() -> None:
    assert score_risk("fs.read", {"content": "a; rm -rf /"}) == 25
    assert score_risk("fs.read", {"content": "a | b"}) == 25
    assert score_risk("fs.read", {"content": "$(id)"}) == 25
    assert score_risk("fs.read", {"content": "plain"}) == 10


def test_external_url_adds_ten() -> None:
    assert score_risk("http.get", {"url": "https://example.com/x"}) == 50
    assert score_risk("http.get", {"url": "http://127.0.0.1/x"}) == 40
    assert score_risk("http.get", {"url": "http://[::1]/x"}) == 40


def test_secret_key_adds_ten() -> None:
    assert score_risk("fs.read", {"api_key": "value"}) == 20
    assert score_risk("fs.read", {"nested": {"password": "value"}}) == 20
    assert score_risk("fs.read", {"key": "value"}) == 10


def test_nested_values_are_inspected() -> None:
    assert score_risk("fs.read", {"items": [{"path": "/etc/shadow"}]}) == 25


def test_score_is_capped() -> None:
    args = {
        "path": "/etc/passwd",
        "command": "; | & $ ` \n",
        "url": "https://example.com",
        "password": "x",
    }
    assert score_risk("shell.exec", args) == 100


def test_score_is_deterministic() -> None:
    args = {"path": "/etc/x", "password": "y"}
    assert score_risk("fs.write", args) == score_risk("fs.write", args)


@given(
    tool=st.sampled_from(TOOLS),
    args=st.dictionaries(
        st.text(max_size=20),
        st.one_of(st.text(max_size=50), st.integers(), st.booleans()),
        max_size=4,
    ),
)
@settings(max_examples=50, deadline=None)
def test_score_in_range(tool: str, args: dict[str, Any]) -> None:
    assert 0 <= score_risk(tool, args) <= 100


@given(
    tool=st.sampled_from(TOOLS),
    base=st.dictionaries(st.text(min_size=1, max_size=10), st.text(max_size=40), max_size=3),
    extra_key=st.text(min_size=1, max_size=10),
    extra_value=st.text(max_size=60),
)
@settings(max_examples=80, deadline=None)
def test_score_monotone_when_adding_an_argument(
    tool: str, base: dict[str, str], extra_key: str, extra_value: str
) -> None:
    from hypothesis import assume

    assume(extra_key not in base)
    before = score_risk(tool, base)
    after = score_risk(tool, {**base, extra_key: extra_value})
    assert after >= before
