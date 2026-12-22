from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from agentgate.audit import (
    GENESIS_HASH,
    append_event,
    canonical_json,
    compute_hash,
    last_hash,
    verify_chain,
)
from agentgate.config import Config
from agentgate.db import transaction
from agentgate.executor import (
    ExecutorFailure,
    FakeExecutor,
    HttpExecutor,
    build_executor,
    execute_safely,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _append(
    conn: sqlite3.Connection,
    event_id: str,
    *,
    detail: dict[str, Any] | None = None,
    event_type: str = "test_event",
) -> Any:
    return append_event(
        conn,
        event_id=event_id,
        org_id="org_1",
        actor_id="usr_1",
        event_type=event_type,
        subject_type="request",
        subject_id="req_1",
        detail=detail if detail is not None else {"a": 1},
        now=NOW,
    )


# ------------------------------------------------------------------ audit


def test_append_requires_transaction(conn: sqlite3.Connection) -> None:
    with pytest.raises(RuntimeError):
        _append(conn, "aud_1")


def test_chain_links_and_verifies(conn: sqlite3.Connection) -> None:
    assert last_hash(conn) == GENESIS_HASH
    with transaction(conn, immediate=True):
        first = _append(conn, "aud_1")
        second = _append(conn, "aud_2", detail={"b": [1, 2]})
    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.hash
    assert last_hash(conn) == second.hash
    result = verify_chain(conn)
    assert result.valid
    assert result.events == 2
    assert result.first_broken_seq is None


def test_tampered_detail_is_detected(conn: sqlite3.Connection) -> None:
    with transaction(conn, immediate=True):
        _append(conn, "aud_1")
        _append(conn, "aud_2")
    conn.execute("UPDATE audit_events SET detail_json = ? WHERE seq = 1", ('{"a": 2}',))
    result = verify_chain(conn)
    assert not result.valid
    assert result.first_broken_seq == 1


def test_tampered_hash_is_detected(conn: sqlite3.Connection) -> None:
    with transaction(conn, immediate=True):
        _append(conn, "aud_1")
    conn.execute("UPDATE audit_events SET hash = ? WHERE seq = 1", ("f" * 64,))
    result = verify_chain(conn)
    assert not result.valid
    assert result.first_broken_seq == 1


def test_deleted_middle_event_is_detected(conn: sqlite3.Connection) -> None:
    with transaction(conn, immediate=True):
        _append(conn, "aud_1")
        _append(conn, "aud_2")
        _append(conn, "aud_3")
    conn.execute("DELETE FROM audit_events WHERE seq = 2")
    result = verify_chain(conn)
    assert not result.valid
    assert result.first_broken_seq == 2


def test_empty_chain_is_valid(conn: sqlite3.Connection) -> None:
    result = verify_chain(conn)
    assert result.valid
    assert result.events == 0


def test_canonical_json_and_hash_are_stable() -> None:
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    payload = {"x": 1}
    assert compute_hash(payload, GENESIS_HASH) == compute_hash(payload, GENESIS_HASH)
    assert compute_hash(payload, GENESIS_HASH) != compute_hash(payload, "1" * 64)


# ------------------------------------------------------------------ executor


def test_fake_executor_is_deterministic() -> None:
    executor = FakeExecutor()
    first = executor.execute("fs.read", {"path": "/sandbox/a"})
    second = executor.execute("fs.read", {"path": "/sandbox/a"})
    third = executor.execute("fs.read", {"path": "/sandbox/b"})
    assert first == second
    assert first != third


def test_fake_executor_never_echoes_arguments() -> None:
    executor = FakeExecutor()
    for tool in ("fs.read", "fs.write", "http.get", "email.send", "db.query", "shell.run", "x.y"):
        result = json.dumps(executor.execute(tool, {"password": "hunter2", "path": "/private/x"}))
        assert "hunter2" not in result
        assert "/private/x" not in result


def test_fake_executor_simulated_failure() -> None:
    outcome = execute_safely(FakeExecutor(), "test.fail", {})
    assert not outcome.ok
    assert outcome.result is None
    assert outcome.error == "simulated executor failure"


def test_generic_executor_error_is_sanitized() -> None:
    class BoomExecutor:
        def execute(self, tool: str, args: Any) -> Any:
            raise ValueError("super-secret-value")

    outcome = execute_safely(BoomExecutor(), "x", {})
    assert not outcome.ok
    assert outcome.error == "executor error (ValueError)"
    assert "super-secret-value" not in (outcome.error or "")


def test_executor_failure_passthrough() -> None:
    class FailExecutor:
        def execute(self, tool: str, args: Any) -> Any:
            raise ExecutorFailure("clean message")

    outcome = execute_safely(FailExecutor(), "x", {})
    assert outcome.error == "clean message"


def test_http_executor_requires_allowlist() -> None:
    with pytest.raises(ValueError):
        HttpExecutor(())


def test_http_executor_rejects_unknown_host() -> None:
    executor = HttpExecutor(("allowed.example",))
    outcome = execute_safely(executor, "http.get", {"url": "https://evil.example/x"})
    assert not outcome.ok
    assert "host not allowed" in (outcome.error or "")


def test_http_executor_requires_url() -> None:
    outcome = execute_safely(HttpExecutor(("allowed.example",)), "http.get", {"url": 3})
    assert not outcome.ok
    assert "url" in (outcome.error or "")


def test_http_executor_allowed_host(monkeypatch: pytest.MonkeyPatch) -> None:
    class Response:
        status_code = 200
        content = b"hello"

    def fake_get(url: str, **kwargs: Any) -> Response:
        assert url == "https://allowed.example/x"
        assert kwargs["timeout"] == 5.0
        return Response()

    monkeypatch.setattr(httpx, "get", fake_get)
    outcome = execute_safely(
        HttpExecutor(("allowed.example",)), "http.get", {"url": "https://allowed.example/x"}
    )
    assert outcome.ok
    assert outcome.result["status_code"] == 200
    assert outcome.result["body_digest"]


def test_http_executor_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_get(url: str, **kwargs: Any) -> Any:
        raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(httpx, "get", fake_get)
    outcome = execute_safely(
        HttpExecutor(("allowed.example",)), "http.get", {"url": "https://allowed.example/x"}
    )
    assert not outcome.ok
    assert "TimeoutException" in (outcome.error or "")


def test_build_executor() -> None:
    assert isinstance(build_executor(Config(executor_kind="fake")), FakeExecutor)
    http = build_executor(Config(executor_kind="http", http_allow_hosts=("a.example",)))
    assert isinstance(http, HttpExecutor)
    with pytest.raises(ValueError):
        build_executor(Config(executor_kind="http", http_allow_hosts=()))
