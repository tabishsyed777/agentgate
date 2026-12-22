from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest
from agentgate.errors import ExecutorError
from agentgate.executor import FakeExecutor
from agentgate.models import Action, Effect, PolicyIn, RequestStatus
from agentgate.service import Service
from tests.conftest import Env


def _submit(env: Env, service: Service | None = None, key: str = "f-1") -> Any:
    svc = service or env.service
    request, _ = svc.submit(env.users["operator"], tool="fs.write", args={}, idempotency_key=key)
    return request


def test_audit_failure_rolls_back_request(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("audit write failed")

    with monkeypatch.context() as patch:
        patch.setattr("agentgate.service.append_event", boom)
        with pytest.raises(RuntimeError):
            _submit(env)
    assert env.service.list_requests(env.users["operator"]).total == 0


def test_executor_generic_error_is_sanitized_and_stored(env: Env) -> None:
    class BoomExecutor:
        def execute(self, tool: str, args: Any) -> Any:
            raise ValueError("super-secret-token")

    env.service.create_policy(
        env.users["admin"],
        PolicyIn(name="allow boom", priority=50, effect=Effect.ALLOW, tool_pattern="test.boom"),
    )
    service = Service(
        db_path=env.db_path, config=env.config, clock=env.clock, executor=BoomExecutor()
    )
    request, _ = service.submit(
        env.users["operator"], tool="test.boom", args={}, idempotency_key="boom"
    )
    with pytest.raises(ExecutorError):
        service.execute(env.users["approver"], request.id)
    stored = service.get(env.users["approver"], request.id)
    assert stored.status is RequestStatus.EXECUTION_FAILED
    assert stored.execution_error == "executor error (ValueError)"
    assert "super-secret-token" not in (stored.execution_error or "")


class FlakyExecutor:
    """Raises BaseException on the first call (simulated crash), succeeds after."""

    def __init__(self) -> None:
        self.calls = 0

    def execute(self, tool: str, args: Any) -> Any:
        self.calls += 1
        if self.calls == 1:
            raise KeyboardInterrupt
        return {"recovered": True}


def test_crash_mid_execution_rolls_back(env: Env) -> None:
    executor = FlakyExecutor()
    service = Service(db_path=env.db_path, config=env.config, clock=env.clock, executor=executor)
    request, _ = service.submit(
        env.users["operator"], tool="fs.write", args={}, idempotency_key="crash"
    )
    service.decide(env.users["approver"], request.id, Action.APPROVE)
    with pytest.raises(KeyboardInterrupt):
        service.execute(env.users["approver"], request.id)
    # the transaction rolled back: still approved and executable
    assert service.get(env.users["approver"], request.id).status is RequestStatus.APPROVED
    recovered = service.execute(env.users["approver"], request.id)
    assert recovered.status is RequestStatus.EXECUTED
    assert recovered.execution_result == {"recovered": True}


def test_restart_persistence(env: Env) -> None:
    request = _submit(env, key="restart")
    restarted = Service(
        db_path=env.db_path,
        config=env.config,
        clock=env.clock,
        executor=FakeExecutor(),
    )
    assert restarted.get(env.users["approver"], request.id).id == request.id
    # idempotency survives a restart too
    replay, created = restarted.submit(
        env.users["operator"], tool="fs.write", args={}, idempotency_key="restart"
    )
    assert created is False
    assert replay.id == request.id


def test_database_outage(env: Env, tmp_path: Path) -> None:
    service = Service(
        db_path=tmp_path,  # a directory, not a database
        config=env.config,
        clock=env.clock,
        executor=FakeExecutor(),
    )
    with pytest.raises(sqlite3.OperationalError):
        service.submit(env.users["operator"], tool="fs.write", args={}, idempotency_key="outage")


def test_default_runtime_is_offline(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted in offline mode")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    request, _ = env.service.submit(
        env.users["operator"],
        tool="fs.write",
        args={"path": "/sandbox/x"},
        idempotency_key="offline",
    )
    env.service.decide(env.users["approver"], request.id, Action.APPROVE)
    executed = env.service.execute(env.users["approver"], request.id)
    assert executed.status is RequestStatus.EXECUTED
