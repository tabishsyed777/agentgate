from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from agentgate.errors import Conflict
from agentgate.executor import FakeExecutor
from agentgate.models import Action
from agentgate.service import Service
from tests.conftest import Env


def _run_parallel(fns: list[Callable[[], Any]]) -> tuple[list[Any], list[BaseException]]:
    barrier = threading.Barrier(len(fns))
    results: list[Any] = [None] * len(fns)
    errors: list[BaseException] = []

    def wrap(index: int, fn: Callable[[], Any]) -> None:
        barrier.wait()
        try:
            results[index] = fn()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=wrap, args=(i, fn)) for i, fn in enumerate(fns)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    return results, errors


def _submit(env: Env, key: str) -> Any:
    return env.service.submit(
        env.users["operator"], tool="fs.write", args={"path": "/sandbox/x"}, idempotency_key=key
    )


def test_duplicate_submissions_create_one_request(env: Env) -> None:
    results, errors = _run_parallel([lambda: _submit(env, "same-key") for _ in range(4)])
    assert errors == []
    ids = {result[0].id for result in results}
    assert len(ids) == 1
    assert sum(1 for result in results if result[1]) == 1
    assert env.service.list_requests(env.users["operator"]).total == 1


def test_simultaneous_approvals_only_one_wins(env: Env) -> None:
    request = _submit(env, "approve-race")[0]
    results, errors = _run_parallel(
        [
            lambda: env.service.decide(env.users["approver"], request.id, Action.APPROVE)
            for _ in range(2)
        ]
    )
    successes = [result for result in results if result is not None]
    assert len(successes) == 1
    assert len(errors) == 1
    assert isinstance(errors[0], Conflict)


def test_simultaneous_approve_and_deny_only_one_wins(env: Env) -> None:
    request = _submit(env, "mixed-race")[0]
    results, errors = _run_parallel(
        [
            lambda: env.service.decide(env.users["approver"], request.id, Action.APPROVE),
            lambda: env.service.decide(env.users["approver"], request.id, Action.DENY, note="no"),
        ]
    )
    assert len([result for result in results if result is not None]) == 1
    assert len(errors) == 1
    assert isinstance(errors[0], Conflict)


class SlowCountingExecutor:
    def __init__(self) -> None:
        self.calls = 0
        self._lock = threading.Lock()

    def execute(self, tool: str, args: Any) -> Any:
        with self._lock:
            self.calls += 1
        time.sleep(0.1)
        return {"executed": True}


def test_simultaneous_execution_runs_once(env: Env) -> None:
    executor = SlowCountingExecutor()
    service = Service(db_path=env.db_path, config=env.config, clock=env.clock, executor=executor)
    request, _ = service.submit(
        env.users["operator"], tool="fs.write", args={}, idempotency_key="exec-race"
    )
    service.decide(env.users["approver"], request.id, Action.APPROVE)
    results, errors = _run_parallel(
        [
            lambda: service.execute(env.users["approver"], request.id),
            lambda: service.execute(env.users["approver"], request.id),
        ]
    )
    assert len([result for result in results if result is not None]) == 1
    assert len(errors) == 1
    assert isinstance(errors[0], Conflict)
    assert executor.calls == 1


def test_sequential_replays_are_not_re_executed(env: Env) -> None:
    service = Service(
        db_path=env.db_path, config=env.config, clock=env.clock, executor=FakeExecutor()
    )
    request, _ = service.submit(
        env.users["operator"], tool="fs.write", args={}, idempotency_key="exec-seq"
    )
    service.decide(env.users["approver"], request.id, Action.APPROVE)
    service.execute(env.users["approver"], request.id)
    try:
        service.execute(env.users["approver"], request.id)
    except Conflict:
        pass
    else:  # pragma: no cover - would be a real bug
        raise AssertionError("second execution should conflict")
