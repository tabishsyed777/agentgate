from __future__ import annotations

import pytest
from agentgate.errors import Conflict
from agentgate.models import Action, RequestStatus
from agentgate.state_machine import is_allowed, is_terminal, resolve, targets

LEGAL = {
    (RequestStatus.PENDING, Action.APPROVE): (RequestStatus.APPROVED,),
    (RequestStatus.PENDING, Action.DENY): (RequestStatus.DENIED,),
    (RequestStatus.PENDING, Action.CANCEL): (RequestStatus.CANCELLED,),
    (RequestStatus.PENDING, Action.EXPIRE): (RequestStatus.EXPIRED,),
    (RequestStatus.APPROVED, Action.EXECUTE): (
        RequestStatus.EXECUTED,
        RequestStatus.EXECUTION_FAILED,
    ),
    (RequestStatus.APPROVED, Action.EXPIRE): (RequestStatus.EXPIRED,),
}


def test_full_transition_matrix() -> None:
    """Every (state, action) pair is explicitly allowed or rejected."""
    for status in RequestStatus:
        for action in Action:
            expected = LEGAL.get((status, action), ())
            assert targets(status, action) == expected
            assert is_allowed(status, action) is bool(expected)


def test_resolve_execute_outcomes() -> None:
    assert resolve(RequestStatus.APPROVED, Action.EXECUTE) is RequestStatus.EXECUTED
    assert (
        resolve(RequestStatus.APPROVED, Action.EXECUTE, execution_ok=False)
        is RequestStatus.EXECUTION_FAILED
    )


def test_resolve_illegal_raises_conflict() -> None:
    for status in RequestStatus:
        for action in Action:
            if (status, action) in LEGAL:
                continue
            with pytest.raises(Conflict):
                resolve(status, action)


def test_terminal_states_have_no_exit() -> None:
    for status in RequestStatus:
        for action in Action:
            if is_terminal(status):
                assert not is_allowed(status, action), (status, action)


def test_terminal_set() -> None:
    terminal = {status for status in RequestStatus if is_terminal(status)}
    assert terminal == {
        RequestStatus.DENIED,
        RequestStatus.CANCELLED,
        RequestStatus.EXPIRED,
        RequestStatus.EXECUTED,
        RequestStatus.EXECUTION_FAILED,
    }
    assert not is_terminal(RequestStatus.PENDING)
    assert not is_terminal(RequestStatus.APPROVED)
