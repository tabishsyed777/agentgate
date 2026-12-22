"""The request lifecycle as a pure, total transition function."""

from __future__ import annotations

from agentgate.errors import Conflict
from agentgate.models import Action, RequestStatus

TERMINAL_STATUSES = frozenset(
    {
        RequestStatus.DENIED,
        RequestStatus.CANCELLED,
        RequestStatus.EXPIRED,
        RequestStatus.EXECUTED,
        RequestStatus.EXECUTION_FAILED,
    }
)

# Every legal (state, action) pair and its possible target(s). Anything absent is
# illegal. Execution is the only action with two possible outcomes.
TARGETS: dict[tuple[RequestStatus, Action], tuple[RequestStatus, ...]] = {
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


def is_terminal(status: RequestStatus) -> bool:
    return status in TERMINAL_STATUSES


def targets(status: RequestStatus, action: Action) -> tuple[RequestStatus, ...]:
    """Possible target states, or an empty tuple when the transition is illegal."""
    return TARGETS.get((status, action), ())


def is_allowed(status: RequestStatus, action: Action) -> bool:
    return bool(targets(status, action))


def resolve(status: RequestStatus, action: Action, *, execution_ok: bool = True) -> RequestStatus:
    """Return the target state or raise Conflict for an illegal transition."""
    options = targets(status, action)
    if not options:
        raise Conflict(f"cannot {action.value} a request in state {status.value}")
    if len(options) == 1:
        return options[0]
    return RequestStatus.EXECUTED if execution_ok else RequestStatus.EXECUTION_FAILED
