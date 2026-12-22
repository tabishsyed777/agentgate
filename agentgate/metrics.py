"""Metric formulas (SPEC section 5), computed over stored rows.

Definitions that the SPEC leaves implicit are fixed here:

- ``approval_rate`` counts **human** decisions only: approvals are requests with
  ``decided_at`` set whose status is APPROVED/EXECUTED/EXECUTION_FAILED, denials
  are DENIED requests with ``decided_at``. Auto-allowed requests are excluded so
  the rate measures reviewer behaviour, not policy permissiveness.
- median latency uses ``decided_at - created_at`` for decided requests.
- SLA breaches = decided requests over SLA + open (PENDING/APPROVED) requests
  older than SLA at evaluation time.
"""

from __future__ import annotations

import statistics
from datetime import datetime

from agentgate.clock import parse_iso
from agentgate.models import MetricsOut, RequestStatus
from agentgate.store import Store

OPEN_STATUSES = frozenset({RequestStatus.PENDING.value, RequestStatus.APPROVED.value})
DECIDED_APPROVAL_STATUSES = frozenset(
    {
        RequestStatus.APPROVED.value,
        RequestStatus.EXECUTED.value,
        RequestStatus.EXECUTION_FAILED.value,
    }
)


def compute_metrics(store: Store, *, org_id: str, sla_seconds: int, now: datetime) -> MetricsOut:
    rows = store.request_timeline(org_id=org_id)
    by_status = {status.value: 0 for status in RequestStatus}
    auto_allowed = 0
    auto_denied = 0
    human_approved = 0
    human_denied = 0
    latencies: list[float] = []
    sla_breaches = 0
    pending_ages: list[float] = []

    for created_raw, decided_raw, status_raw, initial_decision in rows:
        by_status[status_raw] = by_status.get(status_raw, 0) + 1
        created = parse_iso(created_raw)
        if initial_decision == "ALLOW":
            auto_allowed += 1
        elif initial_decision == "DENY":
            auto_denied += 1

        if decided_raw is not None:
            decided = parse_iso(decided_raw)
            latency = (decided - created).total_seconds()
            latencies.append(latency)
            if latency > sla_seconds:
                sla_breaches += 1
            if status_raw in DECIDED_APPROVAL_STATUSES:
                human_approved += 1
            elif status_raw == RequestStatus.DENIED.value:
                human_denied += 1
        elif status_raw in OPEN_STATUSES:
            age = (now - created).total_seconds()
            if age > sla_seconds:
                sla_breaches += 1
        if status_raw == RequestStatus.PENDING.value:
            pending_ages.append((now - created).total_seconds())

    submitted = len(rows)
    decisions = human_approved + human_denied
    oldest_pending = max(pending_ages) if pending_ages else None
    return MetricsOut(
        submitted=submitted,
        by_status=by_status,
        auto_allowed=auto_allowed,
        auto_denied=auto_denied,
        auto_allow_share=round(auto_allowed / submitted, 6) if submitted else 0.0,
        approval_rate=round(human_approved / decisions, 6) if decisions else None,
        median_decision_latency_seconds=(
            round(statistics.median(latencies), 6) if latencies else None
        ),
        sla_breaches=sla_breaches,
        pending=by_status.get(RequestStatus.PENDING.value, 0),
        oldest_pending_age_seconds=(
            round(oldest_pending, 6) if oldest_pending is not None else None
        ),
    )
