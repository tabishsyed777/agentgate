from __future__ import annotations

from agentgate.clock import to_iso
from agentgate.metrics import compute_metrics
from agentgate.models import Action, RequestStatus
from agentgate.store import open_store
from tests.conftest import Env


def _submit(
    env: Env, *, tool: str, args: dict[str, object], key: str, ttl: int | None = None
) -> str:
    request, _ = env.service.submit(
        env.users["operator"], tool=tool, args=args, idempotency_key=key, ttl_seconds=ttl
    )
    return request.id


def test_policy_store(env: Env) -> None:
    with open_store(env.db_path) as store, store.transaction(immediate=True):
        policies = store.list_policies(org_id="org_main")
        assert len(policies) == 3
        priorities = [p.priority for p in policies]
        assert priorities == sorted(priorities, reverse=True)
        policy = policies[0]
        assert store.policy_name_exists(org_id="org_main", name=policy.name)
        assert not store.policy_name_exists(
            org_id="org_main", name=policy.name, exclude_id=policy.id
        )
        assert store.get_policy(policy_id=policy.id, org_id="org_other") is None
        updated = store.update_policy(
            policy_id=policy.id,
            org_id="org_main",
            updates={"description": "changed"},
            now=to_iso(env.clock.now()),
        )
        assert updated is not None
        assert updated.version == policy.version + 1
        assert updated.description == "changed"
        assert (
            store.update_policy(
                policy_id="pol_missing",
                org_id="org_main",
                updates={"description": "x"},
                now=to_iso(env.clock.now()),
            )
            is None
        )


def test_request_store(env: Env) -> None:
    request, _ = env.service.submit(
        env.users["operator"],
        tool="fs.write",
        args={"path": "/sandbox/a"},
        idempotency_key="store-1",
    )
    with open_store(env.db_path) as store:
        assert store.get_request(request.id) == request
        assert (
            store.find_request_by_idempotency(
                org_id="org_main", requester_id=env.users["operator"].id, idempotency_key="store-1"
            )
            == request
        )
        assert (
            store.find_request_by_idempotency(
                org_id="org_main",
                requester_id=env.users["operator"].id,
                idempotency_key="missing",
            )
            is None
        )
        items, total = store.list_requests(org_id="org_main")
        assert total == 1
        assert items[0].id == request.id
        _, total = store.list_requests(org_id="org_main", requester_id=env.users["approver"].id)
        assert total == 0
        _, total = store.list_requests(org_id="org_main", status=RequestStatus.PENDING)
        assert total == 1
        _, total = store.list_requests(org_id="org_main", status=RequestStatus.DENIED)
        assert total == 0
        _, total = store.list_requests(org_id="org_main", limit=1, offset=1)
        assert total == 1
        with store.transaction(immediate=True):
            assert store.update_request_status(
                request_id=request.id,
                expected=RequestStatus.PENDING,
                status=RequestStatus.APPROVED,
                decided_by=env.users["approver"].id,
                decided_at=to_iso(env.clock.now()),
            )
            assert not store.update_request_status(
                request_id=request.id,
                expected=RequestStatus.PENDING,
                status=RequestStatus.DENIED,
            )


def test_expire_due_and_audit_listing(env: Env) -> None:
    request_id = _submit(env, tool="fs.write", args={"path": "/sandbox/x"}, key="e1", ttl=60)
    env.clock.advance(61)
    with open_store(env.db_path) as store:
        due = store.expire_due(now_iso=to_iso(env.clock.now()), org_id="org_main")
        assert request_id in due
        items, total = store.list_audit(org_id="org_main")
        assert total == len(items) and total >= 3  # 3 policy events + submission
        subject_items, subject_total = store.list_audit(
            subject_type="request", subject_id=request_id
        )
        assert subject_total == 1
        assert subject_items[0].event_type == "request_submitted"
        _other_items, other_total = store.list_audit(org_id="org_other")
        assert other_total == 0


def test_metrics_empty(env: Env) -> None:
    with open_store(env.db_path) as store:
        metrics = compute_metrics(store, org_id="org_main", sla_seconds=3600, now=env.clock.now())
    assert metrics.submitted == 0
    assert metrics.by_status[RequestStatus.PENDING.value] == 0
    assert metrics.auto_allow_share == 0.0
    assert metrics.approval_rate is None
    assert metrics.median_decision_latency_seconds is None
    assert metrics.pending == 0
    assert metrics.oldest_pending_age_seconds is None
    assert metrics.sla_breaches == 0


def test_metrics_values(env: Env) -> None:
    # auto-allowed, stays APPROVED
    _submit(env, tool="fs.read", args={"path": "/sandbox/a"}, key="m1")
    # pending, approved 100s later
    first = _submit(env, tool="fs.write", args={"path": "/sandbox/b"}, key="m2")
    env.clock.advance(100)
    env.service.decide(env.users["approver"], first, Action.APPROVE)
    # pending, denied 300s later
    second = _submit(env, tool="fs.write", args={"path": "/sandbox/c"}, key="m3")
    env.clock.advance(300)
    env.service.decide(env.users["approver"], second, Action.DENY, note="no")

    with open_store(env.db_path) as store:
        metrics = compute_metrics(store, org_id="org_main", sla_seconds=3600, now=env.clock.now())
    assert metrics.submitted == 3
    assert metrics.auto_allowed == 1
    assert metrics.auto_denied == 0
    assert metrics.auto_allow_share == round(1 / 3, 6)
    assert metrics.approval_rate == 0.5
    assert metrics.median_decision_latency_seconds == 200.0
    assert metrics.pending == 0
    assert metrics.oldest_pending_age_seconds is None
    assert metrics.sla_breaches == 0
    assert metrics.by_status[RequestStatus.APPROVED.value] == 2
    assert metrics.by_status[RequestStatus.DENIED.value] == 1

    env.clock.advance(3600)
    with open_store(env.db_path) as store:
        later = compute_metrics(store, org_id="org_main", sla_seconds=3600, now=env.clock.now())
    # the auto-allowed request is still open (never executed) and now past SLA
    assert later.sla_breaches == 1
