"""Use cases: submission, decisions, execution, policies, audit and metrics.

Authorization and tenancy are enforced here (not only in the UI), inside the
same transactions that mutate state.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from agentgate.audit import VerifyResult, append_event, verify_chain
from agentgate.auth import (
    SessionContext,
    User,
    authenticate_api_token,
    authenticate_password,
    create_session,
    generate_id,
    get_session,
    revoke_session,
)
from agentgate.clock import Clock, to_iso
from agentgate.config import Config
from agentgate.errors import (
    Conflict,
    ExecutorError,
    Forbidden,
    NotFound,
    RateLimited,
    Unauthorized,
    ValidationError,
)
from agentgate.executor import Executor, execute_safely
from agentgate.metrics import compute_metrics
from agentgate.models import (
    Action,
    ArgRule,
    AuditEventType,
    AuditPage,
    AuditVerifyOut,
    Effect,
    MetricsOut,
    PolicyIn,
    PolicyOut,
    PolicyPatch,
    RequestOut,
    RequestPage,
    RequestStatus,
    Role,
    UserOut,
)
from agentgate.policies import evaluate, validate_arg_rules, validate_tool_pattern
from agentgate.risk import score_risk
from agentgate.state_machine import resolve
from agentgate.store import Store, open_store

IdFactory = Callable[[str], str]

_TERMINAL_EVENT = {
    Action.APPROVE: AuditEventType.REQUEST_APPROVED,
    Action.DENY: AuditEventType.REQUEST_DENIED,
    Action.CANCEL: AuditEventType.REQUEST_CANCELLED,
}

MAX_KEY_LENGTH = 128
MAX_ARGS_DEPTH = 8


class RateLimiter:
    """Fixed-window sliding counter, per process. Not shared across workers."""

    def __init__(self, *, limit: int, clock: Clock, window_seconds: float = 60.0) -> None:
        self._limit = limit
        self._window = window_seconds
        self._clock = clock
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = self._clock.now().timestamp()
        cutoff = now - self._window
        with self._lock:
            bucket = self._events.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                retry_after = max(1, int(bucket[0] + self._window - now) + 1)
                raise RateLimited(
                    f"rate limit of {self._limit} submissions/minute exceeded",
                    retry_after=retry_after,
                )
            bucket.append(now)


def _require_role(user: User, *roles: Role) -> None:
    if user.role not in roles:
        raise Forbidden("your role is not allowed to perform this action")


def can_view(user: User, request: RequestOut) -> bool:
    if request.org_id != user.org_id:
        return False
    if user.role is Role.OPERATOR:
        return request.requester_id == user.id
    return True


def _depth(value: Any, current: int = 0) -> int:
    if current > MAX_ARGS_DEPTH + 1:
        return current
    if isinstance(value, dict):
        return max((_depth(item, current + 1) for item in value.values()), default=current)
    if isinstance(value, list):
        return max((_depth(item, current + 1) for item in value), default=current)
    return current


def _validate_idempotency_key(key: str) -> None:
    if not 1 <= len(key) <= MAX_KEY_LENGTH:
        raise ValidationError(
            f"Idempotency-Key must be 1-{MAX_KEY_LENGTH} characters", field="Idempotency-Key"
        )
    if any(ord(char) < 32 or ord(char) > 126 for char in key):
        raise ValidationError(
            "Idempotency-Key must be visible ASCII characters", field="Idempotency-Key"
        )


def _canonical_args(args: dict[str, Any]) -> str:
    try:
        return json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError("args must be JSON-serializable", field="args") from exc


class Service:
    def __init__(
        self,
        *,
        db_path: Path | str,
        config: Config,
        clock: Clock,
        executor: Executor,
        id_factory: IdFactory = generate_id,
        rate_limiter: RateLimiter | None = None,
    ) -> None:
        self._db_path = db_path
        self.config = config
        self.clock = clock
        self.executor = executor
        self._new_id = id_factory
        self.rate_limiter = rate_limiter or RateLimiter(
            limit=config.rate_limit_per_minute, clock=clock
        )
        self._secret = config.security.secret

    def now(self) -> datetime:
        return self.clock.now()

    # ------------------------------------------------------------ identity

    def login(self, *, username: str, password: str) -> tuple[UserOut, str, str]:
        now = self.now()
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            user = authenticate_password(store.conn, username=username, password=password)
            if user is None:
                raise Unauthorized("invalid username or password")
            session_id, csrf, cookie = create_session(
                store.conn,
                user_id=user.id,
                secret=self._secret,
                ttl_seconds=self.config.security.session_ttl_seconds,
                now=now,
            )
            append_event(
                store.conn,
                event_id=self._new_id("aud"),
                org_id=user.org_id,
                actor_id=user.id,
                event_type=AuditEventType.SESSION_LOGIN.value,
                subject_type="session",
                subject_id=session_id,
                detail={},
                now=now,
            )
            return self._user_out(user), csrf, cookie

    def logout(self, session: SessionContext) -> None:
        now = self.now()
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            revoke_session(store.conn, session_id=session.session_id, now=now)
            append_event(
                store.conn,
                event_id=self._new_id("aud"),
                org_id=session.user.org_id,
                actor_id=session.user.id,
                event_type=AuditEventType.SESSION_LOGOUT.value,
                subject_type="session",
                subject_id=session.session_id,
                detail={},
                now=now,
            )

    def session_from_cookie(self, cookie: str) -> SessionContext | None:
        with open_store(self._db_path) as store:
            return get_session(store.conn, cookie_value=cookie, secret=self._secret, now=self.now())

    def user_from_token(self, token: str) -> User | None:
        with open_store(self._db_path) as store:
            return authenticate_api_token(store.conn, token)

    def me(self, actor: User) -> UserOut:
        return self._user_out(actor)

    def list_users(self, actor: User) -> list[UserOut]:
        _require_role(actor, Role.ADMIN)
        with open_store(self._db_path) as store:
            return store.list_users(org_id=actor.org_id)

    # ------------------------------------------------------------ requests

    def submit(
        self,
        actor: User,
        *,
        tool: str,
        args: dict[str, Any],
        idempotency_key: str,
        ttl_seconds: int | None = None,
    ) -> tuple[RequestOut, bool]:
        _validate_idempotency_key(idempotency_key)
        serialized = _canonical_args(args)
        if len(serialized) > self.config.max_args_chars:
            raise ValidationError(
                f"args exceed {self.config.max_args_chars} serialized characters", field="args"
            )
        if _depth(args) > MAX_ARGS_DEPTH:
            raise ValidationError(f"args nesting exceeds {MAX_ARGS_DEPTH} levels", field="args")
        ttl = ttl_seconds if ttl_seconds is not None else self.config.default_ttl_seconds
        if not 60 <= ttl <= self.config.max_ttl_seconds:
            raise ValidationError(
                f"ttl_seconds must be between 60 and {self.config.max_ttl_seconds}",
                field="ttl_seconds",
            )
        self.rate_limiter.check(actor.id)
        now = self.now()
        args_digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            existing = store.find_request_by_idempotency(
                org_id=actor.org_id,
                requester_id=actor.id,
                idempotency_key=idempotency_key,
            )
            if existing is not None:
                return self._view(actor, existing), False
            decision = evaluate(
                store.list_policies(org_id=actor.org_id, enabled_only=True), tool, args
            )
            risk = score_risk(tool, args, sandbox_root=self.config.sandbox_root)
            if decision.effect is Effect.DENY:
                status = RequestStatus.DENIED
            elif decision.effect is Effect.ALLOW:
                status = RequestStatus.APPROVED
            else:
                status = RequestStatus.PENDING
            request_id = self._new_id("req")
            request = store.insert_request(
                request_id=request_id,
                org_id=actor.org_id,
                requester_id=actor.id,
                tool=tool,
                args=args,
                idempotency_key=idempotency_key,
                status=status,
                initial_decision=decision.effect,
                matched_policy_id=decision.policy_id,
                decision_reason=decision.reason,
                risk_score=risk,
                created_at=to_iso(now),
                expires_at=to_iso(now + timedelta(seconds=ttl)),
            )
            append_event(
                store.conn,
                event_id=self._new_id("aud"),
                org_id=actor.org_id,
                actor_id=actor.id,
                event_type=AuditEventType.REQUEST_SUBMITTED.value,
                subject_type="request",
                subject_id=request_id,
                detail={
                    "tool": tool,
                    "initial_decision": decision.effect.value,
                    "policy_id": decision.policy_id,
                    "status": status.value,
                    "risk_score": risk,
                    "args_digest": args_digest,
                },
                now=now,
            )
            return self._view(actor, request), True

    def get(self, actor: User, request_id: str) -> RequestOut:
        now = self.now()
        with open_store(self._db_path) as store:
            with store.transaction(immediate=True):
                self._expire_due(store, now=now, org_id=actor.org_id)
            request = store.get_request(request_id)
            if request is None or not can_view(actor, request):
                raise NotFound("request not found")
            return self._view(actor, request)

    def list_requests(
        self,
        actor: User,
        *,
        status: RequestStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> RequestPage:
        now = self.now()
        with open_store(self._db_path) as store:
            with store.transaction(immediate=True):
                self._expire_due(store, now=now, org_id=actor.org_id)
            requester_id = actor.id if actor.role is Role.OPERATOR else None
            items, total = store.list_requests(
                org_id=actor.org_id,
                requester_id=requester_id,
                status=status,
                limit=limit,
                offset=offset,
            )
            return RequestPage(
                items=[self._view(actor, item) for item in items],
                total=total,
                limit=limit,
                offset=offset,
            )

    def decide(
        self,
        actor: User,
        request_id: str,
        action: Action,
        *,
        note: str | None = None,
    ) -> RequestOut:
        if action is Action.EXECUTE:
            return self.execute(actor, request_id)
        if action is Action.EXPIRE:
            raise ValidationError("expire is a system action, not a user action")
        if action in (Action.APPROVE, Action.DENY):
            _require_role(actor, Role.APPROVER, Role.ADMIN)
        if action is Action.DENY:
            if note is None or not 1 <= len(note) <= 500:
                raise ValidationError(
                    "a note of 1-500 characters is required to deny", field="note"
                )
        elif note is not None and len(note) > 500:
            raise ValidationError("note is limited to 500 characters", field="note")

        now = self.now()
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            self._expire_due(store, now=now, org_id=actor.org_id)
            request = store.get_request(request_id)
            if request is None or not can_view(actor, request):
                raise NotFound("request not found")
            if action is Action.CANCEL and not (
                request.requester_id == actor.id or actor.role is Role.ADMIN
            ):
                raise Forbidden("only the requester or an admin can cancel")
            target = resolve(request.status, action)
            is_decision = action in (Action.APPROVE, Action.DENY)
            updated = store.update_request_status(
                request_id=request.id,
                expected=request.status,
                status=target,
                decided_by=actor.id if is_decision else None,
                decided_at=to_iso(now) if is_decision else None,
                decision_note=note if is_decision else None,
            )
            if not updated:
                raise Conflict("request changed concurrently; reload and retry")
            append_event(
                store.conn,
                event_id=self._new_id("aud"),
                org_id=request.org_id,
                actor_id=actor.id,
                event_type=_TERMINAL_EVENT[action].value,
                subject_type="request",
                subject_id=request.id,
                detail={
                    "from_status": request.status.value,
                    "to_status": target.value,
                    "note": note or "",
                },
                now=now,
            )
            fresh = store.get_request(request.id)
            if fresh is None:  # pragma: no cover - update just succeeded
                raise Conflict("request disappeared during update")
            return self._view(actor, fresh)

    def execute(self, actor: User, request_id: str) -> RequestOut:
        _require_role(actor, Role.APPROVER, Role.ADMIN)
        now = self.now()
        failure: ExecutorError | None = None
        final: RequestOut | None = None
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            self._expire_due(store, now=now, org_id=actor.org_id)
            request = store.get_request(request_id)
            if request is None or not can_view(actor, request):
                raise NotFound("request not found")
            if request.status is not RequestStatus.APPROVED:
                raise Conflict(f"cannot execute a request in state {request.status.value}")
            # The write lock is held for the whole execution so a request is
            # executed at most once even under concurrent callers.
            outcome = execute_safely(self.executor, request.tool, request.args)
            target = RequestStatus.EXECUTED if outcome.ok else RequestStatus.EXECUTION_FAILED
            updated = store.update_request_status(
                request_id=request.id,
                expected=RequestStatus.APPROVED,
                status=target,
                executed_at=to_iso(now),
                execution_result=outcome.result,
                execution_error=outcome.error,
            )
            if not updated:
                raise Conflict("request changed concurrently; reload and retry")
            append_event(
                store.conn,
                event_id=self._new_id("aud"),
                org_id=request.org_id,
                actor_id=actor.id,
                event_type=(
                    AuditEventType.REQUEST_EXECUTED.value
                    if outcome.ok
                    else AuditEventType.REQUEST_EXECUTION_FAILED.value
                ),
                subject_type="request",
                subject_id=request.id,
                detail={"tool": request.tool, "ok": outcome.ok, "error": outcome.error},
                now=now,
            )
            fresh = store.get_request(request.id)
            if fresh is None:  # pragma: no cover - update just succeeded
                raise Conflict("request disappeared during update")
            final = self._view(actor, fresh)
            if not outcome.ok:
                failure = ExecutorError(outcome.error or "execution failed")
        if failure is not None:
            raise failure
        if final is None:  # pragma: no cover - the block always sets it
            raise Conflict("execution produced no result")
        return final

    def expire(self, *, org_id: str | None = None) -> int:
        now = self.now()
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            return self._expire_due(store, now=now, org_id=org_id)

    def request_audit(self, actor: User, request_id: str) -> AuditPage:
        with open_store(self._db_path) as store:
            request = store.get_request(request_id)
            if request is None or not can_view(actor, request):
                raise NotFound("request not found")
            items, total = store.list_audit(
                subject_type="request", subject_id=request_id, limit=200, offset=0
            )
            return AuditPage(items=items, total=total)

    # ------------------------------------------------------------ policies

    def list_policies(self, actor: User) -> list[PolicyOut]:
        _require_role(actor, Role.ADMIN)
        with open_store(self._db_path) as store:
            return store.list_policies(org_id=actor.org_id)

    def create_policy(self, actor: User, payload: PolicyIn) -> PolicyOut:
        _require_role(actor, Role.ADMIN)
        validate_tool_pattern(payload.tool_pattern)
        validate_arg_rules(payload.arg_rules)
        now = self.now()
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            if store.policy_name_exists(org_id=actor.org_id, name=payload.name):
                raise Conflict("a policy with that name already exists")
            policy = store.insert_policy(
                policy_id=self._new_id("pol"),
                org_id=actor.org_id,
                name=payload.name,
                description=payload.description,
                priority=payload.priority,
                effect=payload.effect,
                tool_pattern=payload.tool_pattern,
                arg_rules=payload.arg_rules,
                enabled=payload.enabled,
                created_by=actor.id,
                now=to_iso(now),
            )
            append_event(
                store.conn,
                event_id=self._new_id("aud"),
                org_id=actor.org_id,
                actor_id=actor.id,
                event_type=AuditEventType.POLICY_CREATED.value,
                subject_type="policy",
                subject_id=policy.id,
                detail={
                    "name": policy.name,
                    "effect": policy.effect.value,
                    "priority": policy.priority,
                    "tool_pattern": policy.tool_pattern,
                },
                now=now,
            )
            return policy

    def update_policy(self, actor: User, policy_id: str, patch: PolicyPatch) -> PolicyOut:
        _require_role(actor, Role.ADMIN)
        changes = patch.model_dump(exclude_unset=True, exclude_none=True)
        if not changes:
            raise ValidationError("no fields to update", field=None)
        if "tool_pattern" in changes:
            validate_tool_pattern(str(changes["tool_pattern"]))
        if "arg_rules" in changes:
            validate_arg_rules([ArgRule.model_validate(item) for item in changes["arg_rules"]])
        now = self.now()
        with open_store(self._db_path) as store, store.transaction(immediate=True):
            current = store.get_policy(policy_id=policy_id, org_id=actor.org_id)
            if current is None:
                raise NotFound("policy not found")
            updates: dict[str, Any] = {}
            for key, value in changes.items():
                if key == "effect":
                    updates["effect"] = Effect(str(value)).value
                elif key == "arg_rules":
                    updates["arg_rules_json"] = json.dumps(
                        [ArgRule.model_validate(item).model_dump(mode="json") for item in value]
                    )
                elif key == "enabled":
                    updates["enabled"] = 1 if value else 0
                else:
                    updates[key] = value
            if "name" in updates and store.policy_name_exists(
                org_id=actor.org_id, name=str(updates["name"]), exclude_id=policy_id
            ):
                raise Conflict("a policy with that name already exists")
            updated = store.update_policy(
                policy_id=policy_id, org_id=actor.org_id, updates=updates, now=to_iso(now)
            )
            if updated is None:
                raise NotFound("policy not found")
            append_event(
                store.conn,
                event_id=self._new_id("aud"),
                org_id=actor.org_id,
                actor_id=actor.id,
                event_type=AuditEventType.POLICY_UPDATED.value,
                subject_type="policy",
                subject_id=policy_id,
                detail={
                    "name": updated.name,
                    "version": updated.version,
                    "changed_fields": sorted(changes),
                },
                now=now,
            )
            return updated

    # ------------------------------------------------------------ audit / metrics

    def list_audit(self, actor: User, *, limit: int = 50, offset: int = 0) -> AuditPage:
        _require_role(actor, Role.ADMIN)
        with open_store(self._db_path) as store:
            items, total = store.list_audit(org_id=actor.org_id, limit=limit, offset=offset)
            return AuditPage(items=items, total=total)

    def verify_audit(self, actor: User) -> AuditVerifyOut:
        _require_role(actor, Role.ADMIN)
        with open_store(self._db_path) as store:
            result: VerifyResult = verify_chain(store.conn)
        return AuditVerifyOut(
            valid=result.valid,
            events=result.events,
            first_broken_seq=result.first_broken_seq,
        )

    def metrics(self, actor: User) -> MetricsOut:
        _require_role(actor, Role.ADMIN)
        with open_store(self._db_path) as store:
            return compute_metrics(
                store, org_id=actor.org_id, sla_seconds=self.config.sla_seconds, now=self.now()
            )

    # ------------------------------------------------------------ internals

    def _expire_due(self, store: Store, *, now: datetime, org_id: str | None = None) -> int:
        expired = 0
        for request_id in store.expire_due(now_iso=to_iso(now), org_id=org_id):
            request = store.get_request(request_id)
            if request is None or request.status not in (
                RequestStatus.PENDING,
                RequestStatus.APPROVED,
            ):
                continue
            if store.update_request_status(
                request_id=request_id, expected=request.status, status=RequestStatus.EXPIRED
            ):
                append_event(
                    store.conn,
                    event_id=self._new_id("aud"),
                    org_id=request.org_id,
                    actor_id=None,
                    event_type=AuditEventType.REQUEST_EXPIRED.value,
                    subject_type="request",
                    subject_id=request_id,
                    detail={
                        "from_status": request.status.value,
                        "to_status": RequestStatus.EXPIRED.value,
                    },
                    now=now,
                )
                expired += 1
        return expired

    def _view(self, actor: User, request: RequestOut) -> RequestOut:
        if actor.id == request.requester_id:
            return request
        from agentgate.logging import redact_args

        return request.model_copy(update={"args": redact_args(request.args)})

    @staticmethod
    def _user_out(user: User) -> UserOut:
        return UserOut(
            id=user.id,
            username=user.username,
            role=user.role,
            org_id=user.org_id,
            active=user.active,
        )
