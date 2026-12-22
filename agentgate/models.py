"""Domain enums and Pydantic API models."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Role(StrEnum):
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"


class Effect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RequestStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"
    EXECUTION_FAILED = "EXECUTION_FAILED"


class Action(StrEnum):
    APPROVE = "approve"
    DENY = "deny"
    CANCEL = "cancel"
    EXECUTE = "execute"
    EXPIRE = "expire"


class ArgOp(StrEnum):
    EQUALS = "equals"
    PREFIX = "prefix"
    SUFFIX = "suffix"
    CONTAINS = "contains"
    REGEX = "regex"
    ONE_OF = "one_of"
    EXISTS = "exists"
    GT = "gt"
    LT = "lt"
    GTE = "gte"
    LTE = "lte"


class AuditEventType(StrEnum):
    REQUEST_SUBMITTED = "request_submitted"
    REQUEST_APPROVED = "request_approved"
    REQUEST_DENIED = "request_denied"
    REQUEST_CANCELLED = "request_cancelled"
    REQUEST_EXPIRED = "request_expired"
    REQUEST_EXECUTED = "request_executed"
    REQUEST_EXECUTION_FAILED = "request_execution_failed"
    POLICY_CREATED = "policy_created"
    POLICY_UPDATED = "policy_updated"
    SESSION_LOGIN = "session_login"
    SESSION_LOGOUT = "session_logout"


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- identity


class UserOut(ApiModel):
    id: str
    username: str
    role: Role
    org_id: str
    active: bool


class LoginIn(ApiModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


class LoginOut(ApiModel):
    user: UserOut
    csrf_token: str


class UserList(ApiModel):
    items: list[UserOut]


# ---------------------------------------------------------------- policies


class ArgRule(ApiModel):
    field: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.\[\]-]+$")
    op: ArgOp
    value: Any = None


class PolicyIn(ApiModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=1000)
    priority: int = Field(ge=0, le=1000)
    effect: Effect
    tool_pattern: str = Field(min_length=1, max_length=200)
    arg_rules: list[ArgRule] = Field(default_factory=list, max_length=20)
    enabled: bool = True


class PolicyPatch(ApiModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=1000)
    priority: int | None = Field(default=None, ge=0, le=1000)
    effect: Effect | None = None
    tool_pattern: str | None = Field(default=None, min_length=1, max_length=200)
    arg_rules: list[ArgRule] | None = Field(default=None, max_length=20)
    enabled: bool | None = None


class PolicyOut(ApiModel):
    id: str
    org_id: str
    name: str
    description: str
    priority: int
    effect: Effect
    tool_pattern: str
    arg_rules: list[ArgRule]
    enabled: bool
    version: int
    created_by: str
    created_at: str
    updated_at: str


class PolicyList(ApiModel):
    items: list[PolicyOut]


# ---------------------------------------------------------------- requests


class RequestIn(ApiModel):
    tool: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.:-]+$")
    args: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int | None = Field(default=None, ge=60, le=604800)


class RequestOut(ApiModel):
    id: str
    org_id: str
    requester_id: str
    tool: str
    args: dict[str, Any]
    status: RequestStatus
    initial_decision: Effect
    matched_policy_id: str | None
    decision_reason: str
    risk_score: int
    created_at: str
    expires_at: str
    decided_by: str | None
    decided_at: str | None
    decision_note: str | None
    executed_at: str | None
    execution_result: Any
    execution_error: str | None


class RequestPage(ApiModel):
    items: list[RequestOut]
    total: int
    limit: int
    offset: int


class ApproveIn(ApiModel):
    note: str | None = Field(default=None, max_length=500)


class DenyIn(ApiModel):
    note: str = Field(min_length=1, max_length=500)


# ---------------------------------------------------------------- audit / metrics


class AuditEventOut(ApiModel):
    seq: int
    id: str
    org_id: str
    actor_id: str | None
    event_type: str
    subject_type: str
    subject_id: str
    detail: dict[str, Any]
    prev_hash: str
    hash: str
    created_at: str


class AuditPage(ApiModel):
    items: list[AuditEventOut]
    total: int


class AuditVerifyOut(ApiModel):
    valid: bool
    events: int
    first_broken_seq: int | None = None


class MetricsOut(ApiModel):
    submitted: int
    by_status: dict[str, int]
    auto_allowed: int
    auto_denied: int
    auto_allow_share: float
    approval_rate: float | None
    median_decision_latency_seconds: float | None
    sla_breaches: int
    pending: int
    oldest_pending_age_seconds: float | None


class HealthOut(ApiModel):
    status: Literal["ok", "degraded"]
    version: str
    db: Literal["ok", "error"]


class ErrorBody(ApiModel):
    code: str
    message: str
    field: str | None = None


class ErrorOut(ApiModel):
    error: ErrorBody
