"""Typed application errors mapped to HTTP responses by the API layer."""

from __future__ import annotations


class AgentGateError(Exception):
    """Base error carrying an HTTP status and a machine-readable code."""

    status_code = 400
    code = "bad_request"

    def __init__(self, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.field = field

    def to_dict(self) -> dict[str, object]:
        return {"error": {"code": self.code, "message": self.message, "field": self.field}}


class ValidationError(AgentGateError):
    status_code = 422
    code = "validation_error"


class Unauthorized(AgentGateError):
    status_code = 401
    code = "unauthorized"


class Forbidden(AgentGateError):
    status_code = 403
    code = "forbidden"


class NotFound(AgentGateError):
    status_code = 404
    code = "not_found"


class Conflict(AgentGateError):
    status_code = 409
    code = "conflict"


class RateLimited(AgentGateError):
    status_code = 429
    code = "rate_limited"

    def __init__(self, message: str, *, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class ExecutorError(AgentGateError):
    status_code = 502
    code = "executor_error"


class DatabaseUnavailable(AgentGateError):
    status_code = 503
    code = "database_unavailable"


class PolicyValidationError(ValidationError):
    code = "invalid_policy"
