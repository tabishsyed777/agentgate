"""Structured JSON logging with redaction of secret-looking values."""

from __future__ import annotations

import json
import logging
import re
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

REDACTED = "••••"

SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|credential|cookie)", re.IGNORECASE
)
SECRET_VALUE_RES = (
    re.compile(r"^Bearer\s+\S+$", re.IGNORECASE),
    re.compile(r"^sk-[A-Za-z0-9_-]{8,}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{8,}$"),
    re.compile(r"^AKIA[0-9A-Z]{12,}$"),
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{8,}$"),
)

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

_STANDARD_RECORD_KEYS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
    }
)


def redact_args(args: Any, *, depth: int = 0) -> Any:
    """Recursively redact secret-looking keys and values (bounded depth)."""
    if depth > 8:
        return "<truncated>"
    if isinstance(args, dict):
        return {
            str(key): REDACTED
            if SECRET_KEY_RE.search(str(key))
            else redact_args(value, depth=depth + 1)
            for key, value in args.items()
        }
    if isinstance(args, list):
        return [redact_args(item, depth=depth + 1) for item in args]
    if isinstance(args, tuple):
        return [redact_args(item, depth=depth + 1) for item in args]
    if isinstance(args, str):
        return REDACTED if any(p.match(args) for p in SECRET_VALUE_RES) else args
    return args


class JsonFormatter(logging.Formatter):
    """One JSON object per line; ``extra={"event": {...}}`` is merged at top level."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        event = getattr(record, "event", None)
        if isinstance(event, dict):
            payload.update(redact_args(event))
        for key, value in record.__dict__.items():
            if key not in _STANDARD_RECORD_KEYS and key not in {"event", "message"}:
                payload[key] = redact_args(value)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Install a single JSON stream handler (idempotent)."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(stream=sys.stderr)
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)
    root.setLevel(level.upper())


def log_request(
    *,
    request_id: str,
    method: str,
    path: str,
    status: int,
    duration_ms: float,
    user_id: str | None,
) -> None:
    logging.getLogger("agentgate.http").info(
        "request",
        extra={
            "event": {
                "request_id": request_id,
                "method": method,
                "path": path,
                "status": status,
                "duration_ms": round(duration_ms, 3),
                "user_id": user_id,
            }
        },
    )
