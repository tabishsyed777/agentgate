from __future__ import annotations

import io
import json
import logging

from agentgate.logging import (
    REDACTED,
    JsonFormatter,
    configure_logging,
    log_request,
    redact_args,
)


def test_redact_args_nested() -> None:
    payload = {
        "path": "/sandbox/a.txt",
        "password": "hunter2",
        "nested": {"api_key": "abc", "ok": 1},
        "items": [{"token": "t"}, "Bearer abcdef"],
        "tuple": ("x", "sk-abcdefgh123"),
    }
    redacted = redact_args(payload)
    assert redacted["path"] == "/sandbox/a.txt"
    assert redacted["password"] == REDACTED
    assert redacted["nested"] == {"api_key": REDACTED, "ok": 1}
    assert redacted["items"] == [{"token": REDACTED}, REDACTED]
    assert redacted["tuple"] == ["x", REDACTED]


def test_redact_args_depth_limit() -> None:
    value: object = "leaf"
    for _ in range(12):
        value = {"a": value}
    assert "truncated" in json.dumps(redact_args(value))


def test_json_formatter_merges_event_and_redacts() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("agentgate.test.json")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.info("request", extra={"event": {"password": "hunter2", "path": "/x"}})
    payload = json.loads(stream.getvalue())
    assert payload["message"] == "request"
    assert payload["password"] == REDACTED
    assert payload["path"] == "/x"
    assert payload["level"] == "INFO"
    assert "ts" in payload


def test_json_formatter_extra_and_exception() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("agentgate.test.exc")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        logger.exception("failed", extra={"user_id": "usr_1"})
    payload = json.loads(stream.getvalue())
    assert payload["user_id"] == "usr_1"
    assert "RuntimeError" in payload["exception"]


def test_configure_logging_installs_json_handler() -> None:
    configure_logging("DEBUG")
    root = logging.getLogger()
    assert root.level == logging.DEBUG
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0].formatter, JsonFormatter)


def test_log_request_record() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("agentgate.http")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    log_request(
        request_id="r1", method="GET", path="/healthz", status=200, duration_ms=1.25, user_id=None
    )
    payload = json.loads(stream.getvalue())
    assert payload["request_id"] == "r1"
    assert payload["method"] == "GET"
    assert payload["status"] == 200
    assert payload["duration_ms"] == 1.25
    assert payload["user_id"] is None
