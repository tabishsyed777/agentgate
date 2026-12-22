"""Deterministic, documented risk scoring (SPEC section 6).

The score is advisory: authorization never depends on it. It is monotone in the
capability class and in each argument adjustment by construction.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse

from agentgate.logging import SECRET_KEY_RE

READ_WORDS = frozenset({"read", "get", "list", "fetch", "file", "fs", "open", "stat"})
WRITE_WORDS = frozenset({"write", "update", "delete", "create", "move", "copy", "remove"})
NETWORK_WORDS = frozenset({"http", "url", "webhook", "send", "email", "request", "post"})
EXEC_WORDS = frozenset({"exec", "shell", "run", "spawn", "evaluate", "eval"})

CAPABILITY_WEIGHTS = {"READ": 10, "WRITE": 30, "NETWORK": 40, "EXEC": 60}
DEFAULT_CAPABILITY = 25
MAX_SCORE = 100

_URL_RE = re.compile(r"^(https?)://([^/?#]+)", re.IGNORECASE)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_SHELL_META = frozenset(";|&$`\n")
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _tokens(tool: str) -> set[str]:
    return {token for token in re.split(r"[.:_-]+", tool.lower()) if token}


def capability(tool: str) -> tuple[str, int]:
    tokens = _tokens(tool)
    if tokens & EXEC_WORDS:
        return "EXEC", CAPABILITY_WEIGHTS["EXEC"]
    if tokens & NETWORK_WORDS:
        return "NETWORK", CAPABILITY_WEIGHTS["NETWORK"]
    if tokens & WRITE_WORDS:
        return "WRITE", CAPABILITY_WEIGHTS["WRITE"]
    if tokens & READ_WORDS:
        return "READ", CAPABILITY_WEIGHTS["READ"]
    return "UNKNOWN", DEFAULT_CAPABILITY


def _iter_strings(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 8:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item, depth + 1)


def _iter_keys(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 8:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _iter_keys(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_keys(item, depth + 1)


def _looks_like_path(value: str) -> bool:
    return value.startswith(("/", "./", "../", "~")) or bool(_WINDOWS_PATH_RE.match(value))


def _path_outside_sandbox(value: str, sandbox_root: str) -> bool:
    normalized_root = posixpath.normpath(sandbox_root)
    normalized = posixpath.normpath(value.replace("\\", "/"))
    if not normalized.startswith("/"):
        return True
    return not (normalized == normalized_root or normalized.startswith(normalized_root + "/"))


def _adjustments(args: dict[str, Any], sandbox_root: str) -> int:
    total = 0
    strings = list(_iter_strings(args))
    if any(
        _looks_like_path(value) and _path_outside_sandbox(value, sandbox_root) for value in strings
    ):
        total += 15
    if any(any(char in value for char in _SHELL_META) for value in strings):
        total += 15
    for value in strings:
        match = _URL_RE.match(value)
        if match is not None:
            host = (urlparse(value).hostname or "").lower()
            if host not in _LOCAL_HOSTS:
                total += 10
            break
    if any(SECRET_KEY_RE.search(key) for key in _iter_keys(args)):
        total += 10
    return total


def score_risk(tool: str, args: dict[str, Any], *, sandbox_root: str = "/sandbox") -> int:
    _, base = capability(tool)
    return min(MAX_SCORE, base + _adjustments(args, sandbox_root))
