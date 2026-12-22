"""Tool executors: deterministic fake adapters by default, optional real HTTP."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlparse

from agentgate.config import Config


class ExecutorFailure(Exception):
    """Raised by an executor when a call cannot be performed."""


class Executor(Protocol):
    def execute(self, tool: str, args: Mapping[str, Any]) -> Any: ...


@dataclass(frozen=True)
class ExecutionOutcome:
    ok: bool
    result: Any
    error: str | None


def _digest(tool: str, args: Mapping[str, Any]) -> str:
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{tool}:{canonical}".encode()).hexdigest()


class FakeExecutor:
    """Deterministic, offline results. Never echoes arguments (they may be secret)."""

    def execute(self, tool: str, args: Mapping[str, Any]) -> Any:
        if tool.startswith("fail.") or tool == "test.fail":
            raise ExecutorFailure("simulated executor failure")
        digest = _digest(tool, args)
        if tool.startswith("fs.read"):
            return {"tool": tool, "content": f"synthetic content {digest[:8]}", "bytes": 24}
        if tool.startswith("fs.write"):
            return {"tool": tool, "written": True, "digest": digest[:16]}
        if tool.startswith("http"):
            return {"tool": tool, "status": 200, "body_digest": digest[:16]}
        if tool.startswith("email"):
            return {"tool": tool, "message_id": f"msg_{digest[:12]}"}
        if tool.startswith("db"):
            return {"tool": tool, "rows": int(digest[:2], 16) % 10, "digest": digest[:16]}
        if tool.startswith("shell"):
            return {"tool": tool, "exit_code": 0, "stdout": f"<simulated> {digest[:8]}"}
        return {"tool": tool, "digest": digest[:16]}


class HttpExecutor:
    """Optional real adapter. Only hosts explicitly allowlisted can be reached."""

    def __init__(self, allow_hosts: tuple[str, ...], *, timeout: float = 5.0) -> None:
        if not allow_hosts:
            raise ValueError("http executor requires a non-empty allowlist")
        self._allow_hosts = frozenset(allow_hosts)
        self._timeout = timeout

    def execute(self, tool: str, args: Mapping[str, Any]) -> Any:
        import httpx

        url = args.get("url")
        if not isinstance(url, str):
            raise ExecutorFailure("http executor requires a string 'url' argument")
        host = (urlparse(url).hostname or "").lower()
        if host not in self._allow_hosts:
            raise ExecutorFailure(f"host not allowed: {host or '<none>'}")
        try:
            response = httpx.get(url, timeout=self._timeout, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise ExecutorFailure(f"http request failed: {type(exc).__name__}") from exc
        return {
            "tool": tool,
            "status_code": response.status_code,
            "body_digest": hashlib.sha256(response.content).hexdigest()[:16],
        }


def build_executor(config: Config) -> Executor:
    if config.executor_kind == "http":
        return HttpExecutor(config.http_allow_hosts)
    return FakeExecutor()


def execute_safely(executor: Executor, tool: str, args: Mapping[str, Any]) -> ExecutionOutcome:
    """Run the executor, converting failures into a stored outcome.

    Only ``ExecutorFailure`` messages (which we control) are surfaced; other
    exception text might contain secrets and is replaced by its class name.
    """
    try:
        return ExecutionOutcome(ok=True, result=executor.execute(tool, args), error=None)
    except ExecutorFailure as exc:
        return ExecutionOutcome(ok=False, result=None, error=str(exc))
    except Exception as exc:
        return ExecutionOutcome(
            ok=False, result=None, error=f"executor error ({type(exc).__name__})"
        )
