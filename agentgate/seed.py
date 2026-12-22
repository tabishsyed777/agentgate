"""Deterministic synthetic seed data.

Everything that would otherwise be random (ids, salts, tokens, timestamps) is
derived from the configured seed and a fixed base time, so two fresh databases
seeded with the same configuration are byte-for-byte identical.
"""

from __future__ import annotations

import hashlib
import itertools
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentgate.auth import User, create_user
from agentgate.clock import FixedClock, to_iso
from agentgate.config import Config
from agentgate.db import connect
from agentgate.executor import FakeExecutor
from agentgate.models import Action, ArgOp, ArgRule, Effect, PolicyIn, RequestOut, Role
from agentgate.service import Service

BASE_TIME = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)
SANDBOX = "/sandbox"


def _deterministic_id_factory() -> Callable[[str], str]:
    counter = itertools.count(1)

    def factory(prefix: str) -> str:
        return f"{prefix}_{next(counter):06d}"

    return factory


def _org(conn: sqlite3.Connection, org_id: str, name: str, now: datetime) -> None:
    conn.execute(
        "INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)",
        (org_id, name, to_iso(now)),
    )


def _salt(seed: int, username: str) -> str:
    return hashlib.sha256(f"{seed}:{username}".encode()).hexdigest()[:32]


def seed(
    db_path: Path | str,
    *,
    config: Config | None = None,
    clock: FixedClock | None = None,
) -> dict[str, Any]:
    """Populate an empty, migrated database. Raises if data already exists."""
    cfg = config or Config.load()
    fixed_clock = clock or FixedClock(BASE_TIME)
    conn = connect(db_path)
    try:
        if conn.execute("SELECT 1 FROM orgs LIMIT 1").fetchone() is not None:
            raise RuntimeError("database already contains data; remove it before seeding")
        _org(conn, "org_acme", "Acme Robotics", fixed_clock.now())
        _org(conn, "org_globex", "Globex Manufacturing", fixed_clock.now())
    finally:
        conn.close()

    service = Service(
        db_path=db_path,
        config=cfg,
        clock=fixed_clock,
        executor=FakeExecutor(),
        id_factory=_deterministic_id_factory(),
    )
    iterations = cfg.security.pbkdf2_iterations
    credentials: list[dict[str, str]] = []
    users: dict[tuple[str, str], User] = {}

    specs = [
        ("org_acme", "acme", "admin", Role.ADMIN, "admin-pass-123"),
        ("org_acme", "acme", "approver", Role.APPROVER, "approver-pass-123"),
        ("org_acme", "acme", "operator", Role.OPERATOR, "operator-pass-123"),
        ("org_globex", "globex", "admin", Role.ADMIN, "globex-admin-pass-123"),
        ("org_globex", "globex", "approver", Role.APPROVER, "globex-approver-pass-123"),
        ("org_globex", "globex", "operator", Role.OPERATOR, "globex-operator-pass-123"),
    ]
    conn = connect(db_path)
    try:
        for org_id, prefix, role_name, role, password in specs:
            username = f"{prefix}-{role_name}"
            token = f"dev-token-{prefix}-{role_name}"
            user = create_user(
                conn,
                org_id=org_id,
                username=username,
                password=password,
                role=role,
                iterations=iterations,
                now=fixed_clock.now(),
                min_password_length=8,
                api_token=token,
                user_id=f"usr_{prefix}_{role_name}",
                salt=_salt(cfg.seed, username),
            )
            users[(prefix, role_name)] = user
            credentials.append(
                {
                    "org": org_id,
                    "role": role.value,
                    "username": username,
                    "password": password,
                    "api_token": token,
                }
            )
    finally:
        conn.close()

    acme_admin = users[("acme", "admin")]
    acme_operator = users[("acme", "operator")]
    acme_approver = users[("acme", "approver")]
    globex_admin = users[("globex", "admin")]
    globex_operator = users[("globex", "operator")]
    globex_approver = users[("globex", "approver")]

    acme_policies = [
        PolicyIn(
            name="block shell execution",
            description="Agents must never run shell commands.",
            priority=100,
            effect=Effect.DENY,
            tool_pattern="shell.*",
        ),
        PolicyIn(
            name="writes need review",
            description="Any filesystem write requires a human.",
            priority=90,
            effect=Effect.REQUIRE_APPROVAL,
            tool_pattern="fs.write",
        ),
        PolicyIn(
            name="network calls need review",
            description="Outbound HTTP requires a human.",
            priority=80,
            effect=Effect.REQUIRE_APPROVAL,
            tool_pattern="http.*",
        ),
        PolicyIn(
            name="database changes need review",
            description="Database access requires a human.",
            priority=70,
            effect=Effect.REQUIRE_APPROVAL,
            tool_pattern="db.*",
        ),
        PolicyIn(
            name="read inside sandbox",
            description="Read-only access is automatic inside the sandbox.",
            priority=10,
            effect=Effect.ALLOW,
            tool_pattern="fs.read",
            arg_rules=[ArgRule(field="path", op=ArgOp.PREFIX, value=SANDBOX)],
        ),
        PolicyIn(
            name="list inside sandbox",
            priority=10,
            effect=Effect.ALLOW,
            tool_pattern="fs.list",
            arg_rules=[ArgRule(field="path", op=ArgOp.PREFIX, value=SANDBOX)],
        ),
    ]
    for policy in acme_policies:
        service.create_policy(acme_admin, policy)

    globex_policies = [
        PolicyIn(
            name="block shell execution",
            priority=100,
            effect=Effect.DENY,
            tool_pattern="shell.*",
        ),
        PolicyIn(
            name="no external email",
            priority=95,
            effect=Effect.DENY,
            tool_pattern="email.*",
        ),
        PolicyIn(
            name="writes need review",
            priority=90,
            effect=Effect.REQUIRE_APPROVAL,
            tool_pattern="fs.write",
        ),
        PolicyIn(
            name="read inside sandbox",
            priority=10,
            effect=Effect.ALLOW,
            tool_pattern="fs.read",
            arg_rules=[ArgRule(field="path", op=ArgOp.PREFIX, value=SANDBOX)],
        ),
    ]
    for policy in globex_policies:
        service.create_policy(globex_admin, policy)

    requests: dict[str, RequestOut] = {}

    def submit(
        actor: User, name: str, tool: str, args: dict[str, Any], ttl: int = 86400
    ) -> RequestOut:
        request, created = service.submit(
            actor,
            tool=tool,
            args=args,
            idempotency_key=f"seed-{name}",
            ttl_seconds=ttl,
        )
        if not created:  # pragma: no cover - idempotency keys are unique per run
            raise RuntimeError(f"seed request {name} was not created")
        requests[name] = request
        return request

    submit(acme_operator, "read-ok", "fs.read", {"path": "/sandbox/notes.txt"})
    submit(acme_operator, "read-outside", "fs.read", {"path": "/etc/passwd"})
    submit(
        acme_operator,
        "write-report",
        "fs.write",
        {"path": "/sandbox/report.md", "content": "quarterly numbers"},
    )
    submit(acme_operator, "http-status", "http.get", {"url": "https://api.example.com/status"})
    submit(acme_operator, "shell-danger", "shell.run", {"command": "rm -rf /"})
    submit(acme_operator, "db-query", "db.query", {"sql": "select * from orders"})
    submit(
        acme_operator,
        "read-with-token",
        "fs.read",
        {"path": "/sandbox/creds.txt", "api_key": "sk-live-abc123456789"},
    )
    submit(
        globex_operator, "globex-write", "fs.write", {"path": "/sandbox/log.txt", "content": "x"}
    )
    submit(globex_operator, "globex-http", "http.get", {"url": "https://example.com"})

    fixed_clock.advance(120)
    service.decide(
        acme_approver, requests["write-report"].id, Action.APPROVE, note="sandbox path is fine"
    )
    requests["write-report"] = service.execute(acme_approver, requests["write-report"].id)
    service.decide(
        acme_approver,
        requests["http-status"].id,
        Action.DENY,
        note="external host is not allowlisted",
    )
    service.decide(
        globex_approver, requests["globex-write"].id, Action.APPROVE, note="sandbox write"
    )
    requests["globex-write"] = service.execute(globex_approver, requests["globex-write"].id)

    fixed_clock.advance(4000)  # leaves open requests past the 1h SLA
    return {
        "credentials": credentials,
        "requests": {name: request.status.value for name, request in requests.items()},
    }
