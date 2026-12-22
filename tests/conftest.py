"""Shared fixtures: a real migrated SQLite database, a fixed clock, an app env."""

from __future__ import annotations

import itertools
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pytest
from agentgate.api import create_app
from agentgate.auth import User, create_user
from agentgate.clock import FixedClock
from agentgate.config import Config, SecurityConfig
from agentgate.db import connect
from agentgate.executor import FakeExecutor
from agentgate.migrate import up
from agentgate.models import ArgOp, ArgRule, Effect, PolicyIn, Role
from agentgate.service import Service
from fastapi.testclient import TestClient
from hypothesis import settings as hypothesis_settings

BASE_TIME = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

# Property tests must be reproducible: fixed example generation, no wall-clock deadline.
hypothesis_settings.register_profile("deterministic", derandomize=True, deadline=None)
hypothesis_settings.load_profile("deterministic")
PASSWORD = "test-pass-123"


def make_config(db_path: Path, **overrides: object) -> Config:
    defaults: dict[str, object] = {
        "db_path": db_path,
        "security": SecurityConfig(secret="test-secret", pbkdf2_iterations=1000),
        "rate_limit_per_minute": 1000,
        "sla_seconds": 3600,
        "default_ttl_seconds": 3600,
        "max_ttl_seconds": 604800,
        "sandbox_root": "/sandbox",
        "log_level": "WARNING",
    }
    defaults.update(overrides)
    return Config(**defaults)  # type: ignore[arg-type]


@dataclass
class Env:
    db_path: Path
    config: Config
    clock: FixedClock
    service: Service
    users: dict[str, User]
    tokens: dict[str, str] = field(default_factory=dict)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "agentgate.db"


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(BASE_TIME)


@pytest.fixture
def conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    up(db_path)
    connection = connect(db_path)
    try:
        yield connection
    finally:
        connection.close()


def _create_people(
    conn: sqlite3.Connection, clock: FixedClock
) -> tuple[dict[str, User], dict[str, str]]:
    timestamp = "2026-01-01T00:00:00+00:00"
    for org_id, name in (("org_main", "Main Org"), ("org_other", "Other Org")):
        conn.execute(
            "INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)",
            (org_id, name, timestamp),
        )
    specs = [
        ("admin", "org_main", Role.ADMIN),
        ("approver", "org_main", Role.APPROVER),
        ("operator", "org_main", Role.OPERATOR),
        ("operator2", "org_main", Role.OPERATOR),
        ("other_approver", "org_other", Role.APPROVER),
        ("other_operator", "org_other", Role.OPERATOR),
    ]
    users: dict[str, User] = {}
    tokens: dict[str, str] = {}
    for name, org_id, role in specs:
        token = f"token-{name}"
        users[name] = create_user(
            conn,
            org_id=org_id,
            username=name,
            password=PASSWORD,
            role=role,
            iterations=1000,
            now=clock.now(),
            api_token=token,
            user_id=f"usr_{name}",
            salt="0" * 32,
        )
        tokens[name] = token
    return users, tokens


def _create_policies(service: Service, admin: User) -> None:
    service.create_policy(
        admin,
        PolicyIn(
            name="block shell",
            priority=100,
            effect=Effect.DENY,
            tool_pattern="shell.*",
        ),
    )
    service.create_policy(
        admin,
        PolicyIn(
            name="writes need review",
            priority=90,
            effect=Effect.REQUIRE_APPROVAL,
            tool_pattern="fs.write",
        ),
    )
    service.create_policy(
        admin,
        PolicyIn(
            name="read is fine",
            priority=10,
            effect=Effect.ALLOW,
            tool_pattern="fs.read",
            arg_rules=[ArgRule(field="path", op=ArgOp.PREFIX, value="/sandbox")],
        ),
    )


@pytest.fixture
def env(db_path: Path, clock: FixedClock) -> Iterator[Env]:
    up(db_path)
    conn = connect(db_path)
    try:
        users, tokens = _create_people(conn, clock)
    finally:
        conn.close()
    config = make_config(db_path)
    counter = itertools.count(1)

    def factory(prefix: str) -> str:
        return f"{prefix}_{next(counter):06d}"

    service = Service(
        db_path=db_path,
        config=config,
        clock=clock,
        executor=FakeExecutor(),
        id_factory=factory,
        rate_limiter=None,
    )
    _create_policies(service, users["admin"])
    return Env(
        db_path=db_path,
        config=config,
        clock=clock,
        service=service,
        users=users,
        tokens=tokens,
    )


@pytest.fixture
def client(env: Env) -> Iterator[TestClient]:
    app = create_app(env.config, clock=env.clock, service=env.service)
    with TestClient(app, follow_redirects=False) as test_client:
        yield test_client
