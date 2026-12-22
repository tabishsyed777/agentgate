"""Shared fixtures: a real migrated SQLite database, a fixed clock, seeded users."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from agentgate.clock import FixedClock
from agentgate.db import connect
from agentgate.migrate import up

BASE_TIME = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "agentgate.db"


@pytest.fixture
def conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    up(db_path)
    connection = connect(db_path)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(BASE_TIME)
