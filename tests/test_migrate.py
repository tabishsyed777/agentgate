from __future__ import annotations

from pathlib import Path

import pytest
from agentgate.db import connect
from agentgate.migrate import applied_versions, discover, down, split_statements, up

DOMAIN_TABLES = {"orgs", "users", "sessions", "policies", "requests", "audit_events"}


def _tables(db_path: Path) -> set[str]:
    conn = connect(db_path)
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        return {str(r["name"]) for r in rows}
    finally:
        conn.close()


def test_up_applies_init(db_path: Path) -> None:
    assert up(db_path) == ["001"]
    assert _tables(db_path) >= DOMAIN_TABLES
    assert applied_versions(db_path) == ["001"]


def test_up_is_idempotent(db_path: Path) -> None:
    up(db_path)
    assert up(db_path) == []
    assert applied_versions(db_path) == ["001"]


def test_down_then_up_again(db_path: Path) -> None:
    up(db_path)
    assert down(db_path, steps=1) == ["001"]
    assert not (DOMAIN_TABLES & _tables(db_path))
    assert applied_versions(db_path) == []
    assert up(db_path) == ["001"]
    assert _tables(db_path) >= DOMAIN_TABLES


def test_down_requires_steps(db_path: Path) -> None:
    up(db_path)
    with pytest.raises(ValueError):
        down(db_path, steps=0)


def test_split_statements_drops_comments() -> None:
    sql = "-- hello; not a statement\nCREATE TABLE a (id TEXT);\n\n-- x\nCREATE INDEX i ON a(id);\n"
    assert split_statements(sql) == ["CREATE TABLE a (id TEXT)", "CREATE INDEX i ON a(id)"]


def test_discover_requires_down_file(tmp_path: Path) -> None:
    (tmp_path / "001_only.up.sql").write_text("CREATE TABLE x (id TEXT);", encoding="utf-8")
    with pytest.raises(ValueError, match="missing down migration"):
        discover(tmp_path)


def test_discover_empty_dir(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no migrations"):
        discover(tmp_path)


def test_discover_bad_filename(tmp_path: Path) -> None:
    (tmp_path / "nope.sql").write_text("select 1;", encoding="utf-8")
    with pytest.raises(ValueError, match="no migrations"):
        discover(tmp_path)
