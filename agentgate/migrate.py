"""Forward/backward SQL migrations tracked in ``schema_migrations``."""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from agentgate.db import connect, transaction

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"
_FILENAME_RE = re.compile(r"^(?P<version>\d+)_(?P<name>.+)\.(?P<direction>up|down)\.sql$")


@dataclass(frozen=True)
class Migration:
    version: str
    name: str

    @property
    def key(self) -> str:
        return f"{self.version}_{self.name}"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _migrations_dir(migrations_dir: Path | None) -> Path:
    return migrations_dir or MIGRATIONS_DIR


def discover(migrations_dir: Path | None = None) -> list[Migration]:
    directory = _migrations_dir(migrations_dir)
    found: dict[str, Migration] = {}
    for path in sorted(directory.glob("*.up.sql")):
        match = _FILENAME_RE.match(path.name)
        if match is None:
            raise ValueError(f"bad migration filename: {path.name}")
        migration = Migration(version=match.group("version"), name=match.group("name"))
        down = directory / f"{migration.key}.down.sql"
        if not down.is_file():
            raise ValueError(f"missing down migration for {path.name}")
        found[migration.version] = migration
    if not found:
        raise ValueError(f"no migrations found in {directory}")
    return [found[v] for v in sorted(found)]


def split_statements(sql: str) -> list[str]:
    """Split a simple SQL file on semicolons, dropping ``--`` comments."""
    without_comments = "\n".join(
        line.split("--", 1)[0] if line.strip().startswith("--") else line
        for line in sql.splitlines()
    )
    return [stmt.strip() for stmt in without_comments.split(";") if stmt.strip()]


def _ensure_meta(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )


def applied_versions(db_path: Path | str) -> list[str]:
    conn = connect(db_path)
    try:
        _ensure_meta(conn)
        rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
        return [str(row["version"]) for row in rows]
    finally:
        conn.close()


def up(db_path: Path | str, migrations_dir: Path | None = None) -> list[str]:
    """Apply every pending migration in order; returns applied versions."""
    conn = connect(db_path)
    directory = _migrations_dir(migrations_dir)
    applied: list[str] = []
    try:
        _ensure_meta(conn)
        done = {
            str(row["version"])
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        for migration in discover(directory):
            if migration.version in done:
                continue
            sql = (directory / f"{migration.key}.up.sql").read_text(encoding="utf-8")
            with transaction(conn, immediate=True):
                for statement in split_statements(sql):
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (migration.version, migration.name, _now()),
                )
            applied.append(migration.version)
    finally:
        conn.close()
    return applied


def down(db_path: Path | str, migrations_dir: Path | None = None, *, steps: int = 1) -> list[str]:
    """Roll back the newest ``steps`` migrations; returns reverted versions."""
    if steps < 1:
        raise ValueError("steps must be >= 1")
    conn = connect(db_path)
    directory = _migrations_dir(migrations_dir)
    reverted: list[str] = []
    try:
        _ensure_meta(conn)
        rows = conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version DESC LIMIT ?", (steps,)
        ).fetchall()
        for row in rows:
            version = str(row["version"])
            name = str(row["name"])
            sql = (directory / f"{version}_{name}.down.sql").read_text(encoding="utf-8")
            with transaction(conn, immediate=True):
                for statement in split_statements(sql):
                    conn.execute(statement)
                conn.execute("DELETE FROM schema_migrations WHERE version = ?", (version,))
            reverted.append(version)
    finally:
        conn.close()
    return reverted
