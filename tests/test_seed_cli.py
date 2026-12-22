from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from agentgate.cli import main
from agentgate.clock import FixedClock
from agentgate.db import connect
from agentgate.migrate import up
from agentgate.seed import BASE_TIME, seed
from tests.conftest import make_config

TABLES = ["orgs", "users", "sessions", "policies", "requests", "audit_events"]


def _dump(db_path: Path) -> dict[str, list[tuple[object, ...]]]:
    conn = connect(db_path)
    try:
        return {
            table: [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY 1")]
            for table in TABLES
        }
    finally:
        conn.close()


def _fresh(tmp_path: Path, name: str) -> Path:
    db = tmp_path / name
    up(db)
    return db


def test_seed_is_deterministic(tmp_path: Path) -> None:
    config = make_config(tmp_path / "unused.db")
    first = _fresh(tmp_path, "a.db")
    second = _fresh(tmp_path, "b.db")
    summary_a = seed(first, config=config, clock=FixedClock(BASE_TIME))
    summary_b = seed(second, config=config, clock=FixedClock(BASE_TIME))
    assert summary_a == summary_b
    assert _dump(first) == _dump(second)


def test_seed_content(tmp_path: Path) -> None:
    db = _fresh(tmp_path, "seed.db")
    summary = seed(db, config=make_config(db), clock=FixedClock(BASE_TIME))
    assert len(summary["credentials"]) == 6
    assert {credential["role"] for credential in summary["credentials"]} == {
        "admin",
        "approver",
        "operator",
    }
    statuses = set(summary["requests"].values())
    assert {"DENIED", "PENDING", "EXECUTED", "APPROVED"} <= statuses
    conn = connect(db)
    try:
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] > 10
        pending = conn.execute("SELECT COUNT(*) FROM requests WHERE status = 'PENDING'").fetchone()[
            0
        ]
        assert pending >= 1
        secret_row = conn.execute(
            "SELECT args_json FROM requests WHERE tool = 'fs.read' AND args_json LIKE '%api_key%'"
        ).fetchone()
        assert secret_row is not None
        assert "sk-live" in secret_row[0]  # raw args at rest; redacted only on output
    finally:
        conn.close()


def test_seed_refuses_non_empty_database(tmp_path: Path) -> None:
    db = _fresh(tmp_path, "twice.db")
    config = make_config(db)
    seed(db, config=config, clock=FixedClock(BASE_TIME))
    with pytest.raises(RuntimeError, match="already contains data"):
        seed(db, config=config, clock=FixedClock(BASE_TIME))


# ------------------------------------------------------------------ CLI


def test_cli_migrate_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = tmp_path / "cli.db"
    assert main(["migrate", "up", "--db", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["applied"] == ["001"]
    assert main(["migrate", "up", "--db", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["applied"] == []
    assert main(["migrate", "down", "--db", str(db), "--steps", "1"]) == 0
    assert json.loads(capsys.readouterr().out)["reverted"] == ["001"]


def test_cli_seed_and_verify(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTGATE_PBKDF2_ITERATIONS", "1000")
    db = tmp_path / "cli-seed.db"
    assert main(["seed", "--db", str(db)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert len(summary["credentials"]) == 6
    assert main(["verify-audit", "--db", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert main(["expire", "--db", str(db)]) == 0
    assert "expired" in json.loads(capsys.readouterr().out)


def test_cli_verify_detects_tampering(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTGATE_PBKDF2_ITERATIONS", "1000")
    db = tmp_path / "cli-tamper.db"
    assert main(["seed", "--db", str(db)]) == 0
    capsys.readouterr()
    conn = sqlite3.connect(db)
    conn.execute("UPDATE audit_events SET detail_json = '{\"x\": 1}' WHERE seq = 1")
    conn.commit()
    conn.close()
    assert main(["verify-audit", "--db", str(db)]) == 1
    output = json.loads(capsys.readouterr().out)
    assert output["valid"] is False
    assert output["first_broken_seq"] == 1


def test_cli_help() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    with pytest.raises(SystemExit) as excinfo:
        main(["migrate", "--help"])
    assert excinfo.value.code == 0


def test_cli_requires_command() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
