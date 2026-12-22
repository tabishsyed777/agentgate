from __future__ import annotations

from pathlib import Path

import pytest
from agentgate.config import Config, SecurityConfig

MISSING = Path("/nonexistent/agentgate-config.yaml")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "AGENTGATE_DB_PATH",
        "AGENTGATE_SECRET",
        "AGENTGATE_SESSION_TTL_SECONDS",
        "AGENTGATE_COOKIE_SECURE",
        "AGENTGATE_PBKDF2_ITERATIONS",
        "AGENTGATE_MAX_ARGS_CHARS",
        "AGENTGATE_RATE_LIMIT_PER_MINUTE",
        "AGENTGATE_SLA_SECONDS",
        "AGENTGATE_EXECUTOR",
        "AGENTGATE_SANDBOX_ROOT",
        "AGENTGATE_SEED",
        "AGENTGATE_LOG_LEVEL",
    ):
        monkeypatch.delenv(name, raising=False)


def test_defaults_without_file() -> None:
    cfg = Config.load(MISSING)
    assert cfg.db_path == Path("data/agentgate.db")
    assert cfg.security.secret == "dev-secret-change-me"
    assert cfg.rate_limit_per_minute == 60
    assert cfg.executor_kind == "fake"


def test_yaml_file_is_read(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        """
database:
  path: /tmp/x.db
security:
  secret: from-file
  session_ttl_seconds: 100
requests:
  max_args_chars: 50
executor:
  kind: http
  http_allow_hosts: ["example.com"]
sandbox:
  root: /work
seed:
  random_seed: 7
""",
        encoding="utf-8",
    )
    cfg = Config.load(config)
    assert cfg.db_path == Path("/tmp/x.db")
    assert cfg.security.secret == "from-file"
    assert cfg.security.session_ttl_seconds == 100
    assert cfg.max_args_chars == 50
    assert cfg.executor_kind == "http"
    assert cfg.http_allow_hosts == ("example.com",)
    assert cfg.sandbox_root == "/work"
    assert cfg.seed == 7


def test_env_overrides_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("database:\n  path: file.db\n", encoding="utf-8")
    monkeypatch.setenv("AGENTGATE_DB_PATH", "env.db")
    monkeypatch.setenv("AGENTGATE_SECRET", "env-secret")
    monkeypatch.setenv("AGENTGATE_RATE_LIMIT_PER_MINUTE", "5")
    monkeypatch.setenv("AGENTGATE_COOKIE_SECURE", "true")
    cfg = Config.load(config)
    assert cfg.db_path == Path("env.db")
    assert cfg.security.secret == "env-secret"
    assert cfg.rate_limit_per_minute == 5
    assert cfg.security.cookie_secure is True


def test_bad_int_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGATE_SEED", "abc")
    with pytest.raises(ValueError, match="must be an integer"):
        Config.load(MISSING)


def test_unknown_executor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGATE_EXECUTOR", "magic")
    with pytest.raises(ValueError, match="unknown executor"):
        Config.load(MISSING)


def test_with_security() -> None:
    cfg = Config(security=SecurityConfig())
    changed = cfg.with_security(pbkdf2_iterations=10)
    assert changed.security.pbkdf2_iterations == 10
    assert cfg.security.pbkdf2_iterations == 260000
