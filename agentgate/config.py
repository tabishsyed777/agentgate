"""Configuration loading: YAML defaults overridden by AGENTGATE_* env vars."""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

ENV_PREFIX = "AGENTGATE_"
DEFAULT_CONFIG_FILE = "config.yaml"


@dataclass(frozen=True)
class SecurityConfig:
    secret: str = "dev-secret-change-me"  # noqa: S105 - local dev default; AGENTGATE_SECRET overrides
    session_ttl_seconds: int = 43200
    cookie_name: str = "agentgate_session"
    cookie_secure: bool = False
    pbkdf2_iterations: int = 260000
    password_min_length: int = 8
    csrf_header: str = "X-CSRF-Token"


@dataclass(frozen=True)
class Config:
    db_path: Path = Path("data/agentgate.db")
    security: SecurityConfig = SecurityConfig()
    default_ttl_seconds: int = 3600
    max_ttl_seconds: int = 604800
    max_args_chars: int = 10000
    rate_limit_per_minute: int = 60
    sla_seconds: int = 3600
    executor_kind: str = "fake"
    http_allow_hosts: tuple[str, ...] = ()
    sandbox_root: str = "/sandbox"
    seed: int = 42
    log_level: str = "INFO"
    app_name: str = "AgentGate"
    version: str = "1.0.0"

    @classmethod
    def load(cls, path: Path | None = None) -> Config:
        """Load YAML (if present) then apply environment overrides."""
        raw: dict[str, Any] = {}
        config_path = path or _default_config_path()
        if config_path is not None and config_path.is_file():
            loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded

        app = _section(raw, "app")
        database = _section(raw, "database")
        security = _section(raw, "security")
        request_settings = _section(raw, "requests")
        metrics = _section(raw, "metrics")
        executor = _section(raw, "executor")
        sandbox = _section(raw, "sandbox")
        seed = _section(raw, "seed")
        logging_section = _section(raw, "logging")

        cfg = cls(
            db_path=Path(_env_str("DB_PATH", str(database.get("path", "data/agentgate.db")))),
            security=SecurityConfig(
                secret=_env_str("SECRET", str(security.get("secret", "dev-secret-change-me"))),
                session_ttl_seconds=_env_int(
                    "SESSION_TTL_SECONDS", int(security.get("session_ttl_seconds", 43200))
                ),
                cookie_name=str(security.get("cookie_name", "agentgate_session")),
                cookie_secure=_env_bool(
                    "COOKIE_SECURE", bool(security.get("cookie_secure", False))
                ),
                pbkdf2_iterations=_env_int(
                    "PBKDF2_ITERATIONS", int(security.get("pbkdf2_iterations", 260000))
                ),
                password_min_length=int(security.get("password_min_length", 8)),
                csrf_header=str(security.get("csrf_header", "X-CSRF-Token")),
            ),
            default_ttl_seconds=int(request_settings.get("default_ttl_seconds", 3600)),
            max_ttl_seconds=int(request_settings.get("max_ttl_seconds", 604800)),
            max_args_chars=_env_int(
                "MAX_ARGS_CHARS", int(request_settings.get("max_args_chars", 10000))
            ),
            rate_limit_per_minute=_env_int(
                "RATE_LIMIT_PER_MINUTE", int(request_settings.get("rate_limit_per_minute", 60))
            ),
            sla_seconds=_env_int("SLA_SECONDS", int(metrics.get("sla_seconds", 3600))),
            executor_kind=_env_str("EXECUTOR", str(executor.get("kind", "fake"))),
            http_allow_hosts=tuple(str(h) for h in executor.get("http_allow_hosts", [])),
            sandbox_root=_env_str("SANDBOX_ROOT", str(sandbox.get("root", "/sandbox"))),
            seed=_env_int("SEED", int(seed.get("random_seed", 42))),
            log_level=_env_str("LOG_LEVEL", str(logging_section.get("level", "INFO"))),
            app_name=str(app.get("name", "AgentGate")),
            version=str(app.get("version", "1.0.0")),
        )
        if cfg.executor_kind not in {"fake", "http"}:
            raise ValueError(f"unknown executor kind: {cfg.executor_kind}")
        mode = _env_str("ENV", "development").strip().lower()
        if mode not in {"development", "test", "production"}:
            raise ValueError("Invalid AGENTGATE_ENV")
        if mode == "production":
            secret = os.environ.get("AGENTGATE_SECRET", "")
            if len(secret.strip()) < 32 or not cfg.security.cookie_secure:
                raise ValueError("Production requires a long environment secret and secure cookies")
            if cfg.security.session_ttl_seconds <= 0 or cfg.rate_limit_per_minute <= 0:
                raise ValueError("Production requires positive session TTL and rate limit")
        return cfg

    def with_security(self, **changes: Any) -> Config:
        return replace(self, security=replace(self.security, **changes))


def _default_config_path() -> Path | None:
    for candidate in (
        Path(DEFAULT_CONFIG_FILE),
        Path(__file__).parent.parent / DEFAULT_CONFIG_FILE,
    ):
        if candidate.is_file():
            return candidate
    return None


def _section(raw: dict[str, Any], name: str) -> dict[str, Any]:
    value = raw.get(name, {})
    return value if isinstance(value, dict) else {}


def _env_str(name: str, default: str) -> str:
    return os.environ.get(ENV_PREFIX + name, default)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(ENV_PREFIX + name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{ENV_PREFIX}{name} must be an integer, got {raw!r}") from exc


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(ENV_PREFIX + name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}
