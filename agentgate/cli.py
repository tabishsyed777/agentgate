"""Command line entry point (stdlib argparse; no extra dependency)."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from dataclasses import asdict
from pathlib import Path

from agentgate.audit import verify_chain
from agentgate.clock import SystemClock
from agentgate.config import Config
from agentgate.executor import build_executor
from agentgate.logging import configure_logging
from agentgate.migrate import down, up
from agentgate.seed import seed
from agentgate.service import Service
from agentgate.store import open_store


def _common() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--db", default=None, help="database path (default: config)")
    parent.add_argument("--log-level", default=None, help="logging level")
    return parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentgate", description="AgentGate control CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    migrate = sub.add_parser("migrate", help="apply or roll back SQL migrations")
    migrate_sub = migrate.add_subparsers(dest="direction", required=True)
    migrate_sub.add_parser("up", parents=[_common()], help="apply pending migrations")
    down_parser = migrate_sub.add_parser("down", parents=[_common()], help="roll back")
    down_parser.add_argument("--steps", type=int, default=1)

    sub.add_parser("seed", parents=[_common()], help="insert deterministic synthetic data")

    serve = sub.add_parser("serve", parents=[_common()], help="run the web application")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)

    sub.add_parser("expire", parents=[_common()], help="expire due requests")
    sub.add_parser("verify-audit", parents=[_common()], help="verify the audit hash chain")
    return parser


def _db_path(args: argparse.Namespace) -> Path:
    return Path(args.db) if args.db else Config.load().db_path


def _service(db_path: Path) -> Service:
    config = Config.load()
    return Service(
        db_path=db_path,
        config=config,
        clock=SystemClock(),
        executor=build_executor(config),
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level or "INFO")
    db_path = _db_path(args)
    try:
        if args.command == "migrate":
            if args.direction == "up":
                print(json.dumps({"applied": up(db_path)}))
            else:
                print(json.dumps({"reverted": down(db_path, steps=args.steps)}))
            return 0
        if args.command == "seed":
            up(db_path)
            summary = seed(db_path, config=Config.load())
            print(json.dumps(summary, indent=2))
            return 0
        if args.command == "serve":
            os.environ["AGENTGATE_DB_PATH"] = str(db_path)
            import uvicorn

            uvicorn.run("agentgate.api:app", host=args.host, port=args.port)
            return 0
        if args.command == "expire":
            print(json.dumps({"expired": _service(db_path).expire()}))
            return 0
        if args.command == "verify-audit":
            with open_store(db_path) as store:
                result = verify_chain(store.conn)
            print(json.dumps(asdict(result)))
            return 0 if result.valid else 1
    except sqlite3.Error as exc:
        print(json.dumps({"error": f"database error: {exc}"}), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
