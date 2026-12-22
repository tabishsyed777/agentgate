#!/usr/bin/env python
"""Regenerate docs/openapi.json from the FastAPI application."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentgate.api import create_app  # noqa: E402
from agentgate.config import Config  # noqa: E402


def main() -> None:
    app = create_app(Config(db_path=ROOT / "data" / "openapi-placeholder.db"))
    schema = app.openapi()
    target = ROOT / "docs" / "openapi.json"
    target.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {target} ({len(schema['paths'])} paths)")


if __name__ == "__main__":
    main()
