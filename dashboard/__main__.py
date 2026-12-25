"""Run the AgentNanny dashboard on loopback."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import uvicorn
import yaml

from dashboard.api import create_app


def resolve_db_path(override: Path | None = None) -> Path:
    if override is not None:
        return override
    if db := os.environ.get("AGENTNANNY_DB"):
        return Path(db)
    try:
        config = yaml.safe_load(Path("agentnanny.yaml").read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        config = None
    if isinstance(config, dict) and isinstance(db := config.get("db_path"), str) and db:
        return Path(db)
    return Path(".agentnanny/agentnanny.db")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path)
    parser.add_argument("--port", type=int, default=8601)
    # Only the sandbox container passes 0.0.0.0; compose publishes the port on 127.0.0.1, and
    # the Host allowlist still accepts only 127.0.0.1 and localhost.
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    uvicorn.run(create_app(resolve_db_path(args.db), args.port), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
