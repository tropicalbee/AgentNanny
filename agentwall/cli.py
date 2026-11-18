from __future__ import annotations

import argparse
import asyncio
import sqlite3
import sys
import time
from collections.abc import Sequence
from pathlib import Path

import uvicorn
from pydantic import ValidationError
from yaml import YAMLError, safe_load

from agentwall import __version__, wiring
from agentwall.approval import ApprovalQueue
from agentwall.audit.redact import redact_text
from agentwall.audit.store import AuditStore
from agentwall.config import load_runtime_config
from agentwall.detect.judge import JudgeConfigError
from agentwall.proxy.app import create_app


def _approval_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    try:
        with Path(args.config).open(encoding="utf-8") as handle:
            content = safe_load(handle)
        if not isinstance(content, dict):
            raise ValueError
        db_path = content.get("db_path", ".agentwall/agentwall.db")
        if not isinstance(db_path, str) or not db_path:
            raise ValueError
    except (OSError, ValueError, YAMLError):
        parser.exit(2, "agentwall: invalid or unreadable runtime configuration\n")

    async def run() -> None:
        queue = ApprovalQueue(db_path)
        if args.command == "pending":
            sys.stdout.write("id\tage\tserver\ttool\tkind\treason\n")
            for row in await queue.pending():
                age = max(0, time.time() - row["created_at"])
                sys.stdout.write(
                    redact_text(
                        f"{row['id']}\t{age:.0f}s\t{row['server']}\t{row['tool'] or '-'}\t"
                        f"{row['kind']}\t{row['reason']}\n"
                    )
                )
            return
        if not await queue.decide(args.id, args.command == "approve", by="cli"):
            parser.exit(1, "agentwall: approval is unknown, expired, or already decided\n")
        sys.stdout.write("approved\n" if args.command == "approve" else "denied\n")

    try:
        asyncio.run(run())
    except (sqlite3.Error, OSError):
        parser.exit(1, "agentwall: approval database is unavailable\n")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="agentwall")
    parser.add_argument("--version", action="version", version=f"agentwall {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)
    serve = subcommands.add_parser("serve")
    serve.add_argument("--config", default="agentwall.yaml")
    for name in ("pending", "approve", "deny"):
        command = subcommands.add_parser(name)
        if name != "pending":
            command.add_argument("id")
        command.add_argument("--config", default="agentwall.yaml")
    args = parser.parse_args(argv)
    if args.command != "serve":
        _approval_command(args, parser)
        return
    try:
        config = load_runtime_config(args.config)
    except (OSError, ValidationError, YAMLError):
        # Validation errors can include the input header values; never echo them.
        parser.exit(2, "agentwall: invalid or unreadable runtime configuration\n")
    store = AuditStore(config.db_path)
    try:
        try:
            inspector = wiring.build_inspector(config, store)
        except JudgeConfigError as exc:
            # The message names a setting or an environment variable, never its value.
            parser.exit(2, f"agentwall: {exc}\n")
        except (OSError, ValidationError, YAMLError):
            parser.exit(2, "agentwall: invalid or unreadable policy or judge configuration\n")
        app = create_app(
            config,
            store,
            inspector,
            wiring.build_hold_handler(config, store),
        )
        uvicorn.run(
            app,
            host=config.listen.host,
            port=config.listen.port,
            ssl_certfile=config.tls.cert,
            ssl_keyfile=config.tls.key,
        )
    finally:
        store.close()


if __name__ == "__main__":
    main(sys.argv[1:])
