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

from agentnanny import __version__, wiring
from agentnanny.approval import ApprovalQueue
from agentnanny.audit.redact import redact_text
from agentnanny.audit.store import AuditStore
from agentnanny.config import load_runtime_config
from agentnanny.detect.judge import JudgeConfigError
from agentnanny.policy import load_policy
from agentnanny.proxy.app import create_app
from agentnanny.tryout import (
    MAX_TEXT_BYTES,
    PLACEMENTS,
    TryInputError,
    load_try_config,
    try_payload,
)


def _approval_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    try:
        with Path(args.config).open(encoding="utf-8") as handle:
            content = safe_load(handle)
        if not isinstance(content, dict):
            raise ValueError
        db_path = content.get("db_path", ".agentnanny/agentnanny.db")
        if not isinstance(db_path, str) or not db_path:
            raise ValueError
    except (OSError, ValueError, YAMLError):
        parser.exit(2, "agentnanny: invalid or unreadable runtime configuration\n")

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
            parser.exit(1, "agentnanny: approval is unknown, expired, or already decided\n")
        sys.stdout.write("approved\n" if args.command == "approve" else "denied\n")

    try:
        asyncio.run(run())
    except (sqlite3.Error, OSError):
        parser.exit(1, "agentnanny: approval database is unavailable\n")


def _try_field(value: str) -> str:
    return "".join(
        char if char.isprintable() else f"\\u{ord(char):04x}" for char in redact_text(value)
    )


def _try_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if args.text is None and args.file is None:
        parser.exit(2, "agentnanny: supply text, --file, or - to read stdin\n")
    try:
        if args.file is not None:
            with args.file.open(encoding="utf-8") as handle:
                text = handle.read(MAX_TEXT_BYTES + 1)
        elif args.text == "-":
            text = sys.stdin.read(MAX_TEXT_BYTES + 1)
        else:
            text = args.text
    except (OSError, UnicodeError):
        parser.exit(2, "agentnanny: unable to read UTF-8 input\n")

    try:
        config = load_try_config(args.config)
        policy = load_policy(config.policy_path)
        result = asyncio.run(
            try_payload(text, args.placement, config, policy, use_judge=not args.no_judge)
        )
    except TryInputError as exc:
        parser.exit(2, f"agentnanny: {exc}\n")
    except (OSError, ValueError, YAMLError):
        parser.exit(2, "agentnanny: invalid or unreadable tryout configuration\n")
    except sqlite3.Error:
        parser.exit(1, "agentnanny: tryout database is unavailable\n")

    sys.stdout.write(f"{result.verdict.value} ({result.layer.value})\n")
    if result.reason:
        sys.stdout.write(_try_field(result.reason) + "\n")
    for finding in result.findings:
        sys.stdout.write(
            f"{_try_field(finding.rule_id)}\t{finding.severity.value}\t"
            f"{_try_field(finding.field)}\t{_try_field(finding.span)}\n"
        )
    if result.judge_reason:
        sys.stdout.write("Judge reason: " + _try_field(result.judge_reason) + "\n")
    sys.stdout.write(f"Judge called: {'yes' if result.judge_called else 'no'}\n")
    if result.judge_unavailable:
        sys.stdout.write("Judge unavailable\n")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="agentnanny")
    parser.add_argument("--version", action="version", version=f"agentnanny {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)
    serve = subcommands.add_parser("serve")
    serve.add_argument("--config", default="agentnanny.yaml")
    for name in ("pending", "approve", "deny"):
        command = subcommands.add_parser(name)
        if name != "pending":
            command.add_argument("id")
        command.add_argument("--config", default="agentnanny.yaml")
    trial = subcommands.add_parser("try", help="Inspect a text sample without forwarding it")
    input_source = trial.add_mutually_exclusive_group()
    input_source.add_argument("text", nargs="?")
    input_source.add_argument("--file", type=Path)
    trial.add_argument("--as", dest="placement", required=True, choices=PLACEMENTS)
    trial.add_argument("--config", default="agentnanny.yaml")
    trial.add_argument("--no-judge", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "try":
        _try_command(args, parser)
        return
    if args.command != "serve":
        _approval_command(args, parser)
        return
    try:
        config = load_runtime_config(args.config)
    except (OSError, ValidationError, YAMLError):
        # Validation errors can include the input header values; never echo them.
        parser.exit(2, "agentnanny: invalid or unreadable runtime configuration\n")
    store = AuditStore(config.db_path)
    try:
        try:
            inspector = wiring.build_inspector(config, store)
        except JudgeConfigError as exc:
            # The message names a setting or an environment variable, never its value.
            parser.exit(2, f"agentnanny: {exc}\n")
        except (OSError, ValidationError, YAMLError):
            parser.exit(2, "agentnanny: invalid or unreadable policy or judge configuration\n")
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
