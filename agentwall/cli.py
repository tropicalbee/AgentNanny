from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

import uvicorn
from pydantic import ValidationError
from yaml import YAMLError

from agentwall import __version__, wiring
from agentwall.audit.store import AuditStore
from agentwall.config import load_runtime_config
from agentwall.proxy.app import create_app


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="agentwall")
    parser.add_argument("--version", action="version", version=f"agentwall {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)
    serve = subcommands.add_parser("serve")
    serve.add_argument("--config", default="agentwall.yaml")
    args = parser.parse_args(argv)
    try:
        config = load_runtime_config(args.config)
    except (OSError, ValidationError, YAMLError):
        # Validation errors can include the input header values; never echo them.
        parser.exit(2, "agentwall: invalid or unreadable runtime configuration\n")
    store = AuditStore(config.db_path)
    try:
        app = create_app(
            config,
            store,
            wiring.build_inspector(config, store),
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
