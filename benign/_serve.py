"""Shared HTTP launcher for the benign servers."""

from __future__ import annotations

import os

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

# Host header checks stay on. Requests arrive addressed by compose service name from
# the internal network, or by 127.0.0.1 / localhost from the host through published ports.
ALLOWED_HOSTS = [
    "127.0.0.1:*",
    "localhost:*",
    "[::1]:*",
    "benign-files:*",
    "benign-notes:*",
    "benign-calc:*",
    "benign-fetch:*",
    "agentnanny:*",
]


def transport_security() -> TransportSecuritySettings:
    extra = [h.strip() for h in os.environ.get("MCP_ALLOWED_HOSTS", "").split(",") if h.strip()]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[*ALLOWED_HOSTS, *extra],
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
    )


def serve(server: MCPServer, port: int = 8000) -> None:
    # Containers listen on 0.0.0.0; the compose file decides what is published and where.
    server.run(
        "streamable-http",
        host="0.0.0.0",  # noqa: S104
        port=port,
        streamable_http_path="/mcp",
        transport_security=transport_security(),
    )
