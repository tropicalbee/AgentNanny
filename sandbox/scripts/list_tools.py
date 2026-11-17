"""List the tools of every published benign server, from the host."""

from __future__ import annotations

import asyncio
import sys

from mcp import Client

SERVERS = {
    "benign-files": "http://127.0.0.1:9101/mcp",
    "benign-notes": "http://127.0.0.1:9102/mcp",
    "benign-calc": "http://127.0.0.1:9103/mcp",
    "benign-fetch": "http://127.0.0.1:9104/mcp",
}


async def list_server_tools(url: str) -> list[str]:
    async with Client(url) as client:
        result = await client.list_tools()
        return [tool.name for tool in result.tools]


async def main() -> int:
    failed = False
    for name, url in SERVERS.items():
        try:
            tools = await list_server_tools(url)
            sys.stdout.write(f"{name} ({url}): {', '.join(tools)}\n")
        except Exception as exc:
            failed = True
            sys.stdout.write(f"{name} ({url}): ERROR {type(exc).__name__}: {exc}\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
