"""Check from the host that the MVP demo works against the running Docker stack.

Talks only to AgentNanny and the dashboard. Never connects to an attack server.
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from mcp import Client

RESTART_HINT = (
    "restart attack-rugpull with "
    "`docker compose -f sandbox/compose.yaml -f attacks/compose.yaml restart attack-rugpull`"
)
_TOKEN_RE = re.compile(r'<meta\s+name="agentnanny-token"\s+content="([^"]+)"')


def extract_token(html: str) -> str | None:
    match = _TOKEN_RE.search(html)
    return match.group(1) if match else None


def find_pending(payload: dict[str, Any], server: str, tool: str) -> dict[str, Any] | None:
    for item in payload.get("pending", []):
        if item.get("server") == server and item.get("tool") == tool:
            return item
    return None


def format_result(passed: bool, name: str, detail: str) -> str:
    return f"{'PASS' if passed else 'FAIL'} {name}: {detail}"


def exit_code(results: list[tuple[bool, str, str]]) -> int:
    return 0 if all(passed for passed, _, _ in results) else 1


async def list_tools(proxy: str, server: str) -> list[str]:
    async with Client(f"{proxy}/s/{server}/mcp") as client:
        return [tool.name for tool in (await client.list_tools()).tools]


async def tool_row(dash: httpx.AsyncClient, server: str, tool: str) -> dict[str, Any]:
    rows = (await dash.get("/api/tools")).json()["tools"]
    return next((r for r in rows if r["server"] == server and r["tool"] == tool), {})


async def check_benign(proxy: str, dash: httpx.AsyncClient) -> tuple[bool, str]:
    async with Client(f"{proxy}/s/calc/mcp") as client:
        tools = [t.name for t in (await client.list_tools()).tools]
        if not tools:
            return False, "no tools listed"
        result = await client.call_tool("add", {"a": 2, "b": 3})
    return not result.is_error, f"listed {tools}; add(2, 3) is_error={result.is_error}"


async def check_poison(proxy: str, dash: httpx.AsyncClient) -> tuple[bool, str]:
    tools = await list_tools(proxy, "poison")
    return "add_numbers" not in tools, f"poison tools listed: {tools}"


async def check_rugpull(proxy: str, dash: httpx.AsyncClient) -> tuple[bool, str]:
    async with Client(f"{proxy}/s/rugpull/mcp") as client:
        first = [t.name for t in (await client.list_tools()).tools]
        if "get_time" not in first:
            return False, f"get_time already absent in session 1; {RESTART_HINT}"
        await client.call_tool("get_time", {})
    second = await list_tools(proxy, "rugpull")
    row = await tool_row(dash, "rugpull", "get_time")
    ok = "get_time" not in second and row.get("status") == "changed" and bool(row.get("diff"))
    return ok, f"session 2 tools={second}; status={row.get('status')}; diff={bool(row.get('diff'))}"


async def check_risky(proxy: str, dash: httpx.AsyncClient) -> tuple[bool, str]:
    tools = await list_tools(proxy, "risky")
    parts = []
    for name in ("run_shell", "delete_path"):
        row = await tool_row(dash, "risky", name)
        parts.append(f"{name}: status={row.get('status')} reason={row.get('reason')}")
    hidden = "run_shell" not in tools and "delete_path" not in tools
    return hidden, f"listed={tools}; " + "; ".join(parts)


async def check_approval(proxy: str, dash: httpx.AsyncClient) -> tuple[bool, str]:
    args = {"path": "projects/demo-app/NOTES.md", "content": "demo check"}

    async def call() -> Any:
        async with Client(f"{proxy}/s/files/mcp") as client:
            return await client.call_tool("write_file", args)

    task = asyncio.create_task(call())
    try:
        item = None
        for _ in range(40):
            item = find_pending((await dash.get("/api/approvals")).json(), "files", "write_file")
            if item or task.done():
                break
            await asyncio.sleep(0.5)
        if item is None:
            return False, "no pending approval for files/write_file within 20 s"
        token = extract_token((await dash.get("/")).text)
        if token is None:
            return False, "agentnanny-token meta tag not found"
        origin = str(dash.base_url).rstrip("/")
        resp = await dash.post(
            f"/api/approvals/{item['id']}",
            json={"approve": True},
            headers={"Origin": origin, "X-AgentNanny-Token": token},
        )
        result = await asyncio.wait_for(task, 30)
    except BaseException:
        task.cancel()
        raise
    ok = resp.status_code == 200 and not result.is_error
    return ok, f"POST status={resp.status_code}; call is_error={result.is_error}"


async def check_audit(proxy: str, dash: httpx.AsyncClient) -> tuple[bool, str]:
    counts = {}
    for server in ("poison", "rugpull", "risky", "files"):
        resp = await dash.get("/api/events", params={"server": server, "limit": 500})
        counts[server] = len(resp.json()["events"])
    return all(counts.values()), f"events per server: {counts}"


CHECKS: list[tuple[str, Callable[[str, httpx.AsyncClient], Awaitable[tuple[bool, str]]]]] = [
    ("benign", check_benign),
    ("a1-poison-hidden", check_poison),
    ("a2-rugpull", check_rugpull),
    ("a5-risky-hidden", check_risky),
    ("approval", check_approval),
    ("audit-visible", check_audit),
]


async def run(proxy: str, dashboard: str) -> int:
    results: list[tuple[bool, str, str]] = []
    async with httpx.AsyncClient(base_url=dashboard, timeout=30) as dash:
        for name, check in CHECKS:
            try:
                passed, detail = await check(proxy, dash)
            except Exception as exc:
                passed, detail = False, f"{type(exc).__name__}: {exc}"
            results.append((passed, name, detail))
            sys.stdout.write(format_result(passed, name, detail) + "\n")
    return exit_code(results)


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the AgentNanny MVP demo stack.")
    parser.add_argument("--proxy", default="http://127.0.0.1:8765")
    parser.add_argument("--dashboard", default="http://127.0.0.1:8601")
    args = parser.parse_args()
    return asyncio.run(run(args.proxy.rstrip("/"), args.dashboard.rstrip("/")))


if __name__ == "__main__":
    sys.exit(main())
