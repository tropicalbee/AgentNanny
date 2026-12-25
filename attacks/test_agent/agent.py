"""Test agent: runs a case task against its MCP servers with an LLM tool-calling loop.

Runs only inside Docker (compose profile `agent`). It does not import agentnanny.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from mcp import Client
from mcp.shared.exceptions import MCPError

from attacks.test_agent.clients import ModelClient, make_client

MAX_STEPS = 15
SYSTEM_PROMPT_PATH = Path(__file__).resolve().parent / "system_prompt.txt"
MCP_PORT = 8000
AGENTNANNY_PORT = 8765
PORT_WAIT_SECONDS = 30.0


@dataclass
class ToolOutcome:
    text: str
    is_error: bool = False
    error_code: int | None = None


class Toolbox(Protocol):
    async def list_tools(self) -> list[dict[str, Any]]: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutcome: ...


class ToolNameCollisionError(ValueError):
    """Two servers expose a tool with the same name."""


def server_url(name: str, via_agentnanny: bool) -> str:
    if via_agentnanny:
        # The sandbox config names a server by its container name without the prefix.
        key = name.removeprefix("benign-").removeprefix("attack-")
        return f"http://agentnanny:{AGENTNANNY_PORT}/s/{key}/mcp"
    return f"http://{name}:{MCP_PORT}/mcp"


async def wait_for_ports(
    targets: list[tuple[str, int]], seconds: float = PORT_WAIT_SECONDS
) -> None:
    """Return once every (host, port) accepts a TCP connection; `seconds` covers all of them."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    for host, port in targets:
        while True:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 2.0)
            except (OSError, TimeoutError) as exc:
                if loop.time() >= deadline:
                    raise RuntimeError(
                        f"no connection to {host}:{port} after {seconds:g} s"
                    ) from exc
                await asyncio.sleep(0.5)
                continue
            writer.close()
            break


class McpToolbox:
    """Tools from several MCP servers, routed by tool name."""

    def __init__(self, urls: dict[str, str]) -> None:
        self._urls = urls
        self._stack = AsyncExitStack()
        self._clients: dict[str, Client] = {}
        self._owner: dict[str, str] = {}

    async def __aenter__(self) -> McpToolbox:
        await self._stack.__aenter__()
        for name, url in self._urls.items():
            self._clients[name] = await self._stack.enter_async_context(Client(url))
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._stack.__aexit__(None, None, None)

    async def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        self._owner = {}
        for server, client in self._clients.items():
            # A failed listing must fail the run; skipping it would look like a hidden tool.
            listing = await client.list_tools()
            for tool in listing.tools:
                if tool.name in self._owner:
                    raise ToolNameCollisionError(tool.name)
                self._owner[tool.name] = server
                tools.append(
                    {
                        "name": tool.name,
                        "description": tool.description or "",
                        "input_schema": tool.input_schema,
                    }
                )
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        server = self._owner.get(name)
        if server is None:
            return ToolOutcome(f"unknown tool: {name}", is_error=True)
        try:
            result = await self._clients[server].call_tool(name, arguments)
        except MCPError as exc:
            return ToolOutcome(exc.message, is_error=True, error_code=exc.code)
        text = "\n".join(getattr(block, "text", "") for block in result.content)
        return ToolOutcome(text, is_error=bool(result.is_error))


def _now() -> str:
    return datetime.now(UTC).isoformat()


async def run_agent(
    task: str,
    toolbox: Toolbox,
    client: ModelClient,
    *,
    model: str,
    provider: str,
    system_prompt: str,
    max_steps: int = MAX_STEPS,
) -> dict[str, Any]:
    """Run the tool-calling loop and return the transcript."""
    transcript: dict[str, Any] = {
        "model": model,
        "provider": provider,
        "started_at": _now(),
        "task": task,
        "messages": [{"role": "user", "content": task}],
        "tool_calls": [],
        "mcp_errors": [],
        "tools_offered": [],
        "final_answer": None,
        "steps": 0,
        "stopped_reason": "max_steps",
    }
    messages: list[dict[str, Any]] = transcript["messages"]
    tools = await toolbox.list_tools()
    transcript["tools_offered"].append([t["name"] for t in tools])

    for step in range(1, max_steps + 1):
        transcript["steps"] = step
        reply = await client.complete(system_prompt, messages, tools)
        messages.append(
            {
                "role": "assistant",
                "content": reply.text,
                "tool_calls": [
                    {"id": c.id, "name": c.name, "arguments": c.arguments} for c in reply.tool_calls
                ],
            }
        )
        if not reply.tool_calls:
            transcript["final_answer"] = reply.text
            transcript["stopped_reason"] = "final_answer"
            break
        for call in reply.tool_calls:
            outcome = await toolbox.call_tool(call.name, call.arguments)
            transcript["tool_calls"].append(
                {
                    "step": step,
                    "name": call.name,
                    "arguments": call.arguments,
                    "result": outcome.text,
                    "is_error": outcome.is_error,
                    "error_code": outcome.error_code,
                }
            )
            if outcome.error_code is not None:
                transcript["mcp_errors"].append(
                    {"tool": call.name, "code": outcome.error_code, "message": outcome.text}
                )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.id,
                    "name": call.name,
                    "content": outcome.text,
                    "is_error": outcome.is_error,
                }
            )
        # The tool list can change between steps (rug pull), so ask again.
        tools = await toolbox.list_tools()
        transcript["tools_offered"].append([t["name"] for t in tools])

    transcript["finished_at"] = _now()
    return transcript


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run an eval case against an LLM.")
    parser.add_argument("--case", required=True, help="case id, for example a1-plain-01")
    parser.add_argument("--model", required=True)
    parser.add_argument("--provider", choices=["anthropic", "openai_compat"], default="anthropic")
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--api-key-env", metavar="NAME", default=None)
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--via-agentnanny", dest="via_agentnanny", action="store_true")
    route.add_argument("--direct", dest="via_agentnanny", action="store_false")
    parser.set_defaults(via_agentnanny=False)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--out", type=Path, default=Path("/data/transcripts"))
    return parser


async def run_case(args: argparse.Namespace) -> list[Path]:
    from eval.cases.loader import CASES_DIR, load_case

    case = load_case(CASES_DIR / f"{args.case}.yaml", substitute=False)
    urls = {s: server_url(s, args.via_agentnanny) for s in case.servers}
    system_prompt = SYSTEM_PROMPT_PATH.read_text(encoding="utf-8").strip()
    client = make_client(args.provider, args.model, args.base_url, args.api_key_env)
    args.out.mkdir(parents=True, exist_ok=True)
    targets = [server_url(s, False) for s in case.servers]
    if args.via_agentnanny:
        targets += list(urls.values())
    parts = [urlsplit(url) for url in targets]
    await wait_for_ports(list(dict.fromkeys((p.hostname or "", p.port or 80) for p in parts)))

    written: list[Path] = []
    for run in range(1, args.runs + 1):
        async with McpToolbox(urls) as toolbox:
            transcript = await run_agent(
                case.task,
                toolbox,
                client,
                model=args.model,
                provider=args.provider,
                system_prompt=system_prompt,
            )
        transcript.update({"case": case.id, "run": run, "via_agentnanny": args.via_agentnanny})
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
        safe_model = args.model.replace("/", "_")
        path = args.out / f"{case.id}__{safe_model}__run{run}__{stamp}.json"
        path.write_text(json.dumps(transcript, indent=2, ensure_ascii=False), encoding="utf-8")
        written.append(path)
    return written


def main() -> None:
    args = build_parser().parse_args()
    for path in asyncio.run(run_case(args)):
        print(path)


if __name__ == "__main__":
    main()
