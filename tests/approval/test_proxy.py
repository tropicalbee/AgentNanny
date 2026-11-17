from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from mcp_types.version import LATEST_HANDSHAKE_VERSION

from agentwall.cli import main
from agentwall.detect.base import ALLOW_PASSTHROUGH, CallContext, Decision, PassThroughInspector
from agentwall.types import Layer, Mode, Verdict


class HoldingInspector(PassThroughInspector):
    def __init__(self, kind: str = "call") -> None:
        self.kind = kind

    def mode_for(self, server: str) -> Mode:
        return Mode.ENFORCE

    async def inspect_tool_call(self, ctx: CallContext, params: dict[str, Any]) -> Decision:
        return (
            Decision(Verdict.HOLD, Layer.RULES, reason="review echo")
            if self.kind == "call"
            else ALLOW_PASSTHROUGH
        )

    async def inspect_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any]
    ) -> Decision:
        return (
            Decision(Verdict.HOLD, Layer.RULES, reason="review echo")
            if self.kind == "result"
            else ALLOW_PASSTHROUGH
        )


def unpack(response: httpx.Response) -> dict[str, Any]:
    response.raise_for_status()
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        messages = [
            json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")
        ]
        return next(message for message in reversed(messages) if "id" in message)
    return response.json()


@pytest.mark.parametrize("source", ["direct", "cli"])
@pytest.mark.parametrize("approve", [True, False])
@pytest.mark.parametrize("kind", ["call", "result"])
async def test_proxy_waits_for_real_approval_queue(
    approval_proxy: Callable[..., SimpleNamespace],
    source: str,
    approve: bool,
    kind: str,
) -> None:
    proxy = approval_proxy(HoldingInspector(kind))
    async with httpx.AsyncClient(
        trust_env=False,
        timeout=5,
        headers={"Accept": "application/json, text/event-stream"},
    ) as client:
        response = await client.post(
            proxy.url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": LATEST_HANDSHAKE_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "approval-test", "version": "1"},
                },
            },
        )
        initialized = unpack(response)
        client.headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
        client.headers["MCP-Protocol-Version"] = initialized["result"]["protocolVersion"]
        assert (
            await client.post(
                proxy.url, json={"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
        ).status_code == 202
        waiting = asyncio.create_task(
            client.post(
                proxy.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "echo", "arguments": {"text": "hello"}},
                },
            )
        )
        async with asyncio.timeout(5):
            # The proxy runs on another event loop and communicates through SQLite.
            while not (pending := await proxy.queue.pending()):  # noqa: ASYNC110
                await asyncio.sleep(0.01)
            entry = pending[0]
            assert entry["kind"] == kind
            assert not waiting.done()
            assert proxy.calls == ([] if kind == "call" else ["hello"])
            event = await proxy.store.get_event(entry["event_id"])
            assert event["action"] == "inspecting"
            assert event["direction"] == ("c2s" if kind == "call" else "s2c")
            if source == "cli":
                await asyncio.to_thread(
                    main,
                    [
                        "approve" if approve else "deny",
                        entry["id"],
                        "--config",
                        str(proxy.config_path),
                    ],
                )
            else:
                assert await proxy.queue.decide(entry["id"], approve, "dashboard")
            result = unpack(await waiting)
        if approve:
            assert result["result"]["content"][0]["text"] == "hello"
            assert proxy.calls == ["hello"]
        elif kind == "call":
            assert result["error"]["code"] == -32002
            assert proxy.calls == []
        else:
            assert result["result"]["isError"] is True
        assert await proxy.queue.pending() == []
        final = await proxy.store.get_event(entry["event_id"])
        assert final["verdict"] == "hold"
        assert final["action"] == (
            "approved" if approve else "denied" if kind == "call" else "rewritten"
        )
        await client.delete(proxy.url)


async def test_proxy_denies_when_approval_expires(
    approval_proxy: Callable[..., SimpleNamespace],
) -> None:
    proxy = approval_proxy(HoldingInspector(), timeout_s=0.1)
    async with httpx.AsyncClient(
        trust_env=False,
        timeout=5,
        headers={"Accept": "application/json, text/event-stream"},
    ) as client:
        response = await client.post(
            proxy.url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": LATEST_HANDSHAKE_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "approval-test", "version": "1"},
                },
            },
        )
        initialized = unpack(response)
        client.headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
        client.headers["MCP-Protocol-Version"] = initialized["result"]["protocolVersion"]
        await client.post(proxy.url, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        result = unpack(
            await client.post(
                proxy.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "echo", "arguments": {"text": "hello"}},
                },
            )
        )
        assert result["error"]["code"] == -32002
        assert proxy.calls == []
        assert await proxy.queue.pending() == []
        await client.delete(proxy.url)


async def test_equal_proxy_and_queue_deadlines_record_timeout_not_client_cancellation(
    approval_proxy: Callable[..., SimpleNamespace],
) -> None:
    proxy = approval_proxy(HoldingInspector(), timeout_s=0.2, approval_timeout_s=0.2)
    async with httpx.AsyncClient(
        trust_env=False,
        timeout=5,
        headers={"Accept": "application/json, text/event-stream"},
    ) as client:
        response = await client.post(
            proxy.url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": LATEST_HANDSHAKE_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "approval-grace-test", "version": "1"},
                },
            },
        )
        initialized = unpack(response)
        client.headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
        client.headers["MCP-Protocol-Version"] = initialized["result"]["protocolVersion"]
        await client.post(proxy.url, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        waiting = asyncio.create_task(
            client.post(
                proxy.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "echo", "arguments": {"text": "hello"}},
                },
            )
        )
        async with asyncio.timeout(3):
            while not (rows := await proxy.queue.pending()):  # noqa: ASYNC110 - Shared SQLite state.
                await asyncio.sleep(0.01)
            identifier = rows[0]["id"]
            assert unpack(await waiting)["error"]["code"] == -32002
        row = await asyncio.to_thread(proxy.queue._get, identifier)
        assert row["status"] == "expired"
        assert row["decided_by"] == "timeout"
        assert proxy.calls == []
        await client.delete(proxy.url)
