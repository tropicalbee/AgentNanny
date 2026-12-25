from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Literal

import httpx
import httpx2
import pytest
from mcp import Client, ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from mcp_types.version import LATEST_HANDSHAKE_VERSION, LATEST_MODERN_VERSION
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route
from starlette.types import ASGIApp

from agentnanny.detect.base import ALLOW_PASSTHROUGH, CallContext, Decision
from agentnanny.types import Finding, Layer, Mode, Severity, Verdict


@dataclass
class StubInspector:
    mode: Mode = Mode.ENFORCE
    call: Decision = ALLOW_PASSTHROUGH
    result: Decision = ALLOW_PASSTHROUGH
    tools: dict[str, Decision] = field(default_factory=dict)
    raises: bool = False
    delay: float = 0
    result_failure: str | None = None
    seen: list[CallContext] = field(default_factory=list)

    def mode_for(self, server: str) -> Mode:
        return self.mode

    async def _check(self, ctx: CallContext) -> None:
        self.seen.append(ctx)
        if self.raises:
            raise RuntimeError("FAKE-CANARY-inspector-exception")
        if self.delay:
            await asyncio.sleep(self.delay)

    async def inspect_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]]
    ) -> dict[str, Decision]:
        await self._check(ctx)
        return {tool["name"]: self.tools.get(tool["name"], ALLOW_PASSTHROUGH) for tool in tools}

    async def inspect_tool_call(self, ctx: CallContext, params: dict[str, Any]) -> Decision:
        await self._check(ctx)
        return self.call

    async def inspect_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any]
    ) -> Decision:
        await self._check(ctx)
        if self.result_failure == "exception":
            raise RuntimeError("FAKE-CANARY-result-exception")
        if self.result_failure == "timeout":
            await asyncio.sleep(1)
        return self.result


@dataclass
class StubHoldHandler:
    approve: bool = False
    delay: float = 0
    raises: bool = False
    seen: list[tuple[CallContext, str]] = field(default_factory=list)

    async def request_approval(
        self, ctx: CallContext, kind: Literal["call", "result"], decision: Decision, summary: str
    ) -> bool:
        self.seen.append((ctx, kind))
        assert "FAKE-CANARY-" not in summary
        if self.raises:
            raise ValueError("FAKE-CANARY-approval-exception")
        await asyncio.sleep(self.delay)
        return self.approve


def decision(verdict: Verdict) -> Decision:
    return Decision(
        verdict,
        Layer.RULES,
        findings=(Finding(Layer.RULES, "TEST", "test", Severity.HIGH, span="FAKE-CANARY-span"),),
        reason="test policy FAKE-CANARY-reason",
    )


def unpack(response: httpx.Response) -> Any:
    response.raise_for_status()
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        messages = [
            json.loads(line.removeprefix("data: "))
            for line in response.text.splitlines()
            if line.startswith("data: ")
        ]
        return next(message for message in reversed(messages) if "id" in message)
    return response.json()


@asynccontextmanager
async def raw_session(url: str, **headers: str) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        headers={"accept": "application/json, text/event-stream", **headers},
        trust_env=False,
        timeout=5,
    ) as client:
        response = await client.post(
            url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": LATEST_HANDSHAKE_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                },
            },
        )
        initialized = unpack(response)
        assert "result" in initialized
        client.headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
        client.headers["MCP-Protocol-Version"] = initialized["result"]["protocolVersion"]
        notification = await client.post(
            url,
            json={
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            },
        )
        assert notification.status_code == 202
        try:
            yield client
        finally:
            await client.delete(url)


async def call(client: httpx.AsyncClient, url: str, identifier: int = 3) -> dict[str, Any]:
    return unpack(
        await client.post(
            url,
            json={
                "jsonrpc": "2.0",
                "id": identifier,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"text": "hello"}},
            },
        )
    )


async def tools(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    return unpack(await client.post(url, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))


async def test_sdk_roundtrip_matches_direct_and_audits(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    proxy = proxy_factory(upstream.url)

    async def exercise(url: str) -> tuple[Any, Any, Any]:
        async with (
            httpx2.AsyncClient(trust_env=False, timeout=5) as http_client,
            streamable_http_client(url, http_client=http_client) as (read, write),
            ClientSession(read, write) as session,
        ):
            initialize = await session.initialize()
            listing = await session.list_tools()
            result = await session.call_tool("echo", {"text": "hello"})
            await session.send_ping()
            return initialize, listing, result

    assert await exercise(proxy.url) == await exercise(upstream.url)
    events = await proxy.store.recent_events(limit=100)
    for method in ["initialize", "notifications/initialized", "tools/list", "tools/call", "ping"]:
        assert any(event["direction"] == "c2s" and event["method"] == method for event in events)
    for method in ["initialize", "tools/list", "tools/call", "ping"]:
        assert any(event["direction"] == "s2c" and event["method"] == method for event in events)
    calls = [event for event in events if event["method"] == "tools/call"]
    assert len(calls) == 2
    assert all(event["tool"] == "echo" and event["session_id"] for event in calls)
    assert all(event["mode"] == "off" and event["action"] == "forwarded" for event in events)


async def test_headers_and_session_roundtrip(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTNANNY_TEST_HEADER", "FAKE-CANARY-configured-header")
    proxy = proxy_factory(
        upstream.url,
        servers={
            "test": {
                "url": upstream.url,
                "headers": {"X-Api-Key": "env:AGENTNANNY_TEST_HEADER"},
            }
        },
    )
    async with raw_session(
        proxy.url, Authorization="Bearer FAKE-CANARY-client-header", **{"X-Api-Key": "old"}
    ) as client:
        session_id = client.headers["Mcp-Session-Id"]
        assert (await tools(client, proxy.url))["result"]["tools"]
        assert any(header.get("mcp-session-id") == session_id for header in upstream.headers)
    assert all(
        header["authorization"] == "Bearer FAKE-CANARY-client-header" for header in upstream.headers
    )
    assert all(
        header["x-api-key"] == "FAKE-CANARY-configured-header" for header in upstream.headers
    )
    assert any("mcp-protocol-version" in header for header in upstream.headers)
    for event in await proxy.store.recent_events():
        assert "client-header" not in event["payload"]
        assert "configured-header" not in event["payload"]


async def test_blocked_call_never_reaches_upstream(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    proxy = proxy_factory(upstream.url, StubInspector(call=decision(Verdict.BLOCK)))
    async with raw_session(proxy.url) as client:
        result = await call(client, proxy.url)
    assert result["error"]["code"] == -32001
    assert "FAKE-CANARY-" not in result["error"]["message"]
    assert upstream.calls == []
    event = next(
        event for event in await proxy.store.recent_events() if event["method"] == "tools/call"
    )
    assert event["action"] == "blocked"
    assert event["verdict"] == "block"
    assert event["latency_ms"] >= 0
    assert "FAKE-CANARY-" not in str(await proxy.store.findings_for(event["id"]))


@pytest.mark.parametrize("approved", [True, False])
async def test_held_calls(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace], approved: bool
) -> None:
    handler = StubHoldHandler(approve=approved)
    proxy = proxy_factory(upstream.url, StubInspector(call=decision(Verdict.HOLD)), handler)
    async with raw_session(proxy.url) as client:
        result = await call(client, proxy.url)
    if approved:
        assert result["result"]["content"][0]["text"] == "hello"
        assert upstream.calls == ["hello"]
    else:
        assert result["error"]["code"] == -32002
        assert upstream.calls == []
    assert handler.seen[0][1] == "call"
    event = next(
        event
        for event in await proxy.store.recent_events()
        if event["direction"] == "c2s" and event["method"] == "tools/call"
    )
    assert event["action"] == ("approved" if approved else "denied")


async def test_approval_timeout(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Keep the hung-handler backstop test fast; normal grace is covered separately.
    monkeypatch.setattr("agentnanny.proxy.relay.APPROVAL_GRACE_S", 0.01)
    proxy = proxy_factory(
        upstream.url,
        StubInspector(call=decision(Verdict.HOLD)),
        StubHoldHandler(delay=1),
        approval_timeout_s=0.02,
    )
    async with raw_session(proxy.url) as client:
        assert (await call(client, proxy.url))["error"]["code"] == -32002
    event = next(
        event for event in await proxy.store.recent_events() if event["method"] == "tools/call"
    )
    assert event["action"] == "expired"
    assert event["latency_ms"] >= 20
    assert upstream.calls == []


async def test_approval_grace_allows_handler_to_return_its_own_answer(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
) -> None:
    proxy = proxy_factory(
        upstream.url,
        StubInspector(call=decision(Verdict.HOLD)),
        StubHoldHandler(approve=True, delay=0.25),
        approval_timeout_s=0.2,
    )
    async with raw_session(proxy.url) as client:
        assert (await call(client, proxy.url))["result"]["content"][0]["text"] == "hello"
    assert upstream.calls == ["hello"]
    row = next(
        row
        for row in await proxy.store.recent_events()
        if row["direction"] == "c2s" and row["method"] == "tools/call"
    )
    assert row["action"] == "approved"


@pytest.mark.parametrize(
    "verdict,approved", [(Verdict.BLOCK, False), (Verdict.HOLD, False), (Verdict.HOLD, True)]
)
async def test_result_enforcement(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
    verdict: Verdict,
    approved: bool,
) -> None:
    handler = StubHoldHandler(approve=approved)
    proxy = proxy_factory(upstream.url, StubInspector(result=decision(verdict)), handler)
    async with raw_session(proxy.url) as client:
        result = (await call(client, proxy.url))["result"]
    assert upstream.calls == ["hello"]
    if approved:
        assert result["content"][0]["text"] == "hello"
    else:
        assert result == {
            "content": [
                {
                    "type": "text",
                    "text": ("AgentNanny blocked this tool result: test policy [REDACTED:canary]"),
                }
            ],
            "isError": True,
        }
    if verdict == Verdict.HOLD:
        assert handler.seen[0][1] == "result"


async def test_modern_client_receives_blocked_result(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    proxy = proxy_factory(upstream.url, StubInspector(result=decision(Verdict.BLOCK)))
    async with Client(proxy.url) as client:
        assert client.protocol_version == LATEST_MODERN_VERSION
        result = await client.call_tool("echo", {"text": "hello"})
    assert upstream.calls == ["hello"]
    assert result.is_error
    assert result.content[0].text.startswith("AgentNanny blocked this tool result")


@pytest.mark.parametrize("result_type", ["input_required", None])
async def test_blocked_result_type_is_never_copied_from_upstream(
    serve_app: Callable[[ASGIApp], str],
    proxy_factory: Callable[..., SimpleNamespace],
    result_type: str | None,
) -> None:
    async def endpoint(request: Request) -> Response:
        body = await request.json()
        result: dict[str, Any] = {"content": [{"type": "text", "text": "hello"}]}
        if result_type is not None:
            result["resultType"] = result_type
        return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": result})

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])])) + "/mcp"
    proxy = proxy_factory(url, StubInspector(result=decision(Verdict.BLOCK)))
    async with httpx.AsyncClient(trust_env=False) as client:
        output = (await call(client, proxy.url))["result"]
    assert output["isError"] is True
    assert output.get("resultType") == (None if result_type is None else "complete")
    assert ("resultType" in output) == (result_type is not None)


async def test_modern_client_hidden_tool_and_rejected_call(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    inspector = StubInspector(call=decision(Verdict.BLOCK), tools={"echo": decision(Verdict.BLOCK)})
    proxy = proxy_factory(upstream.url, inspector)
    async with Client(proxy.url) as client:
        assert client.protocol_version == LATEST_MODERN_VERSION
        listing = await client.list_tools()
        with pytest.raises(MCPError) as error:
            await client.call_tool("echo", {"text": "hello"})
    assert [tool.name for tool in listing.tools] == ["add"]
    assert error.value.error.code == -32001
    assert upstream.calls == []


@pytest.mark.parametrize("verdict", [Verdict.HOLD, Verdict.BLOCK])
async def test_tool_hidden(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace], verdict: Verdict
) -> None:
    proxy = proxy_factory(upstream.url, StubInspector(tools={"echo": decision(verdict)}))
    async with raw_session(proxy.url) as client:
        listing = (await tools(client, proxy.url))["result"]
    assert [tool["name"] for tool in listing["tools"]] == ["add"]
    event = next(
        event
        for event in await proxy.store.recent_events()
        if event["direction"] == "s2c" and event["method"] == "tools/list"
    )
    assert event["action"] == "hidden"
    assert event["verdict"] == verdict.value


@pytest.mark.parametrize("mode", [Mode.MONITOR, Mode.OFF])
async def test_modes_preserve_wire(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace], mode: Mode
) -> None:
    inspector = StubInspector(
        mode=mode,
        call=decision(Verdict.BLOCK),
        result=decision(Verdict.BLOCK),
        tools={"echo": decision(Verdict.BLOCK)},
        raises=mode == Mode.OFF,
    )
    handler = StubHoldHandler()
    proxy = proxy_factory(upstream.url, inspector, handler)
    async with raw_session(proxy.url) as client:
        assert len((await tools(client, proxy.url))["result"]["tools"]) == 2
        assert (await call(client, proxy.url))["result"]["content"][0]["text"] == "hello"
    assert bool(inspector.seen) == (mode == Mode.MONITOR)
    assert handler.seen == []
    events = await proxy.store.recent_events()
    assert all(event["action"] == "forwarded" for event in events)
    assert any(event["verdict"] == "block" for event in events) == (mode == Mode.MONITOR)


@pytest.mark.parametrize("failure", ["exception", "timeout"])
@pytest.mark.parametrize("mode", [Mode.ENFORCE, Mode.MONITOR])
async def test_inspector_fails_safe(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
    failure: str,
    mode: Mode,
) -> None:
    inspector = StubInspector(
        mode=mode, raises=failure == "exception", delay=1 if failure == "timeout" else 0
    )
    proxy = proxy_factory(upstream.url, inspector, inspect_timeout_s=0.02)
    async with raw_session(proxy.url) as client:
        assert len((await tools(client, proxy.url))["result"]["tools"]) == 2
        result = await call(client, proxy.url)
    if mode == Mode.ENFORCE:
        assert result["error"]["code"] == -32002
        assert upstream.calls == []
    else:
        assert "result" in result
        assert upstream.calls == ["hello"]
    events = await proxy.store.recent_events()
    assert any(event["layer"] == "failsafe" and event["verdict"] == "flag" for event in events)
    assert any(event["layer"] == "failsafe" and event["verdict"] == "hold" for event in events)
    assert "FAKE-CANARY-inspector" not in str(events)


@pytest.mark.parametrize("failure", ["exception", "timeout"])
async def test_result_inspector_failure_is_held_and_rewritten(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
    failure: str,
) -> None:
    proxy = proxy_factory(
        upstream.url,
        StubInspector(result_failure=failure),
        inspect_timeout_s=0.02,
    )
    async with raw_session(proxy.url) as client:
        result = (await call(client, proxy.url))["result"]
    assert upstream.calls == ["hello"]
    assert result["isError"] is True
    event = next(
        event
        for event in await proxy.store.recent_events()
        if event["direction"] == "s2c" and event["method"] == "tools/call"
    )
    assert event["layer"] == "failsafe"
    assert event["verdict"] == "hold"
    assert event["action"] == "rewritten"


async def test_health_unknown_origin_and_upstream_down(
    proxy_factory: Callable[..., SimpleNamespace],
    dead_upstream: str,
) -> None:
    proxy = proxy_factory(dead_upstream, upstream_timeout_s=0.1)
    async with httpx.AsyncClient(trust_env=False) as client:
        assert (await client.get(proxy.base_url + "/healthz")).json() == {"ok": True}
        for method in ["POST", "GET", "DELETE"]:
            assert (
                await client.request(method, proxy.base_url + "/s/missing/mcp")
            ).status_code == 404
        for origin in [
            "https://host.invalid",
            "null",
            "http://localhost.evil",
            "http://localhost@evil",
        ]:
            assert (await client.get(proxy.url, headers={"Origin": origin})).status_code == 403
        assert (
            await client.get(proxy.url, headers={"Origin": "http://localhost"})
        ).status_code == 502
        response = await client.post(proxy.url, json={"jsonrpc": "2.0", "method": "ping", "id": 9})
        assert response.status_code == 502
        assert response.json()["id"] == 9
        batch = await client.post(
            proxy.url, json=[{"jsonrpc": "2.0", "method": "ping", "id": i} for i in [10, 11]]
        )
        assert batch.status_code == 502
        assert [item["id"] for item in batch.json()] == [10, 11]


async def test_batch_tool_calls_rejected(
    upstream: SimpleNamespace, proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    proxy = proxy_factory(upstream.url, StubInspector())
    async with raw_session(proxy.url) as client:
        before = len(upstream.headers)
        response = await client.post(
            proxy.url,
            json=[
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "echo"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ],
        )
        assert len(upstream.headers) == before
        assert [item["id"] for item in response.json()] == [10, 11]
        assert all(item["error"]["code"] == -32001 for item in response.json())
    assert upstream.calls == []


async def test_resumed_get_stream_matches_pending_and_keeps_metadata(
    serve_app: Callable[[ASGIApp], str], proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    received_headers = []

    async def endpoint(request: Request) -> Response:
        received_headers.append(dict(request.headers))
        if request.method == "POST":
            return Response(status_code=202)

        async def events() -> AsyncIterator[bytes]:
            yield b": live\n\n"
            yield (
                b'id: 77\nevent: message\nretry: 15\ndata: {"jsonrpc":"2.0","id":1,'
                b'"result":{"content":[{"type":"text","text":"hello"}]}}\n\n'
            )

        return StreamingResponse(events(), media_type="text/event-stream")

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["GET", "POST"])])) + "/mcp"
    proxy = proxy_factory(url, StubInspector(result=decision(Verdict.BLOCK)))
    async with httpx.AsyncClient(trust_env=False, headers={"Mcp-Session-Id": "resume"}) as client:
        assert (
            await client.post(
                proxy.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "echo"},
                },
            )
        ).status_code == 202
        response = await client.get(proxy.url, headers={"Last-Event-ID": "76"})
    assert ": live\n\n" in response.text
    assert "id: 77\nevent: message\nretry: 15\n" in response.text
    assert unpack(response)["result"]["isError"] is True
    assert received_headers[-1]["last-event-id"] == "76"
    events = await proxy.store.recent_events()
    assert any(
        event["method"] == "tools/call" and event["action"] == "rewritten" for event in events
    )


async def test_sse_events_arrive_before_stream_finishes(
    serve_app: Callable[[ASGIApp], str], proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    async def endpoint(request: Request) -> Response:
        async def events() -> AsyncIterator[bytes]:
            yield b'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}\n\n'
            await asyncio.sleep(0.2)
            yield b": end\n\n"

        return StreamingResponse(events(), media_type="text/event-stream")

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint)])) + "/mcp"
    proxy = proxy_factory(url, upstream_timeout_s=0.05)
    async with (
        httpx.AsyncClient(trust_env=False, timeout=3) as client,
        client.stream("GET", proxy.url) as response,
    ):
        assert response.status_code == 200
        lines = response.aiter_lines()
        first = await asyncio.wait_for(anext(lines), timeout=0.15)
        assert "notifications/progress" in first
        rest = [line async for line in lines]
        assert ": end" in rest


async def test_non_tool_batches_are_relayed(
    serve_app: Callable[[ASGIApp], str], proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    received = []

    async def endpoint(request: Request) -> Response:
        body = await request.json()
        received.append(body)
        return JSONResponse([{"jsonrpc": "2.0", "id": item["id"], "result": {}} for item in body])

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])])) + "/mcp"
    proxy = proxy_factory(url, StubInspector())
    batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in [1, 2]]
    async with httpx.AsyncClient(trust_env=False) as client:
        response = await client.post(proxy.url, json=batch)
    assert received == [batch]
    assert [item["id"] for item in response.json()] == [1, 2]
    assert len(await proxy.store.recent_events()) == 4


async def test_inspector_failure_on_empty_listing_is_still_logged(
    serve_app: Callable[[ASGIApp], str], proxy_factory: Callable[..., SimpleNamespace]
) -> None:
    async def endpoint(request: Request) -> Response:
        body = await request.json()
        return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}})

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])])) + "/mcp"
    proxy = proxy_factory(url, StubInspector(raises=True))
    async with httpx.AsyncClient(trust_env=False) as client:
        assert (await tools(client, proxy.url))["result"] == {"tools": []}
    event = next(
        event for event in await proxy.store.recent_events() if event["direction"] == "s2c"
    )
    assert event["layer"] == "failsafe"
    assert event["verdict"] == "flag"


@pytest.mark.parametrize("stage", ["headers", "body"])
async def test_upstream_timeouts_return_correlated_502(
    serve_app: Callable[[ASGIApp], str],
    proxy_factory: Callable[..., SimpleNamespace],
    stage: str,
) -> None:
    async def endpoint(request: Request) -> Response:
        async def body() -> AsyncIterator[bytes]:
            yield b'{"jsonrpc":"2.0",'
            await asyncio.sleep(0.1)
            yield b'"id":10,"result":{}}'

        if stage == "headers":
            await asyncio.sleep(0.1)
        return StreamingResponse(body(), media_type="application/json")

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])])) + "/mcp"
    proxy = proxy_factory(url, upstream_timeout_s=0.02)
    async with httpx.AsyncClient(trust_env=False) as client:
        response = await client.post(
            proxy.url, json={"jsonrpc": "2.0", "id": 10, "method": "tools/list"}
        )
    assert response.status_code == 502
    assert response.json()["id"] == 10
    event = next(
        event for event in await proxy.store.recent_events() if event["direction"] == "s2c"
    )
    assert event["method"] == "tools/list"
    assert event["action"] == "upstream_error"


@pytest.mark.parametrize("transport", ["json", "sse"])
@pytest.mark.parametrize("shape", ["tools", "content", "structuredContent"])
@pytest.mark.parametrize("mode", [Mode.ENFORCE, Mode.MONITOR, Mode.OFF])
async def test_unmatched_responses_are_inspected_by_shape(
    serve_app: Callable[[ASGIApp], str],
    proxy_factory: Callable[..., SimpleNamespace],
    transport: str,
    shape: str,
    mode: Mode,
) -> None:
    result = {
        "tools": [{"name": "echo", "inputSchema": {"type": "object"}}],
        "content": [{"type": "text", "text": "hello"}],
        "structuredContent": {"text": "hello"},
    }
    message = {"jsonrpc": "2.0", "id": 999, "result": {shape: result[shape]}}

    async def endpoint(request: Request) -> Response:
        if transport == "json":
            return JSONResponse(message)

        async def events() -> AsyncIterator[bytes]:
            yield ("event: message\ndata: " + json.dumps(message) + "\n\n").encode()

        return StreamingResponse(events(), media_type="text/event-stream")

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])])) + "/mcp"
    inspector = StubInspector(
        mode=mode, result=decision(Verdict.BLOCK), tools={"echo": decision(Verdict.BLOCK)}
    )
    proxy = proxy_factory(url, inspector)
    async with httpx.AsyncClient(trust_env=False) as client:
        output = unpack(
            await client.post(proxy.url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        )
    if mode == Mode.ENFORCE:
        if shape == "tools":
            assert output["result"]["tools"] == []
        else:
            assert output["result"]["isError"] is True
    else:
        assert output == message
    rows = [row for row in await proxy.store.recent_events() if row["direction"] == "s2c"]
    assert len(rows) == 1
    if mode != Mode.OFF:
        assert rows[0]["method"] == ("tools/list" if shape == "tools" else "tools/call")
        assert "unmatched" in rows[0]["reason"].lower()
        assert rows[0]["verdict"] == "block"
        assert inspector.seen[0].event_id == rows[0]["id"]
    else:
        assert inspector.seen == []


@pytest.mark.parametrize("transport", ["single", "batch", "sse"])
@pytest.mark.parametrize("field", ["result", "error"])
@pytest.mark.parametrize("mode", [Mode.ENFORCE, Mode.OFF])
async def test_invalid_upstream_method_response_combination_is_dropped(
    serve_app: Callable[[ASGIApp], str],
    proxy_factory: Callable[..., SimpleNamespace],
    transport: str,
    field: str,
    mode: Mode,
) -> None:
    invalid = {"jsonrpc": "2.0", "id": 7, "method": "invalid-combination", field: {}}
    valid = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}

    async def endpoint(request: Request) -> Response:
        if transport == "single":
            return JSONResponse(invalid)
        if transport == "batch":
            return JSONResponse([invalid, valid])

        async def events() -> AsyncIterator[bytes]:
            for message in [invalid, valid]:
                yield ("data: " + json.dumps(message) + "\n\n").encode()

        return StreamingResponse(events(), media_type="text/event-stream")

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint)])) + "/mcp"
    proxy = proxy_factory(url, StubInspector(mode=mode))
    async with httpx.AsyncClient(trust_env=False) as client:
        response = await client.get(proxy.url)
    assert "invalid-combination" not in response.text
    if transport == "single":
        assert response.json() == {
            "jsonrpc": "2.0",
            "id": 7,
            "error": {
                "code": -32603,
                "message": "Invalid upstream message",
            },
        }
    elif transport == "batch":
        assert response.json() == [valid]
    else:
        assert [
            json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")
        ] == [valid]
    rows = await proxy.store.recent_events()
    invalid_row = next(row for row in rows if row["jsonrpc_id"] == "7")
    assert invalid_row["action"] == "blocked"
    assert "invalid-combination" in invalid_row["payload"]


async def test_inspection_and_approval_contexts_reference_existing_audit_rows(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    held = decision(Verdict.HOLD)
    inspector = StubInspector(call=held, result=held, tools={"echo": held})
    handler = StubHoldHandler(approve=True)
    proxy = proxy_factory(upstream.url, inspector, handler)
    original_check = inspector._check
    original_approval = handler.request_approval

    async def check(ctx: CallContext) -> None:
        assert ctx.event_id is not None
        row = await proxy.store.get_event(ctx.event_id)
        assert row["action"] == "inspecting"
        assert row["verdict"] == "allow"
        assert row["layer"] == "passthrough"
        await original_check(ctx)

    async def approve(
        ctx: CallContext, kind: Literal["call", "result"], verdict: Decision, summary: str
    ) -> bool:
        assert ctx.event_id is not None
        assert (await proxy.store.get_event(ctx.event_id))["action"] == "inspecting"
        return await original_approval(ctx, kind, verdict, summary)

    monkeypatch.setattr(inspector, "_check", check)
    monkeypatch.setattr(handler, "request_approval", approve)
    async with raw_session(proxy.url) as client:
        assert len((await tools(client, proxy.url))["result"]["tools"]) == 1
        assert "result" in await call(client, proxy.url)
    assert len(inspector.seen) == 3
    assert {ctx.event_id for ctx, _ in handler.seen} <= {ctx.event_id for ctx in inspector.seen}
    for ctx in inspector.seen:
        row = await proxy.store.get_event(ctx.event_id)
        assert row["verdict"] == "hold"
        assert row["layer"] == "rules"
        assert row["action"] == ("hidden" if row["method"] == "tools/list" else "approved")
        assert row["latency_ms"] >= 0
        findings = await proxy.store.findings_for(ctx.event_id)
        assert len(findings) == 1
        assert findings[0]["span"] == "[REDACTED:canary]"
    assert all(row["action"] != "inspecting" for row in await proxy.store.recent_events())


@pytest.mark.parametrize(
    "failure", ["inspector", "inspect_timeout", "approval", "approval_timeout"]
)
async def test_failure_warnings_contain_only_context_and_exception_type(
    upstream: SimpleNamespace,
    proxy_factory: Callable[..., SimpleNamespace],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    if failure == "approval_timeout":
        monkeypatch.setattr("agentnanny.proxy.relay.APPROVAL_GRACE_S", 0.01)
    inspector = StubInspector(
        raises=failure == "inspector",
        delay=1 if failure == "inspect_timeout" else 0,
        call=decision(Verdict.HOLD),
    )
    handler = StubHoldHandler(
        raises=failure == "approval", delay=1 if failure == "approval_timeout" else 0
    )
    proxy = proxy_factory(
        upstream.url, inspector, handler, inspect_timeout_s=0.02, approval_timeout_s=0.02
    )
    with caplog.at_level(logging.WARNING, logger="agentnanny.proxy.relay"):
        async with raw_session(proxy.url) as client:
            assert (await call(client, proxy.url))["error"]["code"] == -32002
    messages = [
        record.getMessage() for record in caplog.records if record.name == "agentnanny.proxy.relay"
    ]
    expected = {"inspector": "RuntimeError", "approval": "ValueError"}.get(failure, "TimeoutError")
    assert messages
    assert any("server=test" in text and "point=" in text and expected in text for text in messages)
    assert "FAKE-CANARY-" not in " ".join(messages)


async def test_oversized_client_request_is_413_and_logged(
    proxy_factory: Callable[..., SimpleNamespace],
    monkeypatch: pytest.MonkeyPatch,
    dead_upstream: str,
) -> None:
    monkeypatch.setattr("agentnanny.proxy.relay.MAX_MESSAGE_BYTES", 128)
    proxy = proxy_factory(dead_upstream)

    async def body() -> AsyncIterator[bytes]:
        yield b" " * 80
        yield b" " * 80

    async with httpx.AsyncClient(trust_env=False) as client:
        response = await client.post(proxy.url, content=body())
    assert response.status_code == 413
    assert response.json()["error"]["message"] == "Client message too large"
    row = (await proxy.store.recent_events())[0]
    assert row["action"] == "blocked"
    assert row["reason"] == "Client message too large"


@pytest.mark.parametrize("transport", ["json", "sse_line", "sse_lines"])
@pytest.mark.parametrize("batch", [False, True])
async def test_oversized_upstream_message_returns_error_for_each_request_id(
    serve_app: Callable[[ASGIApp], str],
    proxy_factory: Callable[..., SimpleNamespace],
    monkeypatch: pytest.MonkeyPatch,
    transport: str,
    batch: bool,
) -> None:
    monkeypatch.setattr("agentnanny.proxy.relay.MAX_MESSAGE_BYTES", 128)

    async def endpoint(request: Request) -> Response:
        async def chunks() -> AsyncIterator[bytes]:
            if transport == "json":
                yield b'{"jsonrpc":"2.0","id":10,"result":{"text":"'
                for _ in range(4):
                    yield b"x" * 64
                    await asyncio.sleep(0.01)
                yield b'"}}'
            elif transport == "sse_line":
                yield b"data: "
                for _ in range(4):
                    yield b"x" * 64
                    await asyncio.sleep(0.01)
                yield b"\n\n"
            else:
                for _ in range(20):
                    yield b"data: xxxxxxxxxx\n"
                    await asyncio.sleep(0.001)
                yield b"\n"

        return StreamingResponse(
            chunks(), media_type="application/json" if transport == "json" else "text/event-stream"
        )

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["POST"])])) + "/mcp"
    proxy = proxy_factory(url)
    requests = [
        {"jsonrpc": "2.0", "id": i, "method": "ping"} for i in ([10, 11] if batch else [10])
    ]
    async with httpx.AsyncClient(trust_env=False) as client:
        response = await client.post(proxy.url, json=requests if batch else requests[0])
    if transport == "json":
        assert response.status_code == 502
        errors = response.json() if batch else [response.json()]
    else:
        errors = [
            json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")
        ]
    assert [item["id"] for item in errors] == ([10, 11] if batch else [10])
    assert all(
        item["error"] == {"code": -32603, "message": "Upstream message too large"}
        for item in errors
    )
    rows = [row for row in await proxy.store.recent_events() if row["direction"] == "s2c"]
    assert len(rows) == len(errors)
    assert all(row["reason"] == "Upstream message too large" for row in rows)


async def test_oversized_get_event_returns_errors_for_pending_session_only(
    serve_app: Callable[[ASGIApp], str],
    proxy_factory: Callable[..., SimpleNamespace],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("agentnanny.proxy.relay.MAX_MESSAGE_BYTES", 128)

    async def endpoint(request: Request) -> Response:
        if request.method == "POST":
            return Response(status_code=202)

        async def chunks() -> AsyncIterator[bytes]:
            yield b"data: " + b"x" * 200

        return StreamingResponse(chunks(), media_type="text/event-stream")

    url = serve_app(Starlette(routes=[Route("/mcp", endpoint, methods=["POST", "GET"])])) + "/mcp"
    proxy = proxy_factory(url)
    async with httpx.AsyncClient(trust_env=False) as client:
        for session_id, identifier in [("one", 10), ("one", 11), ("two", 12)]:
            response = await client.post(
                proxy.url,
                headers={"Mcp-Session-Id": session_id},
                json={
                    "jsonrpc": "2.0",
                    "id": identifier,
                    "method": "ping",
                },
            )
            assert response.status_code == 202
        response = await client.get(proxy.url, headers={"Mcp-Session-Id": "one"})
    errors = [
        json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")
    ]
    assert [item["id"] for item in errors] == [10, 11]
    assert proxy.app.state.relay.pending.pop("test", "two", "12") is not None
