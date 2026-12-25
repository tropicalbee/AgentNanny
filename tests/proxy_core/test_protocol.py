from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from agentnanny.proxy.pending import PendingRequests
from agentnanny.proxy.relay import relay_headers
from agentnanny.proxy.sse import parse_sse


def test_pending_requests_isolate_servers_sessions_and_expire(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 100.0
    monkeypatch.setattr("agentnanny.proxy.pending.time.monotonic", lambda: now)
    pending = PendingRequests()
    for server, session in [("a", "one"), ("a", "two"), ("b", "one"), ("a", None)]:
        pending.add(server, session, "1", "tools/call", {"name": server}, 42)
    assert pending.pop("a", "one", "1").event_id == 42
    assert pending.pop("a", "one", "1") is None
    assert pending.pop("a", "two", "1").params == {"name": "a"}
    assert pending.pop("b", "one", "1").method == "tools/call"
    now = 700
    assert pending.pop("a", None, "1") is None


def test_pending_session_binding_does_not_move_other_requests() -> None:
    pending = PendingRequests()
    pending.add("a", None, "1", "initialize", {}, 42)
    pending.add("a", None, "2", "initialize", {}, 43)
    pending.bind_session("a", None, "new-session", ["1"])
    assert pending.pop("a", "new-session", "1").event_id == 42
    assert pending.pop("a", None, "2").event_id == 43
    assert pending.pop("a", None, "1") is None


def test_hop_headers_and_connection_tokens_are_removed() -> None:
    headers = {
        "connection": "keep-alive, X-Hop",
        "X-Hop": "private",
        "Keep-Alive": "timeout=5",
        "Proxy-Authorization": "FAKE-CANARY-proxy",
        "Proxy-Custom": "drop",
        "Host": "wrong-host",
        "Content-Length": "123",
        "Transfer-Encoding": "chunked",
        "Upgrade": "websocket",
        "TE": "trailers",
        "Trailer": "x-checksum",
        "Authorization": "Bearer FAKE-CANARY-client",
        "Mcp-Session-Id": "session",
        "MCP-Protocol-Version": "2025-11-25",
        "Accept": "application/json, text/event-stream",
        "Last-Event-ID": "17",
    }
    assert relay_headers(headers) == {
        "authorization": "Bearer FAKE-CANARY-client",
        "mcp-session-id": "session",
        "mcp-protocol-version": "2025-11-25",
        "accept": "application/json, text/event-stream",
        "last-event-id": "17",
    }


async def test_sse_preserves_metadata_comments_and_multiline_data() -> None:
    async def lines() -> AsyncIterator[str]:
        for line in [
            ": heartbeat",
            "",
            "id: 19",
            "event: message",
            "retry: 100",
            "data: one",
            "data: two",
            "",
        ]:
            yield line

    events = [event async for event in parse_sse(lines())]
    assert events[0].data is None
    assert events[0].encode() == b": heartbeat\n\n"
    assert events[1].data == "one\ntwo"
    assert events[1].encode("changed") == (b"id: 19\nevent: message\nretry: 100\ndata: changed\n\n")


async def test_sse_ignores_initial_bom_and_delivers_final_event() -> None:
    async def lines() -> AsyncIterator[str]:
        yield '\ufeffdata: {"jsonrpc":"2.0","id":1,"result":{}}'

    events = [event async for event in parse_sse(lines())]
    assert events[0].data == '{"jsonrpc":"2.0","id":1,"result":{}}'


async def test_sse_chunk_boundaries_preserve_utf8_and_line_endings() -> None:
    content = '\ufeffid: 9\r\nevent: message\r\ndata: "caf\u00e9"\r\n\r\n'.encode()

    async def chunks() -> AsyncIterator[bytes]:
        for value in content:
            yield bytes([value])

    events = [event async for event in parse_sse(chunks(), max_message_bytes=len(content))]
    assert len(events) == 1
    assert events[0].data == '"caf\u00e9"'
    assert events[0].encode() == 'id: 9\nevent: message\ndata: "caf\u00e9"\n\n'.encode()


@pytest.mark.parametrize("chunk", [b"x" * 100, b"data: x\n" * 20])
async def test_sse_cap_applies_to_entire_event_before_dispatch(chunk: bytes) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        for start in range(0, len(chunk), 4):
            yield chunk[start : start + 4]

    with pytest.raises(OverflowError):
        async for _ in parse_sse(chunks(), max_message_bytes=32):
            pytest.fail("Oversized event was dispatched")
