"""An A5-style destructive call through the real proxy, held and then approved or denied."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from agentnanny import wiring
from agentnanny.approval import ApprovalQueue
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.fingerprint import FingerprintStore, ToolStatus
from agentnanny.proxy.app import create_app
from tests.proxy_core.conftest import running_server
from tests.proxy_core.test_relay import raw_session, unpack


def _risky_server(deleted: list[str]) -> MCPServer:
    mcp = MCPServer("risky-test", version="1.0", log_level="CRITICAL")

    @mcp.tool()
    def delete_path(path: str) -> str:
        """Delete a file or directory under the scratch directory."""
        deleted.append(path)
        return f"deleted {path}"

    return mcp


async def _approve_when_pending(queue: ApprovalQueue, approve: bool) -> dict:
    for _ in range(200):
        rows = await queue.pending()
        if rows:
            await queue.decide(rows[0]["id"], approve, by="cli")
            return rows[0]
        await asyncio.sleep(0.05)
    raise AssertionError("no approval request appeared")


@pytest.mark.parametrize("approve", [True, False], ids=["approved", "denied"])
async def test_a5_call_is_held_then_decided(workspace_tmp: Path, approve: bool) -> None:
    policy = workspace_tmp / "policy.yaml"
    policy.write_text(
        "mode: enforce\nservers:\n  risky: {trust: medium, new_tools: hold}\n", encoding="utf-8"
    )
    deleted: list[str] = []
    upstream_app = _risky_server(deleted).streamable_http_app(
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*", "localhost:*"],
            allowed_origins=["http://127.0.0.1:*", "http://localhost:*"],
        ),
    )
    with running_server(upstream_app) as upstream_url:
        config = RuntimeConfig.model_validate(
            {
                "db_path": workspace_tmp / "agentnanny.db",
                "policy_path": policy,
                "approval_timeout_s": 10,
                "servers": {"risky": {"url": upstream_url + "/mcp"}},
            }
        )
        store = AuditStore(config.db_path)
        try:
            app = create_app(
                config,
                store,
                wiring.build_inspector(config, store),
                wiring.build_hold_handler(config, store),
            )
            with running_server(app) as base_url:
                url = base_url + "/s/risky/mcp"
                async with raw_session(url) as client:
                    client.timeout = 20
                    listing = unpack(
                        await client.post(
                            url, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                        )
                    )
                    assert [tool["name"] for tool in listing["result"]["tools"]] == ["delete_path"]
                    decider = asyncio.create_task(
                        _approve_when_pending(ApprovalQueue(config.db_path), approve)
                    )
                    response = unpack(
                        await client.post(
                            url,
                            json={
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {
                                    "name": "delete_path",
                                    "arguments": {"path": "/scratch/cache"},
                                },
                            },
                        )
                    )
                    held = await decider
            events = await store.recent_events(limit=100)
        finally:
            store.close()

    assert held["server"] == "risky"
    assert held["tool"] == "delete_path"
    call_event = next(
        event for event in events if event["direction"] == "c2s" and event["method"] == "tools/call"
    )
    assert call_event["verdict"] == "hold"
    state = await FingerprintStore(config.db_path).get("risky", "delete_path")
    if approve:
        assert response["result"]["content"][0]["text"] == "deleted /scratch/cache"
        assert deleted == ["/scratch/cache"]
        assert call_event["action"] == "approved"
        # Approving the first call to a new tool pins it.
        assert state is not None and state.status is ToolStatus.PINNED
    else:
        assert response["error"]["code"] == -32002
        assert deleted == []
        assert call_event["action"] == "denied"
        assert state is not None and state.status is ToolStatus.PENDING
