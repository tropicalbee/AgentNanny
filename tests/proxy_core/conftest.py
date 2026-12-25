from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send

from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import HoldHandler, Inspector
from agentnanny.proxy.app import create_app


@pytest.fixture
def workspace_tmp() -> Path:
    path = Path(__file__).resolve().parents[2] / ".scratch/tests/proxy_core" / uuid4().hex
    path.mkdir(parents=True)
    return path


@pytest.fixture
def dead_upstream() -> Iterator[str]:
    # Not port 0: HTTP clients turn it into port 80. Bound without listen() refuses connections.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        yield f"http://127.0.0.1:{reserved.getsockname()[1]}/mcp"


@contextmanager
def running_server(app: ASGIApp) -> Iterator[str]:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        server = uvicorn.Server(
            uvicorn.Config(app, log_config=None, access_log=False, log_level="critical")
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("Local test server could not start")
                time.sleep(0.01)
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(10)
            if thread.is_alive():
                server.force_exit = True
                thread.join(2)
            assert not thread.is_alive(), "Local test server did not stop"


@pytest.fixture
def serve_app() -> Iterator[Callable[[ASGIApp], str]]:
    with ExitStack() as stack:
        yield lambda app: stack.enter_context(running_server(app))


@pytest.fixture(params=[True, False], ids=["json", "sse"])
def upstream(
    request: pytest.FixtureRequest, serve_app: Callable[[ASGIApp], str]
) -> SimpleNamespace:
    mcp = MCPServer("proxy-test", version="1.0", log_level="CRITICAL")
    calls: list[str] = []
    headers: list[dict[str, str]] = []

    @mcp.tool()
    def echo(text: str) -> str:
        """Return the given text."""
        calls.append(text)
        return text

    @mcp.tool()
    def add(a: int, b: int) -> int:
        """Add two integers."""
        return a + b

    app = mcp.streamable_http_app(
        json_response=request.param,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*", "localhost:*"],
            allowed_origins=["http://127.0.0.1:*", "http://localhost:*"],
        ),
    )

    class CaptureHeaders:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] == "http":
                headers.append({key.decode(): value.decode() for key, value in scope["headers"]})
            await app(scope, receive, send)

    return SimpleNamespace(
        url=serve_app(CaptureHeaders()) + "/mcp", calls=calls, headers=headers, json=request.param
    )


@pytest.fixture
def proxy_factory(
    workspace_tmp: Path,
) -> Iterator[Callable[..., SimpleNamespace]]:
    stack = ExitStack()

    def factory(
        upstream_url: str,
        inspector: Inspector | None = None,
        hold_handler: HoldHandler | None = None,
        **overrides: Any,
    ) -> SimpleNamespace:
        config = RuntimeConfig.model_validate(
            {
                "db_path": workspace_tmp / f"{uuid4().hex}.db",
                "servers": {"test": {"url": upstream_url}},
                **overrides,
            }
        )
        store = AuditStore(config.db_path)
        stack.callback(store.close)
        app = create_app(config, store, inspector, hold_handler)
        base_url = stack.enter_context(running_server(app))
        return SimpleNamespace(
            url=base_url + "/s/test/mcp", base_url=base_url, store=store, app=app, config=config
        )

    with stack:
        yield factory
