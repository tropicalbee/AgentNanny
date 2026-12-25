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
from starlette.types import ASGIApp

from agentnanny.approval import ApprovalQueue, QueueHoldHandler
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import Inspector
from agentnanny.detect.fingerprint import FingerprintStore
from agentnanny.proxy.app import create_app


@pytest.fixture
def workspace_tmp() -> Path:
    path = Path(__file__).resolve().parents[2] / ".scratch/tests/approval" / uuid4().hex
    path.mkdir(parents=True)
    return path


@pytest.fixture
def queue(workspace_tmp: Path) -> ApprovalQueue:
    return ApprovalQueue(workspace_tmp / "approvals.db")


@contextmanager
def running_server(app: ASGIApp) -> Iterator[str]:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                log_config=None,
                access_log=False,
                log_level="critical",
            )
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("Local approval test server could not start")
                time.sleep(0.01)
            yield f"http://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            server.should_exit = True
            thread.join(10)
            if thread.is_alive():
                server.force_exit = True
                thread.join(2)
            assert not thread.is_alive(), "Local approval test server did not stop"


@pytest.fixture(params=[True, False], ids=["json", "sse"])
def approval_proxy(
    workspace_tmp: Path,
    request: pytest.FixtureRequest,
) -> Iterator[Callable[..., SimpleNamespace]]:
    with ExitStack() as stack:
        calls = []
        mcp = MCPServer("approval-test", log_level="CRITICAL")

        @mcp.tool()
        def echo(text: str) -> str:
            """Return the given text."""
            calls.append(text)
            return text

        upstream = stack.enter_context(
            running_server(
                mcp.streamable_http_app(
                    json_response=request.param,
                    transport_security=TransportSecuritySettings(
                        enable_dns_rebinding_protection=True,
                        allowed_hosts=["127.0.0.1:*", "localhost:*"],
                        allowed_origins=["http://127.0.0.1:*", "http://localhost:*"],
                    ),
                )
            )
        )

        def factory(
            inspector: Inspector, timeout_s: float = 5, **overrides: Any
        ) -> SimpleNamespace:
            path = workspace_tmp / f"{uuid4().hex}.db"
            config = RuntimeConfig.model_validate(
                {
                    "db_path": path,
                    "servers": {"test": {"url": upstream + "/mcp"}},
                    "approval_timeout_s": timeout_s + 2,
                    **overrides,
                }
            )
            store = AuditStore(path)
            stack.callback(store.close)
            queue = ApprovalQueue(path)
            handler = QueueHoldHandler(queue, FingerprintStore(path), timeout_s)
            proxy = stack.enter_context(
                running_server(create_app(config, store, inspector, handler))
            )
            config_path = workspace_tmp / f"{uuid4().hex}.yaml"
            config_path.write_text(f"db_path: {path.as_posix()}\n", encoding="utf-8")
            return SimpleNamespace(
                url=proxy + "/s/test/mcp",
                calls=calls,
                queue=queue,
                store=store,
                config_path=config_path,
                db_path=path,
            )

        yield factory
