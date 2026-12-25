from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import DenyingHoldHandler, HoldHandler, Inspector, PassThroughInspector
from agentnanny.proxy.relay import Relay


def _origin(value: str) -> tuple[str, str, int | None] | None:
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            return None
        return (
            parsed.scheme.lower(),
            parsed.hostname.lower(),
            parsed.port or (443 if parsed.scheme == "https" else 80),
        )
    except ValueError:
        return None


def create_app(
    config: RuntimeConfig,
    store: AuditStore,
    inspector: Inspector | None = None,
    hold_handler: HoldHandler | None = None,
) -> Starlette:
    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False) as client:
            app.state.relay = Relay(
                config,
                store,
                inspector or PassThroughInspector(),
                hold_handler or DenyingHoldHandler(),
                client,
            )
            yield

    allowed = {_origin(value) for value in config.allowed_origins} - {None}

    async def relay(request: Request) -> Response:
        origins = request.headers.getlist("origin")
        if origins and (len(origins) != 1 or _origin(origins[0]) not in allowed):
            return JSONResponse({"error": "Origin not allowed"}, status_code=403)
        return await request.app.state.relay.handle(request)

    async def health(request: Request) -> Response:
        return JSONResponse({"ok": True})

    return Starlette(
        routes=[
            Route("/healthz", health),
            Route("/s/{server}/mcp", relay, methods=["POST", "GET", "DELETE"]),
        ],
        lifespan=lifespan,
    )
