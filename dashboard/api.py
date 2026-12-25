"""Local, same-origin API and static dashboard."""

from __future__ import annotations

import secrets
import sqlite3
from asyncio import Lock
from collections.abc import Awaitable, Callable
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from yaml import YAMLError

from agentnanny.policy import load_policy
from agentnanny.tryout import (
    PLACEMENTS,
    Placement,
    TryInputError,
    load_try_config,
    recent_tries,
    try_database_path,
    try_payload,
)
from dashboard import actions, queries

_DIST = Path(__file__).resolve().parent / "web" / "dist"
_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
    "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
_WINDOWS = ("1h", "24h", "7d")


def _error(message: str, status: int) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _database(request: Request) -> sqlite3.Connection:
    path: Path = request.app.state.db_path
    # A first visit before the proxy starts should not create a database.
    conn = (
        sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        if path.is_file()
        else sqlite3.connect(":memory:")
    )
    conn.row_factory = sqlite3.Row
    return conn


def _summary(request: Request) -> Response:
    window = request.query_params.get("window", "1h")
    if window not in _WINDOWS:
        return _error("Unknown time window.", 400)
    with closing(_database(request)) as conn:
        return JSONResponse(queries.summary(conn, window))


def _events(request: Request) -> Response:
    params = request.query_params
    evidence_window = params.get("evidence")
    window = evidence_window if evidence_window is not None else params.get("window")
    if window is not None and window not in _WINDOWS:
        return _error("Unknown time window.", 400)
    try:
        limit, offset = int(params.get("limit", "100")), int(params.get("offset", "0"))
        if not (1 <= limit <= 500 and 0 <= offset < 2**63):
            raise ValueError
    except ValueError:
        return _error("Invalid event limit or offset.", 400)
    with closing(_database(request)) as conn:
        rows = queries.dashboard_events(
            conn,
            limit=limit + 1,
            offset=offset,
            server=params.get("server"),
            verdict=params.get("verdict"),
            layer=params.get("layer"),
            window=window,
            evidence=evidence_window is not None,
        )
        return JSONResponse(
            {
                "events": rows[:limit],
                "more": len(rows) > limit,
                "filters": queries.filter_options(conn),
            }
        )


def _event(request: Request) -> Response:
    event_id = request.path_params["id"]
    if not 0 < event_id < 2**63:
        return _error("Event not found.", 404)
    with closing(_database(request)) as conn:
        event = queries.get_event(conn, event_id)
        if event is None:
            return _error("Event not found.", 404)
        event["findings"] = queries.event_findings(conn, event_id)
        event["judge_reason"] = next(
            (finding["reason"] for finding in event["findings"] if finding["layer"] == "judge"),
            event["reason"]
            if event["layer"] == "judge" and not event["judge_unavailable"]
            else None,
        )
        event["approvals"] = queries.event_approvals(conn, event_id)
        return JSONResponse(event)


def _approvals(request: Request) -> Response:
    with closing(_database(request)) as conn:
        return JSONResponse(
            {"pending": queries.pending_approvals(conn), "decided": queries.decided_approvals(conn)}
        )


def _tools(request: Request) -> Response:
    with closing(_database(request)) as conn:
        tools = queries.tool_inventory(conn)
        for tool in tools:
            if tool["status"] == "changed":
                tool["pinned_definition"] = queries.pinned_definition(
                    conn, tool["server"], tool["tool"]
                )
        return JSONResponse({"tools": tools})


async def _body(request: Request) -> dict[str, Any]:
    try:
        value = await request.json()
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


async def _decide(request: Request) -> Response:
    body = await _body(request)
    approve = body.get("approve")
    if type(approve) is not bool:
        return _error("Approve must be a boolean.", 400)
    path = request.app.state.db_path
    if path.is_file() and await run_in_threadpool(
        actions.decide_approval, path, request.path_params["id"], approve
    ):
        return JSONResponse({"ok": True})
    return _error("Approval is no longer pending.", 409)


async def _reallow(request: Request) -> Response:
    body = await _body(request)
    server, tool, version = (body.get(key) for key in ("server", "tool", "hash"))
    if not all(isinstance(value, str) and value for value in (server, tool, version)):
        return _error("Server, tool, and hash are required.", 400)
    path = request.app.state.db_path
    if path.is_file() and await run_in_threadpool(
        actions.reallow_tool, path, server, tool, version
    ):
        return JSONResponse({"ok": True})
    return _error("Tool version is no longer current.", 409)


def _recent_tries(request: Request) -> Response:
    try:
        rows = recent_tries(request.app.state.db_path)
    except ValueError:
        return _error("Tryout requires a separate database.", 503)
    return JSONResponse({"tries": [asdict(row) for row in rows]})


async def _try(request: Request) -> Response:
    body = await _body(request)
    text, placement = body.get("text"), body.get("placement")
    if not isinstance(text, str) or placement not in PLACEMENTS:
        return _error("Text and a valid placement are required.", 400)

    lock = request.app.state.try_lock
    if lock.locked():
        return _error("An inspection is already running.", 409)
    async with lock:
        try:
            config = await run_in_threadpool(load_try_config, request.app.state.config_path)
            policy = await run_in_threadpool(load_policy, config.policy_path)
            try_database_path(request.app.state.db_path, configured_audit=config.db_path)
            config = config.model_copy(update={"db_path": request.app.state.db_path})
            selected: Placement = placement
            result = await try_payload(text, selected, config, policy)
        except TryInputError as exc:
            return _error(str(exc), 400)
        except (OSError, ValueError, YAMLError):
            return _error("Tryout configuration is unavailable or invalid.", 503)
    return JSONResponse(asdict(result))


def create_app(
    db_path: str | Path,
    port: int = 8601,
    dist: Path = _DIST,
    *,
    config_path: str | Path = "agentnanny.yaml",
) -> Starlette:
    token = secrets.token_urlsafe(32)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    def index(request: Request) -> Response:
        path = request.path_params["path"]
        if path == "api" or path.startswith("api/"):
            return _error("API route not found.", 404)
        if path == "assets" or path.startswith("assets/"):
            return _error("Asset not found.", 404)
        try:
            html = (dist / "index.html").read_text(encoding="utf-8")
        except FileNotFoundError:
            return _error("Dashboard build is missing. Run npm run build in dashboard/web.", 503)
        meta = f'<meta name="agentnanny-token" content="{token}">'
        return HTMLResponse(html.replace("</head>", f"{meta}\n</head>", 1))

    async def database_error(_request: Request, _exc: Exception) -> Response:
        return _error("Dashboard database is unavailable.", 503)

    async def unexpected_error(_request: Request, _exc: Exception) -> Response:
        response = _error("Dashboard request failed.", 500)
        response.headers.update(_HEADERS)
        return response

    routes: list[Route | Mount] = [
        Route("/api/summary", _summary),
        Route("/api/events", _events),
        Route("/api/events/{id:int}", _event),
        Route("/api/approvals", _approvals),
        Route("/api/approvals/{id}", _decide, methods=["POST"]),
        Route("/api/tools", _tools),
        Route("/api/tools/reallow", _reallow, methods=["POST"]),
        Route("/api/try", _recent_tries),
        Route("/api/try", _try, methods=["POST"]),
    ]
    if (dist / "assets").is_dir():
        routes.append(Mount("/assets", StaticFiles(directory=dist / "assets")))
    routes.append(Route("/{path:path}", index))
    app = Starlette(
        routes=routes, exception_handlers={sqlite3.Error: database_error, 500: unexpected_error}
    )
    app.state.db_path = Path(db_path).resolve()
    app.state.config_path = Path(config_path).resolve()
    app.state.try_lock = Lock()

    async def secure(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        host = request.headers.getlist("host")
        if len(host) != 1 or host[0] not in hosts:
            response = _error("Invalid Host.", 400)
        elif request.method == "POST" and request.headers.getlist("origin") != [
            f"http://{host[0]}"
        ]:
            response = _error("Invalid Origin.", 403)
        elif request.method == "POST" and (
            request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            response = _error("Content-Type must be application/json.", 415)
        elif request.method == "POST" and (
            len(received := request.headers.getlist("x-agentnanny-token")) != 1
            or not secrets.compare_digest(received[0].encode(), token.encode())
        ):
            response = _error("Invalid dashboard token.", 403)
        else:
            response = await call_next(request)
        response.headers.update(_HEADERS)
        return response

    app.add_middleware(BaseHTTPMiddleware, dispatch=secure)
    return app
