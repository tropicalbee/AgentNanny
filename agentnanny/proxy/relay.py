from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Mapping
from dataclasses import replace
from typing import Any, Literal, TypeVar

import anyio
import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from agentnanny.audit.redact import redact_text
from agentnanny.audit.store import AuditStore, EventRecord
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import ALLOW_PASSTHROUGH, CallContext, Decision, HoldHandler, Inspector
from agentnanny.proxy.jsonrpc import request_id, rpc_error
from agentnanny.proxy.pending import PendingRequests
from agentnanny.proxy.sse import parse_sse
from agentnanny.types import Direction, Layer, Mode, Verdict

_T = TypeVar("_T")
logger = logging.getLogger(__name__)
MAX_MESSAGE_BYTES = 10 * 1024 * 1024
APPROVAL_GRACE_S = 5.0
_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


def relay_headers(headers: Mapping[str, str]) -> dict[str, str]:
    connection = {part.strip().lower() for part in headers.get("connection", "").split(",")}
    return {
        key.lower(): value
        for key, value in headers.items()
        if key.lower() not in _HOP_HEADERS | connection and not key.lower().startswith("proxy-")
    }


class Relay:
    def __init__(
        self,
        config: RuntimeConfig,
        store: AuditStore,
        inspector: Inspector,
        hold_handler: HoldHandler,
        client: httpx.AsyncClient,
    ) -> None:
        self.config = config
        self.store = store
        self.inspector = inspector
        self.hold_handler = hold_handler
        self.client = client
        self.pending = PendingRequests()

    async def _inspect(
        self, ctx: CallContext, point: str, awaitable: Awaitable[_T], fallback: _T
    ) -> _T:
        try:
            async with asyncio.timeout(self.config.inspect_timeout_s):
                return await awaitable
        except Exception as exc:
            # Exception strings may contain payloads or credentials. A fixed reason
            # also makes a failed check distinguishable from an inspector verdict.
            logger.warning(
                "server=%s point=%s exception=%s",
                redact_text(ctx.server),
                point,
                type(exc).__name__,
            )
            return fallback

    @staticmethod
    def _failsafe(verdict: Verdict) -> Decision:
        return Decision(verdict, Layer.FAILSAFE, reason="Inspector failed or timed out")

    @staticmethod
    async def _wait_for_disconnect(request: Request) -> None:
        while not await request.is_disconnected():  # noqa: ASYNC110 - Poll the ASGI connection state.
            await asyncio.sleep(0.05)

    async def _approval(
        self,
        ctx: CallContext,
        kind: Literal["call", "result"],
        decision: Decision,
        request: Request,
    ) -> tuple[bool, bool]:
        started = time.perf_counter()
        approval = asyncio.create_task(
            self.hold_handler.request_approval(
                ctx, kind, decision, redact_text(f"{kind}: {ctx.tool or 'unknown tool'}")
            )
        )
        disconnected = asyncio.create_task(self._wait_for_disconnect(request))
        try:
            async with asyncio.timeout(self.config.approval_timeout_s + APPROVAL_GRACE_S):
                done, _ = await asyncio.wait(
                    (approval, disconnected), return_when=asyncio.FIRST_COMPLETED
                )
                if disconnected in done or await request.is_disconnected():
                    raise asyncio.CancelledError
                approved = await approval
            return bool(approved), False
        except asyncio.CancelledError:
            approval.cancel()
            if ctx.event_id is not None:
                # Streaming responses can cancel this task through an AnyIO scope.
                # Finish the audit update and queue cancellation before unwinding.
                with anyio.CancelScope(shield=True):
                    await asyncio.shield(
                        self.store.update_decision(
                            ctx.event_id,
                            verdict=decision.verdict,
                            layer=decision.layer,
                            reason=decision.reason,
                            action="cancelled",
                            latency_ms=(time.perf_counter() - started) * 1000,
                            judge_unavailable=decision.judge_unavailable,
                            findings=decision.findings,
                        )
                    )
            raise
        except TimeoutError as exc:
            logger.warning(
                "server=%s point=approval/%s exception=%s",
                redact_text(ctx.server),
                kind,
                type(exc).__name__,
            )
            return False, True
        except Exception as exc:
            logger.warning(
                "server=%s point=approval/%s exception=%s",
                redact_text(ctx.server),
                kind,
                type(exc).__name__,
            )
            return False, False
        finally:
            for task in (approval, disconnected):
                if not task.done() and not task.cancelling():
                    task.cancel()
            with anyio.CancelScope(shield=True):
                await asyncio.shield(asyncio.gather(approval, disconnected, return_exceptions=True))

    async def _record(
        self,
        ctx: CallContext,
        direction: Direction,
        method: str | None,
        payload: Any,
        mode: Mode,
        decision: Decision = ALLOW_PASSTHROUGH,
        action: str = "forwarded",
        latency_ms: float | None = None,
    ) -> int:
        return await self.store.record_event(
            EventRecord(
                server=ctx.server,
                session_id=ctx.session_id,
                jsonrpc_id=ctx.request_id,
                tool=ctx.tool,
                direction=direction,
                method=method,
                payload=payload,
                mode=mode,
                verdict=decision.verdict,
                layer=decision.layer,
                reason=decision.reason,
                action=action,
                latency_ms=latency_ms,
                judge_unavailable=decision.judge_unavailable,
            ),
            decision.findings,
        )

    async def _request_message(
        self,
        server: str,
        session: str | None,
        message: dict[str, Any],
        mode: Mode,
        request: Request,
    ) -> dict[str, Any] | None:
        method = message.get("method")
        params = message.get("params", {})
        params = params if isinstance(params, dict) else {}
        ctx = CallContext(server, session, request_id(message), params.get("name"))
        decision = ALLOW_PASSTHROUGH
        action = "forwarded"
        error = None
        inspected = method == "tools/call" and mode != Mode.OFF
        if inspected:
            ctx = replace(
                ctx,
                event_id=await self._record(
                    ctx,
                    Direction.CLIENT_TO_SERVER,
                    method,
                    message,
                    mode,
                    action="inspecting",
                ),
            )
        started = time.perf_counter()
        if inspected:
            decision = await self._inspect(
                ctx,
                "tools/call",
                self.inspector.inspect_tool_call(ctx, params),
                self._failsafe(Verdict.HOLD),
            )
        if mode == Mode.ENFORCE:
            if decision.verdict == Verdict.BLOCK:
                action = "blocked"
                error = rpc_error(
                    message.get("id"),
                    -32001,
                    "Blocked by AgentNanny: " + redact_text(decision.reason),
                )
            elif decision.verdict == Verdict.HOLD:
                approved, expired = await self._approval(ctx, "call", decision, request)
                action = "approved" if approved else "expired" if expired else "denied"
                if not approved:
                    error = rpc_error(
                        message.get("id"),
                        -32002,
                        "Denied by AgentNanny: " + redact_text(decision.reason),
                    )
        latency = (time.perf_counter() - started) * 1000 if inspected else None
        if ctx.event_id is not None:
            event_id = ctx.event_id
            await self.store.update_decision(
                event_id,
                verdict=decision.verdict,
                layer=decision.layer,
                reason=decision.reason,
                action=action,
                latency_ms=latency,
                judge_unavailable=decision.judge_unavailable,
                findings=decision.findings,
            )
        else:
            event_id = await self._record(
                ctx, Direction.CLIENT_TO_SERVER, method, message, mode, decision, action, latency
            )
        if error is not None and "id" in message:
            await self._record(
                ctx, Direction.SERVER_TO_CLIENT, method, error, mode, decision, action, latency
            )
        if error is None and isinstance(method, str) and "id" in message:
            self.pending.add(
                server, session, str(message["id"]), method, params, event_id, message["id"]
            )
        return error

    async def _response_message(
        self,
        server: str,
        session: str | None,
        message: dict[str, Any],
        mode: Mode,
        request: Request,
    ) -> dict[str, Any] | None:
        identifier = request_id(message)
        if "method" in message and ("result" in message or "error" in message):
            await self._record(
                CallContext(server, session, identifier),
                Direction.SERVER_TO_CLIENT,
                None,
                message,
                mode,
                Decision(Verdict.BLOCK, Layer.FAILSAFE, reason="Invalid upstream message"),
                action="blocked",
            )
            return None
        # Server-initiated requests can reuse client request ids; only responses
        # are allowed to consume the client-to-server pending entry.
        pending = (
            self.pending.pop(server, session, identifier)
            if identifier is not None and "method" not in message
            else None
        )
        method = pending.method if pending else message.get("method")
        params = pending.params if pending else {}
        ctx = CallContext(server, session, identifier, params.get("name"))
        decision = ALLOW_PASSTHROUGH
        action = "forwarded"
        output = message
        result = message.get("result")
        unmatched = pending is None and "method" not in message
        if unmatched and mode != Mode.OFF and isinstance(result, dict):
            if isinstance(result.get("tools"), list):
                method = "tools/list"
            elif (
                isinstance(result.get("content"), list)
                or "structuredContent" in result
                or "inputRequests" in result
            ):
                method = "tools/call"
        inspected = (
            mode != Mode.OFF and isinstance(result, dict) and method in ("tools/list", "tools/call")
        )
        if inspected:
            ctx = replace(
                ctx,
                event_id=await self._record(
                    ctx,
                    Direction.SERVER_TO_CLIENT,
                    method,
                    message,
                    mode,
                    action="inspecting",
                ),
            )
        started = time.perf_counter()
        if inspected and method == "tools/list":
            tools = result.get("tools", [])
            if not isinstance(tools, list) or any(
                not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
                for tool in tools
            ):
                tools = []
            fallback = {tool["name"]: self._failsafe(Verdict.FLAG) for tool in tools}
            decisions = await self._inspect(
                ctx, "tools/list", self.inspector.inspect_tools_list(ctx, tools), fallback
            )
            if decisions is fallback:
                decision = self._failsafe(Verdict.FLAG)
            values = [decisions.get(tool["name"], ALLOW_PASSTHROUGH) for tool in tools]
            if values:
                strictest = max(values, key=lambda value: value.verdict.rank)
                decision = replace(
                    strictest,
                    findings=tuple(finding for value in values for finding in value.findings),
                    judge_unavailable=any(value.judge_unavailable for value in values),
                )
            if mode == Mode.ENFORCE:
                kept = [
                    tool
                    for tool, value in zip(tools, values, strict=True)
                    if value.verdict not in (Verdict.HOLD, Verdict.BLOCK)
                ]
                if len(kept) != len(tools):
                    output = {**message, "result": {**result, "tools": kept}}
                    action = "hidden"
        elif inspected and method == "tools/call":
            decision = await self._inspect(
                ctx,
                "tools/call result",
                self.inspector.inspect_tool_result(ctx, params, result),
                self._failsafe(Verdict.HOLD),
            )
            blocked = mode == Mode.ENFORCE and decision.verdict == Verdict.BLOCK
            if mode == Mode.ENFORCE and decision.verdict == Verdict.HOLD:
                approved, _ = await self._approval(ctx, "result", decision, request)
                blocked = not approved
                action = "approved" if approved else "rewritten"
            if blocked:
                output = {
                    **message,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    "AgentNanny blocked this tool result: "
                                    + redact_text(decision.reason)
                                ),
                            }
                        ],
                        "isError": True,
                    },
                }
                # Protocol 2026-07-28 requires resultType; never copy it (could be input_required).
                if "resultType" in result:
                    output["result"]["resultType"] = "complete"
                action = "rewritten"
        latency = (time.perf_counter() - started) * 1000 if inspected else None
        if ctx.event_id is not None:
            reason = decision.reason
            if unmatched:
                reason = "Unmatched upstream response" + (": " + reason if reason else "")
            await self.store.update_decision(
                ctx.event_id,
                verdict=decision.verdict,
                layer=decision.layer,
                reason=reason,
                action=action,
                latency_ms=latency,
                judge_unavailable=decision.judge_unavailable,
                findings=decision.findings,
            )
        else:
            await self._record(
                ctx, Direction.SERVER_TO_CLIENT, method, message, mode, decision, action, latency
            )
        return output

    async def _response_payload(
        self, server: str, session: str | None, payload: Any, mode: Mode, request: Request
    ) -> Any:
        if isinstance(payload, list):
            output = []
            for item in payload:
                processed = await self._response_payload(server, session, item, mode, request)
                if processed is not None:
                    output.append(processed)
            return output
        if isinstance(payload, dict):
            return await self._response_message(server, session, payload, mode, request)
        await self._record(
            CallContext(server, session, None), Direction.SERVER_TO_CLIENT, None, payload, mode
        )
        return payload

    async def _failure(
        self,
        server: str,
        session: str | None,
        payload: Any,
        mode: Mode,
        reason: str = "Upstream unavailable",
    ) -> Any:
        messages = payload if isinstance(payload, list) else [payload]
        errors = []
        pending_requests = {}
        if payload is None:
            for pending in self.pending.pop_session(server, session):
                errors.append(rpc_error(pending.wire_id, -32603, reason))
                pending_requests[str(pending.wire_id)] = pending
        for message in messages:
            if isinstance(message, dict) and "id" in message:
                errors.append(rpc_error(message["id"], -32603, reason))
        if not errors:
            errors = [rpc_error(None, -32603, reason)]
        result = errors if isinstance(payload, list) or len(errors) > 1 else errors[0]
        for error in errors:
            identifier = request_id(error)
            pending = pending_requests.get(identifier) or (
                self.pending.pop(server, session, identifier) if identifier is not None else None
            )
            await self._record(
                CallContext(
                    server, session, identifier, pending.params.get("name") if pending else None
                ),
                Direction.SERVER_TO_CLIENT,
                pending.method if pending else None,
                error,
                mode,
                Decision(Verdict.FLAG, Layer.FAILSAFE, reason=reason),
                action="upstream_error",
            )
        return result

    async def handle(self, request: Request) -> Response:
        server = request.path_params["server"]
        if server not in self.config.servers:
            return JSONResponse({"error": "Unknown server"}, status_code=404)
        mode = self.inspector.mode_for(server)
        session = request.headers.get("mcp-session-id")
        payload: Any = None
        body_buffer = bytearray()
        async for chunk in request.stream():
            if len(body_buffer) + len(chunk) > MAX_MESSAGE_BYTES:
                error = rpc_error(None, -32600, "Client message too large")
                await self._record(
                    CallContext(server, session, None),
                    Direction.CLIENT_TO_SERVER,
                    None,
                    error,
                    mode,
                    Decision(Verdict.BLOCK, Layer.FAILSAFE, reason="Client message too large"),
                    action="blocked",
                )
                return JSONResponse(error, status_code=413)
            body_buffer.extend(chunk)
        body = bytes(body_buffer)
        if request.method == "POST":
            try:
                payload = json.loads(body)
            except (ValueError, UnicodeDecodeError):
                await self._record(
                    CallContext(server, session, None),
                    Direction.CLIENT_TO_SERVER,
                    None,
                    body.decode("utf-8", errors="replace"),
                    mode,
                    action="blocked",
                )
                return JSONResponse(rpc_error(None, -32700, "Parse error"), status_code=400)
            messages = payload if isinstance(payload, list) else [payload]
            if not messages or any(not isinstance(item, dict) for item in messages):
                await self._record(
                    CallContext(server, session, None),
                    Direction.CLIENT_TO_SERVER,
                    None,
                    payload,
                    mode,
                    action="blocked",
                )
                return JSONResponse(rpc_error(None, -32600, "Invalid request"), status_code=400)
            if (
                isinstance(payload, list)
                and mode == Mode.ENFORCE
                and any(item.get("method") == "tools/call" for item in messages)
            ):
                errors = []
                for item in messages:
                    await self._record(
                        CallContext(server, session, request_id(item)),
                        Direction.CLIENT_TO_SERVER,
                        item.get("method"),
                        item,
                        mode,
                        Decision(
                            Verdict.BLOCK,
                            Layer.POLICY,
                            reason="batched tool calls are not supported",
                        ),
                        action="blocked",
                    )
                    if "id" in item:
                        error = rpc_error(
                            item["id"], -32001, "batched tool calls are not supported"
                        )
                        errors.append(error)
                        await self._record(
                            CallContext(server, session, request_id(item)),
                            Direction.SERVER_TO_CLIENT,
                            item.get("method"),
                            error,
                            mode,
                            Decision(
                                Verdict.BLOCK,
                                Layer.POLICY,
                                reason="batched tool calls are not supported",
                            ),
                            action="blocked",
                        )
                return JSONResponse(errors) if errors else Response(status_code=202)
            for item in messages:
                error = await self._request_message(server, session, item, mode, request)
                if error is not None:
                    return JSONResponse(error) if "id" in item else Response(status_code=202)
        headers = relay_headers(request.headers)
        headers.update(
            {key.lower(): value for key, value in self.config.servers[server].headers.items()}
        )
        headers = relay_headers(headers)
        upstream_request = self.client.build_request(
            request.method,
            str(self.config.servers[server].url),
            headers=headers,
            content=body,
            timeout=httpx.Timeout(self.config.upstream_timeout_s),
        )
        try:
            upstream = await self.client.send(upstream_request, stream=True)
        except httpx.HTTPError:
            return JSONResponse(
                await self._failure(server, session, payload, mode), status_code=502
            )
        response_headers = relay_headers(upstream.headers)
        # httpx decodes content encodings before we parse JSON or SSE.
        response_headers.pop("content-encoding", None)
        response_session = upstream.headers.get("mcp-session-id", session)
        messages = payload if isinstance(payload, list) else [payload]
        self.pending.bind_session(
            server,
            session,
            response_session,
            [
                str(item["id"])
                for item in messages
                if isinstance(item, dict) and "method" in item and "id" in item
            ],
        )
        if (
            upstream.headers.get("content-type", "").split(";")[0].strip().lower()
            == "text/event-stream"
        ):
            upstream_request.extensions["timeout"]["read"] = None

            async def events() -> AsyncIterator[bytes]:
                try:
                    async for event in parse_sse(
                        upstream.aiter_bytes(), max_message_bytes=MAX_MESSAGE_BYTES
                    ):
                        data = event.data
                        if data is None:
                            yield event.encode()
                            continue
                        try:
                            message = json.loads(data)
                        except ValueError:
                            await self._record(
                                CallContext(server, response_session, None),
                                Direction.SERVER_TO_CLIENT,
                                None,
                                data,
                                mode,
                            )
                            yield event.encode()
                            continue
                        output = await self._response_payload(
                            server, response_session, message, mode, request
                        )
                        if output is None:
                            continue
                        yield (
                            event.encode(
                                json.dumps(output, ensure_ascii=False, separators=(",", ":"))
                            )
                            if output != message
                            else event.encode()
                        )
                except (httpx.HTTPError, OverflowError) as exc:
                    error = await self._failure(
                        server,
                        response_session,
                        payload,
                        mode,
                        "Upstream message too large"
                        if isinstance(exc, OverflowError)
                        else "Upstream unavailable",
                    )
                    for item in error if isinstance(error, list) else [error]:
                        yield ("event: message\ndata: " + json.dumps(item) + "\n\n").encode()
                finally:
                    await upstream.aclose()

            return StreamingResponse(
                events(), status_code=upstream.status_code, headers=response_headers
            )
        try:
            async with asyncio.timeout(self.config.upstream_timeout_s):
                response_buffer = bytearray()
                async for chunk in upstream.aiter_bytes():
                    if len(response_buffer) + len(chunk) > MAX_MESSAGE_BYTES:
                        raise OverflowError
                    response_buffer.extend(chunk)
                response_body = bytes(response_buffer)
        except (httpx.HTTPError, TimeoutError, OverflowError) as exc:
            return JSONResponse(
                await self._failure(
                    server,
                    response_session,
                    payload,
                    mode,
                    "Upstream message too large"
                    if isinstance(exc, OverflowError)
                    else "Upstream unavailable",
                ),
                status_code=502,
            )
        finally:
            await upstream.aclose()
        if response_body:
            try:
                data = json.loads(response_body)
            except (ValueError, UnicodeDecodeError):
                await self._record(
                    CallContext(server, response_session, None),
                    Direction.SERVER_TO_CLIENT,
                    None,
                    response_body.decode("utf-8", errors="replace"),
                    mode,
                )
            else:
                output = await self._response_payload(server, response_session, data, mode, request)
                if output is None:
                    output = rpc_error(data.get("id"), -32603, "Invalid upstream message")
                if output != data:
                    response_body = json.dumps(
                        output, ensure_ascii=False, separators=(",", ":")
                    ).encode()
        return Response(response_body, status_code=upstream.status_code, headers=response_headers)
