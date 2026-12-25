from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from agentnanny.types import Finding, Layer, Mode, Verdict


@dataclass(frozen=True)
class CallContext:
    server: str
    session_id: str | None
    request_id: str | None
    tool: str | None = None
    event_id: int | None = None


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    layer: Layer
    findings: tuple[Finding, ...] = ()
    reason: str = ""
    sensitive: bool = False
    judge_unavailable: bool = False
    human_override: bool = False
    metadata: Mapping[str, str] = field(default_factory=dict)


ALLOW_PASSTHROUGH = Decision(Verdict.ALLOW, Layer.PASSTHROUGH)


class Inspector(Protocol):
    def mode_for(self, server: str) -> Mode: ...

    async def inspect_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]]
    ) -> dict[str, Decision]: ...

    async def inspect_tool_call(self, ctx: CallContext, params: dict[str, Any]) -> Decision: ...

    async def inspect_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any]
    ) -> Decision: ...


class HoldHandler(Protocol):
    async def request_approval(
        self, ctx: CallContext, kind: Literal["call", "result"], decision: Decision, summary: str
    ) -> bool: ...


class DetectionLayer(Protocol):
    name: Layer

    async def on_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], prior: dict[str, Decision]
    ) -> dict[str, Decision]: ...

    async def on_tool_call(
        self, ctx: CallContext, params: dict[str, Any], prior: Decision
    ) -> Decision: ...

    async def on_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any], prior: Decision
    ) -> Decision: ...

    async def after_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], final: dict[str, Decision]
    ) -> None: ...


class PassThroughInspector:
    def mode_for(self, server: str) -> Mode:
        return Mode.OFF

    async def inspect_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]]
    ) -> dict[str, Decision]:
        return {tool["name"]: ALLOW_PASSTHROUGH for tool in tools}

    async def inspect_tool_call(self, ctx: CallContext, params: dict[str, Any]) -> Decision:
        return ALLOW_PASSTHROUGH

    async def inspect_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any]
    ) -> Decision:
        return ALLOW_PASSTHROUGH


class DenyingHoldHandler:
    async def request_approval(
        self, ctx: CallContext, kind: Literal["call", "result"], decision: Decision, summary: str
    ) -> bool:
        return False
