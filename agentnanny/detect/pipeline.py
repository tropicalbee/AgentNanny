from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from agentnanny.audit.redact import redact_text
from agentnanny.audit.store import AuditStore
from agentnanny.detect.base import (
    ALLOW_PASSTHROUGH,
    CallContext,
    Decision,
    DetectionLayer,
)
from agentnanny.detect.rules import is_sensitive
from agentnanny.policy import Policy
from agentnanny.types import Finding, Layer, Mode, Severity, Verdict

logger = logging.getLogger(__name__)


class Pipeline:
    def __init__(self, policy: Policy, layers: Sequence[DetectionLayer], store: AuditStore) -> None:
        self._policy = policy
        self._layers = tuple(layers)
        self._store = store
        self._sensitive_tools: dict[tuple[str, str], bool] = {}

    def mode_for(self, server: str) -> Mode:
        return self._policy.for_server(server).mode

    @staticmethod
    def _advance(prior: Decision, output: Decision) -> Decision:
        # Findings are already cumulative by contract. Merge the other state
        # independently so a later layer cannot lower a verdict or erase flags.
        winner = output if output.verdict.rank > prior.verdict.rank else prior
        return replace(
            winner,
            findings=output.findings,
            sensitive=prior.sensitive or output.sensitive,
            judge_unavailable=prior.judge_unavailable or output.judge_unavailable,
            human_override=prior.human_override or output.human_override,
            metadata={**output.metadata, **prior.metadata},
        )

    @staticmethod
    def _failsafe(ctx: CallContext, point: str, prior: Decision, exc: Exception) -> Decision:
        logger.warning(
            "server=%s point=%s exception=%s", redact_text(ctx.server), point, type(exc).__name__
        )
        return replace(
            prior,
            verdict=Verdict.HOLD if prior.sensitive else Verdict.FLAG,
            layer=Layer.FAILSAFE,
            reason="Detection layer failed",
        )

    def _minimum(
        self, server: str, tool: str | None, prior: Decision, *, listing: bool = False
    ) -> Decision:
        minimum = (
            self._policy.for_server(server).tool_minimum(tool)
            if tool is not None
            else Verdict.ALLOW
        )
        if listing and minimum != Verdict.BLOCK:
            minimum = Verdict.ALLOW
        if minimum.rank <= prior.verdict.rank:
            # Keep the actual policy minimum in the decision history; copying
            # a prior verdict here would resurrect an excluded override verdict.
            return replace(prior, verdict=minimum, layer=Layer.POLICY, reason="")
        reason = redact_text(f"Policy minimum for tool {tool}: {minimum.value}")
        finding = Finding(
            Layer.POLICY,
            "POLICY-MIN",
            "policy",
            {
                Verdict.FLAG: Severity.MEDIUM,
                Verdict.HOLD: Severity.HIGH,
                Verdict.BLOCK: Severity.CRITICAL,
            }[minimum],
            span=redact_text(tool or ""),
            field="tool",
            reason=reason,
        )
        return replace(
            prior,
            verdict=minimum,
            layer=Layer.POLICY,
            reason=reason,
            findings=(*prior.findings, finding),
        )

    @staticmethod
    def _finalize(history: list[Decision], current: Decision, *, listing: bool = False) -> Decision:
        candidates = history
        override = listing and any(value.human_override for value in history)
        if override:
            # The marker is cumulative. Exclude its first introduction, rather
            # than discarding decisions of later layers that inherited it.
            first = next(index for index, value in enumerate(history) if value.human_override)
            candidates = [value for index, value in enumerate(history) if index != first]
        winner = max(candidates, key=lambda value: value.verdict.rank, default=ALLOW_PASSTHROUGH)
        verdict = (
            min(winner.verdict, Verdict.FLAG, key=lambda value: value.rank)
            if override
            else winner.verdict
        )
        return replace(
            current,
            verdict=verdict,
            layer=winner.layer,
            reason=winner.reason,
        )

    async def inspect_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]]
    ) -> dict[str, Decision]:
        prior = {}
        history: dict[str, list[Decision]] = {}
        for tool in tools:
            name = tool["name"]
            sensitive = is_sensitive(tool)
            self._sensitive_tools[ctx.server, name] = sensitive
            prior[name] = replace(ALLOW_PASSTHROUGH, sensitive=sensitive)
            history[name] = []
        for layer in self._layers:
            try:
                output = await layer.on_tools_list(ctx, tools, prior)
                advanced = {
                    name: self._advance(before, output.get(name, before))
                    for name, before in prior.items()
                }
            except Exception as exc:
                failure = self._failsafe(ctx, "tools/list", ALLOW_PASSTHROUGH, exc)
                output = {
                    name: replace(
                        before,
                        verdict=Verdict.HOLD if before.sensitive else Verdict.FLAG,
                        layer=Layer.FAILSAFE,
                        reason=failure.reason,
                    )
                    for name, before in prior.items()
                }
                advanced = {
                    name: self._advance(before, output[name]) for name, before in prior.items()
                }
            for name in prior:
                history[name].append(output.get(name, prior[name]))
            prior = advanced
        final = {}
        for name, before in prior.items():
            minimum = self._minimum(ctx.server, name, before, listing=True)
            history[name].append(minimum)
            final[name] = self._finalize(history[name], minimum, listing=True)
        for layer in self._layers:
            try:
                await layer.after_tools_list(ctx, tools, final)
            except Exception as exc:
                logger.warning(
                    "server=%s point=after_tools_list exception=%s",
                    redact_text(ctx.server),
                    type(exc).__name__,
                )
        return final

    async def _inspect_single(
        self, ctx: CallContext, params: dict[str, Any], result: dict[str, Any] | None = None
    ) -> Decision:
        name = ctx.tool or params.get("name")
        name = name if isinstance(name, str) else None
        sensitive = self._sensitive_tools.get((ctx.server, name), False) or is_sensitive(
            {"name": name}
        )
        prior = replace(ALLOW_PASSTHROUGH, sensitive=sensitive)
        history = []
        for layer in self._layers:
            try:
                output = (
                    await layer.on_tool_call(ctx, params, prior)
                    if result is None
                    else await layer.on_tool_result(ctx, params, result, prior)
                )
                advanced = self._advance(prior, output)
            except Exception as exc:
                output = self._failsafe(
                    ctx, "tools/call" if result is None else "tools/call result", prior, exc
                )
                advanced = self._advance(prior, output)
            history.append(output)
            prior = advanced
        if result is None:
            minimum = self._minimum(ctx.server, name, prior)
            history.append(minimum)
            prior = minimum
        return self._finalize(history, prior)

    async def inspect_tool_call(self, ctx: CallContext, params: dict[str, Any]) -> Decision:
        return await self._inspect_single(ctx, params)

    async def inspect_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any]
    ) -> Decision:
        return await self._inspect_single(ctx, call_params, result)
