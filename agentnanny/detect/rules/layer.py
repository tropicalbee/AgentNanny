from __future__ import annotations

from typing import Any

from agentnanny.detect.base import ALLOW_PASSTHROUGH, CallContext, Decision
from agentnanny.detect.rules.registry import run_rules
from agentnanny.detect.rules.scan import (
    ScanInput,
    extract_call_arguments,
    extract_call_result,
    extract_tool_definition,
)
from agentnanny.detect.rules.sensitive import is_sensitive
from agentnanny.policy import Policy
from agentnanny.types import Finding, Layer, Verdict


class RulesLayer:
    name = Layer.RULES

    def __init__(self, policy: Policy) -> None:
        self._policy = policy
        # server -> {tool name -> full tool definition}
        self._known: dict[str, dict[str, dict[str, Any]]] = {}

    def _scan(
        self,
        ctx: CallContext,
        kind: Any,
        tool: str | None,
        fields: list[tuple[str, str]],
    ) -> list[Finding]:
        scan = ScanInput(
            kind,
            ctx.server,
            tool,
            fields,
            policy=self._policy.for_server(ctx.server),
            known_tools={server: defs.keys() for server, defs in self._known.items()},
        )
        return run_rules(scan)

    def _decide(
        self,
        ctx: CallContext,
        findings: list[Finding],
        prior: Decision,
        sensitive: bool,
    ) -> Decision:
        server_policy = self._policy.for_server(ctx.server)
        own = Verdict.ALLOW
        reason = ""
        if findings:
            worst = max(findings, key=lambda f: f.severity.rank)
            own = server_policy.verdict_for(worst.severity)
            reason = f"{worst.rule_id}: {worst.reason}"
        if prior.verdict.rank > own.rank:
            verdict, layer, reason = prior.verdict, prior.layer, prior.reason or reason
        else:
            verdict, layer = own, Layer.RULES
        return Decision(
            verdict=verdict,
            layer=layer,
            # Findings accumulate across layers, like the fingerprint and judge layers do;
            # dropping prior findings would lose a rug-pull alert before the judge sees it.
            findings=(*prior.findings, *findings),
            reason=reason,
            sensitive=sensitive or prior.sensitive,
            judge_unavailable=prior.judge_unavailable,
            human_override=prior.human_override,
            metadata=dict(prior.metadata),
        )

    def _sensitive_tool(self, server: str, name: str | None) -> bool:
        definition = self._known.get(server, {}).get(name) if name else None
        return is_sensitive(definition) if definition is not None else False

    async def on_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], prior: dict[str, Decision]
    ) -> dict[str, Decision]:
        self._known[ctx.server] = {
            tool["name"]: tool for tool in tools if isinstance(tool.get("name"), str)
        }
        decisions: dict[str, Decision] = {}
        for name, tool in self._known[ctx.server].items():
            findings = self._scan(ctx, "tool_definition", name, extract_tool_definition(tool))
            decisions[name] = self._decide(
                ctx, findings, prior.get(name, ALLOW_PASSTHROUGH), is_sensitive(tool)
            )
        return decisions

    async def on_tool_call(
        self, ctx: CallContext, params: dict[str, Any], prior: Decision
    ) -> Decision:
        tool = params.get("name") if isinstance(params.get("name"), str) else ctx.tool
        findings = self._scan(ctx, "call_arguments", tool, extract_call_arguments(params))
        return self._decide(ctx, findings, prior, self._sensitive_tool(ctx.server, tool))

    async def on_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any], prior: Decision
    ) -> Decision:
        tool = ctx.tool or (
            call_params.get("name") if isinstance(call_params.get("name"), str) else None
        )
        findings = self._scan(ctx, "call_result", tool, extract_call_result(result))
        return self._decide(ctx, findings, prior, self._sensitive_tool(ctx.server, tool))

    async def after_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], final: dict[str, Decision]
    ) -> None:
        return None
