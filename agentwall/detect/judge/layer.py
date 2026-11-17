from __future__ import annotations

import asyncio
import json
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from agentwall.audit.redact import redact_text
from agentwall.detect.base import ALLOW_PASSTHROUGH, CallContext, Decision
from agentwall.detect.fingerprint import tool_hash
from agentwall.detect.judge.adapters import JudgeClient, JudgeUnavailable
from agentwall.detect.judge.cache import JudgeStore, cache_key
from agentwall.detect.judge.prompt import (
    SYSTEM_PROMPT,
    JudgeVerdict,
    build_user_message,
    parse_verdict,
)
from agentwall.detect.judge.settings import JudgeSettings
from agentwall.types import Finding, Layer, Severity, Verdict

_SEVERITY = {
    Verdict.ALLOW: Severity.LOW,
    Verdict.FLAG: Severity.MEDIUM,
    Verdict.HOLD: Severity.HIGH,
    Verdict.BLOCK: Severity.CRITICAL,
}

_POINT_LIST = "tools_list"
_POINT_CALL = "tool_call"
_POINT_RESULT = "tool_result"


def _uncertain(decision: Decision) -> bool:
    return any(finding.uncertain for finding in decision.findings)


def _should_judge(prior: Decision) -> bool:
    return prior.sensitive or _uncertain(prior)


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _combine(prior: Decision, judged: JudgeVerdict) -> Decision:
    reason = redact_text(judged.reason)
    finding = Finding(
        layer=Layer.JUDGE,
        rule_id="judge.invalid" if not judged.valid else f"judge.{judged.category}",
        category=judged.category,
        severity=_SEVERITY[judged.verdict],
        reason=reason,
        confidence=judged.confidence,
    )
    findings = prior.findings if judged.verdict is Verdict.ALLOW else (*prior.findings, finding)
    if judged.verdict.rank > prior.verdict.rank:
        return replace(
            prior, verdict=judged.verdict, layer=Layer.JUDGE, findings=findings, reason=reason
        )
    return replace(prior, findings=findings)


def _unavailable(prior: Decision, why: str) -> Decision:
    if prior.verdict.rank >= Verdict.FLAG.rank:
        return replace(prior, judge_unavailable=True)
    return replace(
        prior,
        verdict=Verdict.FLAG,
        layer=Layer.JUDGE,
        reason=f"judge unavailable: {why}",
        judge_unavailable=True,
    )


class JudgeLayer:
    name = Layer.JUDGE

    def __init__(self, client: JudgeClient, settings: JudgeSettings, db_path: str | Path) -> None:
        if not settings.model:
            raise ValueError("judge.model is required")
        self._client = client
        self._model = settings.model
        self._store = JudgeStore(db_path)
        self._semaphore = asyncio.Semaphore(settings.max_concurrency)

    async def _judge(
        self,
        ctx: CallContext,
        *,
        tool: str | None,
        point: str,
        content: str,
        key_content: str,
        prior: Decision,
    ) -> Decision:
        key = cache_key(self._model, point, key_content)
        started = time.perf_counter()
        try:
            cached = await self._store.get(key)
            if cached is not None:
                await self._store.log_call(
                    server=ctx.server,
                    tool=tool,
                    point=point,
                    model=self._model,
                    input_tokens=0,
                    output_tokens=0,
                    latency_ms=(time.perf_counter() - started) * 1000,
                    cache_hit=True,
                    outcome="ok",
                )
                return _combine(prior, cached)
            user = build_user_message(
                server=ctx.server,
                tool=tool,
                point=point,
                rule_ids=[finding.rule_id for finding in prior.findings],
                content=redact_text(content),
            )
            try:
                async with self._semaphore:
                    raw = await self._client.complete(SYSTEM_PROMPT, user)
            except JudgeUnavailable as exc:
                await self._record(ctx, tool, point, started, "timeout" if exc.timeout else "error")
                return _unavailable(prior, "timeout" if exc.timeout else "api error")
            judged = parse_verdict(raw.text)
            if judged.valid:
                await self._store.put(key, judged)
            await self._record(
                ctx,
                tool,
                point,
                started,
                "ok" if judged.valid else "invalid",
                model=raw.model,
                input_tokens=raw.input_tokens,
                output_tokens=raw.output_tokens,
            )
            return _combine(prior, judged)
        except Exception as exc:  # the layer must never raise into the proxy
            return _unavailable(prior, type(exc).__name__)

    async def _record(
        self,
        ctx: CallContext,
        tool: str | None,
        point: str,
        started: float,
        outcome: str,
        *,
        model: str | None = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
    ) -> None:
        try:
            await self._store.log_call(
                server=ctx.server,
                tool=tool,
                point=point,
                model=model or self._model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                latency_ms=(time.perf_counter() - started) * 1000,
                cache_hit=False,
                outcome=outcome,
            )
        except Exception:
            # A failed cost-log write must not change the verdict.
            return

    async def on_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], prior: dict[str, Decision]
    ) -> dict[str, Decision]:
        async def one(tool: dict[str, Any]) -> tuple[str, Decision]:
            name = tool["name"]
            before = prior.get(name, ALLOW_PASSTHROUGH)
            after = await self._judge(
                ctx,
                tool=name,
                point=_POINT_LIST,
                content=_dump(tool),
                key_content=tool_hash(tool),
                prior=before,
            )
            return name, after

        judged = dict(await asyncio.gather(*(one(tool) for tool in tools)))
        return {**prior, **judged}

    async def on_tool_call(
        self, ctx: CallContext, params: dict[str, Any], prior: Decision
    ) -> Decision:
        if not _should_judge(prior):
            return prior
        content = _dump(params)
        return await self._judge(
            ctx,
            tool=ctx.tool or params.get("name"),
            point=_POINT_CALL,
            content=content,
            key_content=content,
            prior=prior,
        )

    async def on_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any], prior: Decision
    ) -> Decision:
        if not _should_judge(prior):
            return prior
        content = _dump(result)
        return await self._judge(
            ctx,
            tool=ctx.tool or call_params.get("name"),
            point=_POINT_RESULT,
            content=content,
            key_content=content,
            prior=prior,
        )

    async def after_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], final: dict[str, Decision]
    ) -> None:
        return None
