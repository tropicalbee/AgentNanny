from __future__ import annotations

import asyncio
import json
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from agentnanny.audit.redact import redact_text
from agentnanny.detect.base import ALLOW_PASSTHROUGH, CallContext, Decision
from agentnanny.detect.fingerprint import tool_hash
from agentnanny.detect.judge.adapters import JudgeClient
from agentnanny.detect.judge.cache import JudgeStore, cache_key
from agentnanny.detect.judge.prompt import (
    SYSTEM_PROMPT,
    JudgeVerdict,
    build_user_message,
)
from agentnanny.detect.judge.resilience import JudgeResilience
from agentnanny.detect.judge.settings import JudgeSettings
from agentnanny.types import Finding, Layer, Severity, Verdict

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

    def __init__(
        self,
        client: JudgeClient,
        settings: JudgeSettings,
        db_path: str | Path,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        random_source: Callable[[], float] = random.random,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if not settings.model:
            raise ValueError("judge.model is required")
        self._client = client
        self._model = settings.model
        self._all_low_trust_results = settings.results == "low_trust"
        # Set by wiring from the policy; until then no server counts as low trust.
        self.is_low_trust: Callable[[str], bool] = lambda server: False
        self._store = JudgeStore(db_path)
        self._clock = clock
        self._resilience = JudgeResilience(
            client,
            settings,
            clock=clock,
            sleep=sleep,
            random_source=random_source,
            wall_clock=wall_clock,
        )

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
        started = self._clock()
        attempts = 0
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
                    latency_ms=(self._clock() - started) * 1000,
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
            result = await self._resilience.run(SYSTEM_PROMPT, user)
            attempts = result.attempts
            raw, judged = result.raw, result.verdict
            if judged is not None and judged.valid:
                await self._store.put(key, judged)
            await self._record(
                ctx,
                tool,
                point,
                started,
                result.outcome,
                model=raw.model if raw else None,
                input_tokens=raw.input_tokens if raw else 0,
                output_tokens=raw.output_tokens if raw else 0,
                attempts=attempts,
                error_detail=result.error_detail,
            )
            if judged is None:
                return _unavailable(prior, result.outcome)
            combined = _combine(prior, judged)
            return replace(combined, judge_unavailable=True) if not judged.valid else combined
        except Exception as exc:  # the layer must never raise into the proxy
            await self._record(
                ctx,
                tool,
                point,
                started,
                "error",
                attempts=attempts,
                error_detail=type(exc).__name__,
            )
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
        attempts: int = 0,
        error_detail: str = "",
    ) -> None:
        try:
            await self._store.log_call(
                server=ctx.server,
                tool=tool,
                point=point,
                model=model or self._model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                latency_ms=(self._clock() - started) * 1000,
                cache_hit=False,
                outcome=outcome,
                attempts=attempts,
                error_detail=error_detail,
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
        if not (
            _should_judge(prior) or (self._all_low_trust_results and self.is_low_trust(ctx.server))
        ):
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
