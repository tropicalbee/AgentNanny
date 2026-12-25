from __future__ import annotations

import asyncio
import math
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from agentnanny.detect.judge.adapters import JudgeClient, JudgeRaw, JudgeUnavailable
from agentnanny.detect.judge.prompt import JudgeVerdict, invalid_verdict, parse_verdict
from agentnanny.detect.judge.settings import JudgeSettings


@dataclass(frozen=True)
class JudgeResult:
    raw: JudgeRaw | None
    verdict: JudgeVerdict | None
    outcome: str
    attempts: int
    error_detail: str = ""


class _TokenBucket:
    def __init__(
        self,
        settings: JudgeSettings,
        clock: Callable[[], float],
        sleep: Callable[[float], Awaitable[None]],
    ) -> None:
        self._limits = (settings.requests_per_minute, settings.tokens_per_minute)
        self._available = [max(1.0, limit) if limit else 0.0 for limit in self._limits]
        self._clock = clock
        self._sleep = sleep
        self._updated = clock()
        self._lock = asyncio.Lock()

    async def take(self, tokens: int, wait_deadline: float) -> bool:
        costs = (1, tokens)
        if any(
            limit and cost > max(1.0, limit)
            for limit, cost in zip(self._limits, costs, strict=True)
        ):
            return False
        async with self._lock:
            while True:
                now = self._clock()
                elapsed = max(0.0, now - self._updated)
                self._updated = now
                delay = 0.0
                for index, (limit, cost) in enumerate(zip(self._limits, costs, strict=True)):
                    if limit is None:
                        continue
                    self._available[index] = min(
                        max(1.0, limit), self._available[index] + elapsed * limit / 60
                    )
                    delay = max(delay, (cost - self._available[index]) * 60 / limit)
                if delay <= 1e-9:
                    for index, limit in enumerate(self._limits):
                        if limit is not None:
                            self._available[index] -= costs[index]
                    return True
                if now + delay > wait_deadline:
                    return False
                await self._sleep(delay)


class JudgeResilience:
    """Per-layer admission, retry and breaker state, shared by every interception point."""

    def __init__(
        self,
        client: JudgeClient,
        settings: JudgeSettings,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        random_source: Callable[[], float] = random.random,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._client = client
        self._settings = settings
        self._clock = clock
        self._sleep = sleep
        self._random = random_source
        self._wall_clock = wall_clock
        self._bucket = _TokenBucket(settings, clock, sleep)
        self._semaphore = asyncio.Semaphore(settings.max_concurrency)
        self._failures = 0
        self._open_until: float | None = None
        self._trial = False
        self._generation = 0

    def _enter(self) -> tuple[int, bool] | None:
        if self._open_until is not None:
            if self._clock() < self._open_until or self._trial:
                return None
            self._trial = True
            return self._generation, True
        return self._generation, False

    def _finish(self, ticket: tuple[int, bool], outcome: str) -> None:
        generation, trial = ticket
        if generation != self._generation:
            return
        if outcome in ("ok", "invalid"):
            self._failures = 0
            if trial:
                self._trial = False
                self._open_until = None
                self._generation += 1
        else:
            self._failures += 1
            if trial or self._failures >= self._settings.breaker_failures:
                self._open_until = self._clock() + self._settings.breaker_cooldown_s
                self._trial = False
                self._generation += 1

    async def run(self, system: str, user: str) -> JudgeResult:
        ticket = self._enter()
        if ticket is None:
            return JudgeResult(None, None, "circuit_open", 0)
        try:
            result = await self._execute(
                system, user, self._clock() + self._settings.deadline_s, ticket[0]
            )
        except asyncio.CancelledError:
            if ticket == (self._generation, True):
                self._trial = False
            raise
        except Exception as exc:
            result = JudgeResult(None, None, "error", 0, type(exc).__name__[:100])
        self._finish(ticket, result.outcome)
        return result

    async def _execute(
        self, system: str, user: str, deadline: float, generation: int
    ) -> JudgeResult:
        settings = self._settings
        attempt_floor = min(1.0, settings.timeout_s)
        wait_deadline = deadline - attempt_floor
        tokens = math.ceil(len(system + user) / 4) + getattr(self._client, "output_token_cap", 400)
        attempts = 0
        while True:
            if generation != self._generation:
                return JudgeResult(None, None, "circuit_open", attempts)
            budget = wait_deadline - self._clock()
            if budget < 0:
                return JudgeResult(None, None, "timeout", attempts, "TimeoutError")
            try:
                async with asyncio.timeout(budget):
                    await self._semaphore.acquire()
            except TimeoutError:
                return JudgeResult(None, None, "timeout", attempts, "TimeoutError")
            failure: JudgeUnavailable
            try:
                if generation != self._generation:
                    return JudgeResult(None, None, "circuit_open", attempts)
                budget = wait_deadline - self._clock()
                if budget < 0:
                    return JudgeResult(None, None, "timeout", attempts, "TimeoutError")
                try:
                    async with asyncio.timeout(budget):
                        admitted = await self._bucket.take(tokens, wait_deadline)
                except TimeoutError:
                    admitted = False
                if not admitted:
                    return JudgeResult(None, None, "rate_limited", attempts, "")
                if generation != self._generation:
                    return JudgeResult(None, None, "circuit_open", attempts)
                attempt_started = self._clock()
                attempt_timeout = min(settings.timeout_s, deadline - attempt_started)
                if attempt_timeout < attempt_floor:
                    return JudgeResult(None, None, "timeout", attempts, "TimeoutError")
                attempts += 1
                try:
                    async with asyncio.timeout(attempt_timeout):
                        raw = await self._client.complete(system, user)
                except TimeoutError:
                    failure = JudgeUnavailable(
                        "attempt timed out", timeout=True, error_class="TimeoutError"
                    )
                except JudgeUnavailable as exc:
                    failure = exc
                except Exception as exc:
                    failure = JudgeUnavailable(
                        "judge request failed", error_class=type(exc).__name__
                    )
                else:
                    if self._clock() > attempt_started + attempt_timeout:
                        failure = JudgeUnavailable(
                            "attempt timed out", timeout=True, error_class="TimeoutError"
                        )
                    else:
                        judged = parse_verdict(raw.text)
                        return JudgeResult(
                            raw, judged, "ok" if judged.valid else "invalid", attempts
                        )
            finally:
                self._semaphore.release()
            if failure.status_code == 400 and failure.error_code == "json_validate_failed":
                return JudgeResult(
                    None, invalid_verdict(), "invalid", attempts, failure.error_detail
                )
            outcome = "timeout" if failure.timeout else "error"
            if not failure.retryable or attempts > settings.max_retries:
                return JudgeResult(None, None, outcome, attempts, failure.error_detail)
            cap = min(8.0, 0.5 * 2 ** min(attempts - 1, 4))
            delay = max(0.0, min(1.0, self._random())) * cap
            if failure.status_code == 429:
                delay = max(delay, failure.retry_after_s)
                if failure.retry_at is not None:
                    delay = max(delay, failure.retry_at - self._wall_clock())
            if self._clock() + delay > wait_deadline:
                return JudgeResult(
                    None,
                    None,
                    "rate_limited" if failure.status_code == 429 else "timeout",
                    attempts,
                    failure.error_detail,
                )
            await self._sleep(delay)
