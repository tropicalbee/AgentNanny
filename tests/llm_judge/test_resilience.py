from __future__ import annotations

import asyncio
import math
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from pydantic import ValidationError

from agentnanny.audit.db import connect, ensure_module_schema
from agentnanny.detect.base import CallContext, Decision
from agentnanny.detect.judge import (
    AnthropicJudgeClient,
    JudgeLayer,
    JudgeRaw,
    JudgeSettings,
    JudgeUnavailable,
    OpenAICompatJudgeClient,
)
from agentnanny.detect.judge.cache import _DDL, JudgeStore
from agentnanny.detect.judge.prompt import SYSTEM_PROMPT
from agentnanny.detect.judge.resilience import JudgeResilience
from agentnanny.types import Layer, Verdict
from tests.llm_judge.conftest import (
    ANTHROPIC_URL,
    OPENAI_URL,
    anthropic_body,
    openai_body,
    verdict_json,
)

CTX = CallContext("resilience-test", "session", "1", "read_file")
PRIOR = Decision(Verdict.ALLOW, Layer.RULES, sensitive=True)


@dataclass
class FakeClock:
    now: float = 0.0
    waits: list[float] = field(default_factory=list)
    epoch: float = 1800000000.0

    def read(self) -> float:
        return self.now

    def wall(self) -> float:
        return self.epoch + self.now

    async def sleep(self, seconds: float) -> None:
        assert seconds >= 0
        self.waits.append(seconds)
        self.now += seconds
        await asyncio.sleep(0)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture(params=["openai", "anthropic"])
def adapter(request: pytest.FixtureRequest, http_client: Any) -> tuple[Any, str, Callable]:
    if request.param == "anthropic":
        return (
            AnthropicJudgeClient(
                model="judge-model-x",
                api_key="FAKE-CANARY-judge-unit-key",
                timeout_s=1,
                base_url="http://anthropic.test",
                http_client=http_client,
            ),
            ANTHROPIC_URL,
            anthropic_body,
        )
    return (
        OpenAICompatJudgeClient(
            model="judge-model-x",
            api_key=None,
            timeout_s=1,
            base_url="http://judge.test/v1",
            http_client=http_client,
        ),
        OPENAI_URL,
        openai_body,
    )


def make_layer(client: Any, db_path: Path, clock: FakeClock, **overrides: Any) -> JudgeLayer:
    settings = JudgeSettings.model_validate(
        {"model": "judge-model-x", "timeout_s": 1, "deadline_s": 20, **overrides}
    )
    return JudgeLayer(
        client,
        settings,
        db_path,
        clock=clock.read,
        sleep=clock.sleep,
        random_source=lambda: 0.5,
        wall_clock=clock.wall,
    )


async def ask(layer: JudgeLayer, index: int = 0, prior: Decision = PRIOR) -> Decision:
    return await layer.on_tool_call(
        CTX, {"name": "read_file", "arguments": {"text": f"neutral text {index}"}}, prior
    )


def calls(db_path: Path) -> list[dict[str, Any]]:
    conn = connect(db_path)
    try:
        return [dict(row) for row in conn.execute("SELECT * FROM judge_calls ORDER BY id")]
    finally:
        conn.close()


def error_response(status: int, code: str = "provider_error", **headers: str) -> httpx.Response:
    return httpx.Response(
        status,
        headers=headers,
        json={"error": {"code": code, "type": code, "message": "FAKE-CANARY-response-body"}},
    )


def test_resilience_settings_defaults_and_zero_retries() -> None:
    settings = JudgeSettings()
    assert (settings.timeout_s, settings.deadline_s, settings.max_retries) == (10, 20, 2)
    assert settings.requests_per_minute is None and settings.tokens_per_minute is None
    assert (settings.breaker_failures, settings.breaker_cooldown_s) == (5, 30)
    assert JudgeSettings(max_retries=0).max_retries == 0


@pytest.mark.parametrize(
    "changes",
    [
        {"deadline_s": 9},
        {"deadline_s": 0},
        {"deadline_s": math.inf},
        {"timeout_s": math.nan},
        {"max_retries": -1},
        {"max_retries": 1.5},
        {"requests_per_minute": 0},
        {"requests_per_minute": math.inf},
        {"tokens_per_minute": -1},
        {"tokens_per_minute": math.nan},
        {"breaker_failures": 0},
        {"breaker_cooldown_s": 0},
    ],
)
def test_resilience_settings_reject_invalid_values(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        JudgeSettings.model_validate(changes)


@pytest.mark.parametrize("hint", ["seconds", "date", "groq-seconds", "groq-duration"])
async def test_rate_limit_hint_then_success_has_two_attempts(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
    hint: str,
) -> None:
    client, url, response_body = adapter
    if hint == "date":
        headers = {"Retry-After": format_datetime(datetime.fromtimestamp(clock.wall() + 3, UTC))}
        expected = 3.0
    elif hint == "groq-seconds":
        headers = {"x-ratelimit-reset-requests": "2.5s"}
        expected = 2.5
    elif hint == "groq-duration":
        headers = {"Retry-After": "2", "x-ratelimit-reset-tokens": "1m3s"}
        expected = 63.0
    else:
        headers = {"Retry-After": "2"}
        expected = 2.0
    route = router.post(url).mock(
        side_effect=[
            error_response(429, "rate_limit_exceeded", **headers),
            httpx.Response(200, json=response_body(verdict_json())),
        ]
    )
    out = await ask(make_layer(client, db_path, clock, deadline_s=120))
    assert not out.judge_unavailable
    assert route.call_count == 2
    assert clock.waits == [expected]
    row = calls(db_path)[0]
    assert row["outcome"] == "ok" and row["attempts"] == 2
    assert row["error_detail"] == ""


@pytest.mark.parametrize("status", [400, 401, 403, 404])
async def test_other_client_errors_are_not_retried(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
    status: int,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(status, "invalid_request"))
    out = await ask(make_layer(client, db_path, clock))
    assert out.judge_unavailable and out.verdict == Verdict.FLAG
    assert route.call_count == 1 and clock.waits == []
    row = calls(db_path)[0]
    assert (row["outcome"], row["attempts"], row["error_detail"]) == (
        "error",
        1,
        f"{status} invalid_request",
    )
    assert "FAKE-CANARY-" not in str(row)


async def test_json_validation_failure_is_invalid_not_api_failure(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(400, "json_validate_failed"))
    layer = make_layer(client, db_path, clock, breaker_failures=1)
    for index in range(2):
        out = await ask(layer, index)
        assert out.verdict == Verdict.FLAG and out.reason == "invalid judge output"
        assert out.judge_unavailable
    assert route.call_count == 2 and clock.waits == []
    assert [(row["outcome"], row["attempts"]) for row in calls(db_path)] == [
        ("invalid", 1),
        ("invalid", 1),
    ]


async def test_three_server_errors_exhaust_retries_with_safe_details(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(503, "overloaded_error"))
    out = await ask(
        make_layer(client, db_path, clock),
        prior=Decision(Verdict.BLOCK, Layer.RULES, sensitive=True),
    )
    assert out.verdict == Verdict.BLOCK and out.judge_unavailable
    assert route.call_count == 3 and clock.waits == [0.25, 0.5]
    row = calls(db_path)[0]
    assert (row["outcome"], row["attempts"], row["error_detail"]) == (
        "error",
        3,
        "503 overloaded_error",
    )
    assert "FAKE-CANARY-" not in str(row)


@pytest.mark.parametrize("status", [408, 409, 500, 502, 599])
async def test_retryable_status_then_success(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
    status: int,
) -> None:
    client, url, response_body = adapter
    route = router.post(url).mock(
        side_effect=[
            error_response(status),
            httpx.Response(200, json=response_body(verdict_json())),
        ]
    )
    assert not (await ask(make_layer(client, db_path, clock))).judge_unavailable
    assert route.call_count == 2 and calls(db_path)[0]["attempts"] == 2


@pytest.mark.parametrize("error", [httpx.ReadTimeout, httpx.ConnectError])
async def test_transport_failure_is_retried(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
    error: type[httpx.TransportError],
) -> None:
    client, url, response_body = adapter
    route = router.post(url).mock(
        side_effect=[
            error("FAKE-CANARY-transport-message"),
            httpx.Response(200, json=response_body(verdict_json())),
        ]
    )
    assert not (await ask(make_layer(client, db_path, clock))).judge_unavailable
    assert route.call_count == 2 and clock.waits == [0.25]


async def test_attempt_timeouts_are_logged_without_exception_messages(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(side_effect=httpx.ReadTimeout("FAKE-CANARY-private"))
    out = await ask(make_layer(client, db_path, clock))
    assert out.judge_unavailable and route.call_count == 3
    row = calls(db_path)[0]
    assert (row["outcome"], row["attempts"], row["error_detail"]) == (
        "timeout",
        3,
        "APITimeoutError",
    )


async def test_deadline_prevents_backoff_and_next_attempt(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(503))
    out = await ask(make_layer(client, db_path, clock, deadline_s=1.2))
    assert out.judge_unavailable and route.call_count == 1
    assert clock.waits == []
    assert (calls(db_path)[0]["outcome"], calls(db_path)[0]["attempts"]) == ("timeout", 1)


async def test_equal_deadline_and_attempt_timeout_still_starts_request(
    adapter: tuple[Any, str, Callable], router: respx.MockRouter, clock: FakeClock
) -> None:
    client, url, response_body = adapter
    route = router.post(url).respond(200, json=response_body(verdict_json()))

    def advancing_clock() -> float:
        clock.now += 0.001
        return clock.now

    policy = JudgeResilience(
        client, JudgeSettings(timeout_s=20, deadline_s=20), clock=advancing_clock
    )
    result = await policy.run("system", "user")
    assert (result.outcome, result.attempts, route.call_count) == ("ok", 1, 1)


@pytest.mark.parametrize(
    ("remaining", "second_duration", "outcome", "attempts"),
    [(1.5, 0.5, "ok", 2), (1.5, 1.5, "timeout", 2), (0.75, 0.5, "timeout", 1)],
)
async def test_retry_respects_remaining_attempt_budget(
    clock: FakeClock, remaining: float, second_duration: float, outcome: str, attempts: int
) -> None:
    class Client:
        count = 0

        async def complete(self, system: str, user: str) -> JudgeRaw:
            self.count += 1
            if self.count == 1:
                clock.now += 10 - remaining
                raise JudgeUnavailable("unavailable", status_code=503)
            clock.now += second_duration
            return JudgeRaw(verdict_json(), 1, 1, "judge-model-x")

    client = Client()
    policy = JudgeResilience(
        client,
        JudgeSettings(timeout_s=10, deadline_s=10, max_retries=1),
        clock=clock.read,
        sleep=clock.sleep,
        random_source=lambda: 0.5,
    )
    result = await policy.run("system", "user")
    assert (result.outcome, result.attempts, client.count) == (outcome, attempts, attempts)
    assert clock.waits == ([0.25] if attempts == 2 else [])


async def test_retry_after_that_cannot_fit_deadline_is_not_waited(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(429, **{"Retry-After": "30"}))
    out = await ask(make_layer(client, db_path, clock, deadline_s=5))
    assert out.judge_unavailable and route.call_count == 1 and clock.waits == []
    assert calls(db_path)[0]["outcome"] == "rate_limited"


async def test_request_bucket_spaces_calls_and_cache_hits_are_free(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, response_body = adapter
    route = router.post(url).respond(200, json=response_body(verdict_json()))
    layer = make_layer(client, db_path, clock, requests_per_minute=1, deadline_s=130)
    await ask(layer, 0)
    await ask(layer, 0)
    await ask(layer, 1)
    await ask(layer, 2)
    assert route.call_count == 3 and clock.waits == [60.0, 60.0]
    assert [row["attempts"] for row in calls(db_path)] == [1, 0, 1, 1]


async def test_bucket_wait_that_exceeds_deadline_skips_http(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, response_body = adapter
    route = router.post(url).respond(200, json=response_body(verdict_json()))
    layer = make_layer(client, db_path, clock, requests_per_minute=1)
    await ask(layer, 0)
    out = await ask(layer, 1)
    assert out.judge_unavailable and route.call_count == 1 and clock.waits == []
    assert (calls(db_path)[1]["outcome"], calls(db_path)[1]["attempts"]) == ("rate_limited", 0)


async def test_retries_also_consume_request_bucket_tokens(
    adapter: tuple[Any, str, Callable], router: respx.MockRouter, db_path: Path, clock: FakeClock
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(503))
    out = await ask(make_layer(client, db_path, clock, requests_per_minute=1))
    assert out.judge_unavailable and route.call_count == 1
    assert (calls(db_path)[0]["outcome"], calls(db_path)[0]["attempts"]) == ("rate_limited", 1)


async def test_token_bucket_includes_output_cap_and_limits_each_attempt(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    clock: FakeClock,
) -> None:
    client, url, response_body = adapter
    route = router.post(url).respond(200, json=response_body(verdict_json()))
    # Room for exactly two calls: each counts one prompt token plus the whole output cap.
    limit = 2 * (client.output_token_cap + 1)
    settings = JudgeSettings(
        model="judge-model-x", timeout_s=1, deadline_s=120, tokens_per_minute=limit
    )
    policy = JudgeResilience(
        client, settings, clock=clock.read, sleep=clock.sleep, random_source=lambda: 0
    )
    for _ in range(3):
        assert (await policy.run("s", "u")).outcome == "ok"
    assert route.call_count == 3 and clock.waits == [30.0]


async def test_oversize_token_estimate_is_rate_limited_without_http(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(500))
    out = await ask(make_layer(client, db_path, clock, tokens_per_minute=1))
    assert out.judge_unavailable and route.call_count == 0
    assert calls(db_path)[0]["outcome"] == "rate_limited"
    assert len(SYSTEM_PROMPT) > 0


async def test_breaker_opens_skips_http_and_closes_on_successful_trial(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, response_body = adapter
    route = router.post(url).mock(
        side_effect=[
            error_response(400),
            error_response(400),
            httpx.Response(200, json=response_body(verdict_json())),
            httpx.Response(200, json=response_body(verdict_json())),
        ]
    )
    layer = make_layer(client, db_path, clock, breaker_failures=2, breaker_cooldown_s=30)
    await ask(layer, 0)
    await ask(layer, 1)
    assert (await ask(layer, 2)).judge_unavailable
    assert route.call_count == 2 and calls(db_path)[2]["outcome"] == "circuit_open"
    clock.now += 30
    assert not (await ask(layer, 3)).judge_unavailable
    assert not (await ask(layer, 4)).judge_unavailable
    assert route.call_count == 4
    assert [row["outcome"] for row in calls(db_path)] == [
        "error",
        "error",
        "circuit_open",
        "ok",
        "ok",
    ]


async def test_breaker_allows_only_one_half_open_trial(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
) -> None:
    client, url, response_body = adapter
    entered, release = asyncio.Event(), asyncio.Event()
    route = router.post(url).mock(return_value=error_response(400))
    layer = make_layer(client, db_path, clock, breaker_failures=1)
    await ask(layer, 0)
    clock.now += 30

    async def trial(request: httpx.Request) -> httpx.Response:
        entered.set()
        await release.wait()
        return httpx.Response(200, json=response_body(verdict_json()))

    route.mock(side_effect=trial)
    waiting = asyncio.create_task(ask(layer, 1))
    try:
        async with asyncio.timeout(2):
            await entered.wait()
            skipped = await ask(layer, 2)
            assert skipped.judge_unavailable and route.call_count == 1
            assert calls(db_path)[-1]["outcome"] == "circuit_open"
            release.set()
            assert not (await waiting).judge_unavailable
    finally:
        release.set()
        await waiting


async def test_failed_half_open_trial_reopens_the_breaker(
    adapter: tuple[Any, str, Callable], router: respx.MockRouter, db_path: Path, clock: FakeClock
) -> None:
    client, url, response_body = adapter
    route = router.post(url).mock(return_value=error_response(400))
    layer = make_layer(client, db_path, clock, breaker_failures=1)
    await ask(layer, 0)
    clock.now += 30
    await ask(layer, 1)
    assert (await ask(layer, 2)).judge_unavailable
    assert route.call_count == 2 and calls(db_path)[-1]["outcome"] == "circuit_open"
    clock.now += 30
    route.respond(200, json=response_body(verdict_json()))
    assert not (await ask(layer, 3)).judge_unavailable
    assert route.call_count == 3


async def test_queued_call_stops_if_another_call_opens_the_breaker(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, url, _ = adapter
    entered, admitted, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    layer = make_layer(client, db_path, clock, max_concurrency=1, breaker_failures=1)
    original = layer._resilience._enter
    admissions = 0

    def enter() -> tuple[int, bool] | None:
        nonlocal admissions
        ticket = original()
        admissions += 1
        if admissions == 2:
            admitted.set()
        return ticket

    monkeypatch.setattr(layer._resilience, "_enter", enter)

    async def failing(request: httpx.Request) -> httpx.Response:
        entered.set()
        await release.wait()
        return error_response(400)

    route = router.post(url).mock(side_effect=failing)
    first = asyncio.create_task(ask(layer, 0))
    second = None
    try:
        async with asyncio.timeout(2):
            await entered.wait()
            second = asyncio.create_task(ask(layer, 1))
            await admitted.wait()
            release.set()
            assert (await first).judge_unavailable
            assert (await second).judge_unavailable
        assert route.call_count == 1
        assert sorted((row["outcome"], row["attempts"]) for row in calls(db_path)) == [
            ("circuit_open", 0),
            ("error", 1),
        ]
    finally:
        release.set()
        await first
        if second is not None:
            await second


async def test_rate_limited_outcomes_open_the_breaker_without_http(
    adapter: tuple[Any, str, Callable], router: respx.MockRouter, db_path: Path, clock: FakeClock
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(return_value=error_response(500))
    layer = make_layer(client, db_path, clock, tokens_per_minute=1, breaker_failures=2)
    for index in range(3):
        assert (await ask(layer, index)).judge_unavailable
    assert route.call_count == 0
    assert [row["outcome"] for row in calls(db_path)] == [
        "rate_limited",
        "rate_limited",
        "circuit_open",
    ]


async def test_injected_attempt_timeout_uses_retry_policy(db_path: Path, clock: FakeClock) -> None:
    class SlowClient:
        async def complete(self, system: str, user: str) -> JudgeRaw:
            clock.now += 1.1
            return JudgeRaw(verdict_json(), 1, 1, "judge-model-x")

    out = await ask(make_layer(SlowClient(), db_path, clock))
    assert out.judge_unavailable
    assert calls(db_path)[0]["attempts"] == 3
    assert calls(db_path)[0]["outcome"] == "timeout"
    assert clock.waits == [0.25, 0.5]


@pytest.mark.parametrize(
    "code", ["FAKE-CANARY-private-code", "unexpected code with spaces", "x" * 101]
)
async def test_error_detail_never_contains_content_or_unbounded_codes(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
    db_path: Path,
    clock: FakeClock,
    code: str,
) -> None:
    client, url, _ = adapter
    router.post(url).mock(return_value=error_response(400, code))
    await ask(make_layer(client, db_path, clock))
    detail = calls(db_path)[0]["error_detail"]
    assert detail == "400" and len(detail) <= 100
    assert "FAKE-CANARY-" not in detail


async def test_adapters_expose_safe_status_code_and_retry_hint(
    adapter: tuple[Any, str, Callable],
    router: respx.MockRouter,
) -> None:
    client, url, _ = adapter
    route = router.post(url).mock(
        return_value=error_response(429, "rate_limit_exceeded", **{"Retry-After": "2"})
    )
    with pytest.raises(JudgeUnavailable) as caught:
        await client.complete("neutral system", "neutral user")
    error = caught.value
    assert route.call_count == 1
    assert (error.status_code, error.error_code, error.retry_after_s) == (
        429,
        "rate_limit_exceeded",
        2,
    )
    assert error.retryable and error.error_detail == "429 rate_limit_exceeded"


async def test_version_one_migration_preserves_rows_and_cache(db_path: Path) -> None:
    conn = connect(db_path)
    try:
        ensure_module_schema(conn, "llm_judge", 1, _DDL)
        conn.execute(
            "INSERT INTO judge_calls (ts, server, point, model, input_tokens, output_tokens, "
            "latency_ms, cache_hit, outcome) "
            "VALUES (1, 'srv', 'tool_call', 'm', 3, 2, 1.5, 0, 'ok')"
        )
        conn.execute("INSERT INTO judge_cache VALUES (?, ?, ?)", ("old-key", verdict_json(), 1))
        conn.commit()
    finally:
        conn.close()
    store = JudgeStore(db_path)
    assert (await store.get("old-key")).verdict == Verdict.ALLOW
    old = calls(db_path)[0]
    assert (old["id"], old["input_tokens"], old["attempts"], old["error_detail"]) == (1, 3, 0, "")
    await store.log_call(
        server="srv",
        tool="read",
        point="tool_call",
        model="m",
        input_tokens=0,
        output_tokens=0,
        latency_ms=2,
        cache_hit=False,
        outcome="rate_limited",
        attempts=2,
        error_detail="429 rate_limit_exceeded",
    )
    JudgeStore(db_path)
    conn = connect(db_path)
    try:
        assert (
            conn.execute("SELECT version FROM schema_meta WHERE module='llm_judge'").fetchone()[0]
            == 2
        )
    finally:
        conn.close()
    assert [row["id"] for row in calls(db_path)] == [1, 2]
    assert calls(db_path)[1]["attempts"] == 2


def test_fresh_database_has_version_two_columns(db_path: Path) -> None:
    JudgeStore(db_path)
    conn = connect(db_path)
    try:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(judge_calls)")}
        assert {"attempts", "error_detail"} <= columns
        assert (
            conn.execute("SELECT version FROM schema_meta WHERE module='llm_judge'").fetchone()[0]
            == 2
        )
    finally:
        conn.close()
