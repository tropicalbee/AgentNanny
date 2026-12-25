from __future__ import annotations

import httpx
import pytest
import respx
from pydantic import ValidationError

from agentnanny.detect.judge import (
    AnthropicJudgeClient,
    JudgeConfigError,
    JudgeUnavailable,
    OpenAICompatJudgeClient,
    build_judge_client,
    build_judge_layer,
    parse_judge_settings,
)
from tests.llm_judge.conftest import (
    ANTHROPIC_URL,
    OPENAI_URL,
    anthropic_body,
    last_json,
    make_http_client,
    openai_body,
    verdict_json,
)

# ---- settings ----


def test_disabled_is_default_and_needs_nothing(db_path):
    settings = parse_judge_settings({})
    assert settings.enabled is False
    settings.check_ready()
    assert build_judge_layer({}, db_path) is None


def test_unknown_key_is_rejected():
    with pytest.raises(ValidationError):
        parse_judge_settings({"enabled": True, "modle": "x"})


def test_enabled_requires_provider():
    settings = parse_judge_settings({"enabled": True, "model": "m", "api_key_env": "X"})
    with pytest.raises(JudgeConfigError, match="provider"):
        settings.check_ready({"X": "FAKE-CANARY-1"})


def test_enabled_requires_model():
    settings = parse_judge_settings(
        {"enabled": True, "provider": "openai_compat", "api_key_env": "X"}
    )
    with pytest.raises(JudgeConfigError, match="model"):
        settings.check_ready({"X": "FAKE-CANARY-1"})


def test_enabled_requires_env_var_and_message_names_the_variable_not_a_value():
    settings = parse_judge_settings(
        {"enabled": True, "provider": "openai_compat", "model": "m", "api_key_env": "JUDGE_KEY_X"}
    )
    with pytest.raises(JudgeConfigError, match="JUDGE_KEY_X"):
        settings.check_ready({})
    settings.check_ready({"JUDGE_KEY_X": "FAKE-CANARY-1"})


def test_null_api_key_env_allowed_for_openai_compat_only():
    local = parse_judge_settings(
        {"enabled": True, "provider": "openai_compat", "model": "m", "api_key_env": None}
    )
    local.check_ready({})
    hosted = parse_judge_settings({"enabled": True, "provider": "anthropic", "model": "m"})
    with pytest.raises(JudgeConfigError, match="api_key_env"):
        hosted.check_ready({})


def test_build_judge_layer_fails_clearly_when_key_unset(db_path, monkeypatch):
    monkeypatch.delenv("JUDGE_KEY_MISSING", raising=False)
    with pytest.raises(JudgeConfigError, match="JUDGE_KEY_MISSING"):
        build_judge_layer(
            {
                "enabled": True,
                "provider": "anthropic",
                "model": "m",
                "api_key_env": "JUDGE_KEY_MISSING",
            },
            db_path,
        )


# ---- adapters ----


async def test_openai_compat_request_shape_and_tokens(router: respx.MockRouter, http_client):
    route = router.post(OPENAI_URL).respond(200, json=openai_body(verdict_json()))
    client = OpenAICompatJudgeClient(
        model="judge-model-x",
        api_key="FAKE-CANARY-key",
        timeout_s=5,
        base_url="http://judge.test/v1",
        json_mode=True,
        http_client=http_client,
    )
    raw = await client.complete("SYSTEM TEXT", "USER TEXT")
    body = last_json(route)
    assert body["model"] == "judge-model-x"
    assert body["temperature"] == 0
    assert body["response_format"] == {"type": "json_object"}
    assert body["messages"] == [
        {"role": "system", "content": "SYSTEM TEXT"},
        {"role": "user", "content": "USER TEXT"},
    ]
    assert route.calls.last.request.headers["authorization"] == "Bearer FAKE-CANARY-key"
    assert (raw.input_tokens, raw.output_tokens, raw.model) == (11, 7, "judge-model-x")
    assert raw.text == verdict_json()


async def test_openai_compat_json_mode_off_omits_response_format(router, http_client):
    route = router.post(OPENAI_URL).respond(200, json=openai_body(verdict_json()))
    client = OpenAICompatJudgeClient(
        model="m",
        api_key=None,
        timeout_s=5,
        base_url="http://judge.test/v1",
        json_mode=False,
        http_client=http_client,
    )
    await client.complete("s", "u")
    assert "response_format" not in last_json(route)


async def test_anthropic_request_shape_and_tokens(router, http_client):
    route = router.post(ANTHROPIC_URL).respond(200, json=anthropic_body(verdict_json()))
    client = AnthropicJudgeClient(
        model="judge-model-x",
        api_key="FAKE-CANARY-key",
        timeout_s=5,
        base_url="http://anthropic.test",
        http_client=http_client,
    )
    raw = await client.complete("SYSTEM TEXT", "USER TEXT")
    body = last_json(route)
    assert body["model"] == "judge-model-x"
    assert body["temperature"] == 0
    assert body["system"] == "SYSTEM TEXT"
    assert body["messages"] == [{"role": "user", "content": "USER TEXT"}]
    assert route.calls.last.request.headers["authorization"] == "Bearer FAKE-CANARY-key"
    assert (raw.input_tokens, raw.output_tokens, raw.model) == (13, 5, "judge-model-x")
    assert raw.text == verdict_json()


async def test_timeout_maps_to_judge_unavailable_without_sdk_retries(router, http_client):
    route = router.post(OPENAI_URL).mock(side_effect=httpx.ReadTimeout("slow"))
    client = OpenAICompatJudgeClient(
        model="m",
        api_key=None,
        timeout_s=1,
        base_url="http://judge.test/v1",
        http_client=http_client,
    )
    with pytest.raises(JudgeUnavailable) as info:
        await client.complete("s", "u")
    assert info.value.timeout is True
    assert route.call_count == 1  # The shared resilience policy owns every retry.


async def test_api_error_maps_to_judge_unavailable(router, http_client):
    router.post(ANTHROPIC_URL).respond(400, json={"type": "error", "error": {"type": "x"}})
    client = AnthropicJudgeClient(
        model="m",
        api_key="FAKE-CANARY-key",
        timeout_s=1,
        base_url="http://anthropic.test",
        http_client=http_client,
    )
    with pytest.raises(JudgeUnavailable) as info:
        await client.complete("s", "u")
    assert info.value.timeout is False


def test_build_judge_client_picks_adapter_by_provider(monkeypatch, router):
    monkeypatch.setenv("JUDGE_KEY_OK", "FAKE-CANARY-1")
    for provider, expected in (
        ("anthropic", AnthropicJudgeClient),
        ("openai_compat", OpenAICompatJudgeClient),
    ):
        settings = parse_judge_settings(
            {"enabled": True, "provider": provider, "model": "m", "api_key_env": "JUDGE_KEY_OK"}
        )
        assert isinstance(
            build_judge_client(settings, http_client=make_http_client(router)), expected
        )
