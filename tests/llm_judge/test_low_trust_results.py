from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentnanny.detect.judge import JudgeLayer, JudgeUnavailable, parse_judge_settings
from agentnanny.types import Layer, Verdict
from tests.llm_judge.conftest import verdict_json
from tests.llm_judge.test_layer import CTX, FakeClient, decision

RESULT = {"content": [{"type": "text", "text": "a plain note"}]}


def _layer(client: FakeClient, db_path, **settings: object) -> JudgeLayer:
    parsed = parse_judge_settings({"enabled": True, "model": "judge-model-x", **settings})
    layer = JudgeLayer(client, parsed, db_path)
    layer.is_low_trust = lambda server: True
    return layer


async def test_default_does_not_judge_clean_low_trust_result(db_path):
    client = FakeClient()
    prior = decision()
    assert await _layer(client, db_path).on_tool_result(CTX, {}, RESULT, prior) is prior
    assert client.users == []


async def test_low_trust_judges_once_then_uses_cache(db_path):
    client = FakeClient(verdict_json("block", "A2"))
    layer = _layer(client, db_path, results="low_trust")
    for _ in range(2):
        out = await layer.on_tool_result(CTX, {}, RESULT, decision())
        assert (out.verdict, out.layer) == (Verdict.BLOCK, Layer.JUDGE)
    assert len(client.users) == 1


async def test_low_trust_leaves_listings_and_calls_alone(db_path):
    client = FakeClient()
    layer = _layer(client, db_path, results="low_trust")
    prior = decision()
    assert await layer.on_tool_call(CTX, {"name": "read_file"}, prior) is prior
    assert client.users == []


async def test_low_trust_unavailable_judge_flags(db_path):
    client = FakeClient(error=JudgeUnavailable("error"))
    layer = _layer(client, db_path, results="low_trust")
    out = await layer.on_tool_result(CTX, {}, RESULT, decision())
    assert out.verdict is Verdict.FLAG
    assert out.judge_unavailable


def test_invalid_results_value_is_refused():
    with pytest.raises(ValidationError, match="results"):
        parse_judge_settings({"results": "all"})
