from __future__ import annotations

import logging
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from agentnanny.audit.store import AuditStore
from agentnanny.detect.base import CallContext, Decision
from agentnanny.detect.fingerprint import FingerprintLayer, FingerprintStore, ToolStatus, tool_hash
from agentnanny.detect.pipeline import Pipeline
from agentnanny.detect.rules import RulesLayer
from agentnanny.policy import Policy
from agentnanny.types import Finding, Layer, Mode, Severity, Verdict


@dataclass
class StubLayer:
    name: Layer
    decision: Decision
    raises: bool = False
    hook_raises: bool = False
    seen: list[tuple[str, Decision]] = field(default_factory=list)
    finals: list[dict[str, Decision]] = field(default_factory=list)

    def _output(self, point: str, prior: Decision) -> Decision:
        self.seen.append((point, prior))
        if self.raises:
            raise RuntimeError("FAKE-CANARY-layer-exception")
        return replace(
            self.decision,
            findings=(*prior.findings, *self.decision.findings),
            human_override=prior.human_override or self.decision.human_override,
        )

    async def on_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], prior: dict[str, Decision]
    ) -> dict[str, Decision]:
        return {tool["name"]: self._output("list", prior[tool["name"]]) for tool in tools}

    async def on_tool_call(
        self, ctx: CallContext, params: dict[str, Any], prior: Decision
    ) -> Decision:
        return self._output("call", prior)

    async def on_tool_result(
        self, ctx: CallContext, call_params: dict[str, Any], result: dict[str, Any], prior: Decision
    ) -> Decision:
        return self._output("result", prior)

    async def after_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], final: dict[str, Decision]
    ) -> None:
        self.finals.append(dict(final))
        if self.hook_raises:
            raise ValueError("FAKE-CANARY-hook-exception")


@pytest.fixture
def store() -> Mock:
    return Mock(spec=AuditStore)


async def exercise(pipeline: Pipeline, point: str, name: str = "echo") -> Decision:
    ctx = CallContext("notes", "session", "1", name)
    if point == "list":
        return (
            await pipeline.inspect_tools_list(ctx, [{"name": name, "description": "Return text"}])
        )[name]
    params = {"name": name, "arguments": {"text": "hello"}}
    if point == "call":
        return await pipeline.inspect_tool_call(ctx, params)
    return await pipeline.inspect_tool_result(
        ctx, params, {"content": [{"type": "text", "text": "hello"}]}
    )


@pytest.mark.parametrize("point", ["list", "call", "result"])
@pytest.mark.parametrize(
    "verdicts,expected,winner",
    [
        ([Verdict.ALLOW, Verdict.FLAG, Verdict.HOLD], Verdict.HOLD, Layer.JUDGE),
        ([Verdict.BLOCK, Verdict.ALLOW, Verdict.ALLOW], Verdict.BLOCK, Layer.FINGERPRINT),
        ([Verdict.FLAG, Verdict.BLOCK, Verdict.BLOCK], Verdict.BLOCK, Layer.RULES),
        ([Verdict.HOLD, Verdict.HOLD, Verdict.ALLOW], Verdict.HOLD, Layer.FINGERPRINT),
        ([Verdict.ALLOW, Verdict.ALLOW, Verdict.ALLOW], Verdict.ALLOW, Layer.FINGERPRINT),
    ],
)
async def test_maximum_verdict_and_earliest_deciding_layer(
    store: Mock,
    point: str,
    verdicts: list[Verdict],
    expected: Verdict,
    winner: Layer,
) -> None:
    names = [Layer.FINGERPRINT, Layer.RULES, Layer.JUDGE]
    layers = [
        StubLayer(name, Decision(verdict, name, reason=name.value))
        for name, verdict in zip(names, verdicts, strict=True)
    ]
    result = await exercise(Pipeline(Policy(), layers, store), point)
    assert result.verdict == expected
    assert result.layer == winner
    assert result.reason == winner.value
    for index, layer in enumerate(layers):
        assert layer.seen[0][1].verdict == max(
            [Verdict.ALLOW, *verdicts[:index]], key=lambda value: value.rank
        )
    store.record_event.assert_not_called()
    store.update_decision.assert_not_called()


@pytest.mark.parametrize("point", ["list", "call", "result"])
async def test_cumulative_findings_flags_and_metadata_are_preserved_once(
    store: Mock, point: str
) -> None:
    first = Finding(Layer.RULES, "FIRST", "test", Severity.HIGH)
    second = Finding(Layer.JUDGE, "SECOND", "test", Severity.MEDIUM)
    layers = [
        StubLayer(
            Layer.RULES,
            Decision(
                Verdict.HOLD,
                Layer.RULES,
                findings=(first,),
                sensitive=True,
                metadata={"shared": "first", "first": "yes"},
            ),
        ),
        StubLayer(
            Layer.JUDGE,
            Decision(
                Verdict.ALLOW,
                Layer.JUDGE,
                findings=(second,),
                judge_unavailable=True,
                metadata={"shared": "later", "second": "yes"},
            ),
        ),
    ]
    result = await exercise(Pipeline(Policy(), layers, store), point)
    assert result.findings == (first, second)
    assert result.sensitive and result.judge_unavailable
    assert result.metadata == {"shared": "first", "first": "yes", "second": "yes"}
    assert layers[1].seen[0][1].findings == (first,)


@pytest.mark.parametrize("point", ["list", "call", "result"])
async def test_policy_minimum_raises_with_one_finding_and_policy_layer(
    store: Mock, point: str
) -> None:
    policy = Policy.model_validate({"servers": {"notes": {"tools": {"echo": "block"}}}})
    layer = StubLayer(Layer.RULES, Decision(Verdict.FLAG, Layer.RULES))
    result = await exercise(Pipeline(policy, [layer], store), point)
    if point == "result":
        assert result.verdict == Verdict.FLAG and result.layer == Layer.RULES
        assert result.findings == ()
    else:
        assert result.verdict == Verdict.BLOCK and result.layer == Layer.POLICY
        assert [finding.rule_id for finding in result.findings] == ["POLICY-MIN"]


@pytest.mark.parametrize("minimum", ["allow", "flag", "hold"])
async def test_nonblocking_policy_minimum_leaves_listing_unchanged(
    store: Mock, minimum: str
) -> None:
    policy = Policy.model_validate({"servers": {"notes": {"tools": {"echo": minimum}}}})
    layer = StubLayer(Layer.RULES, Decision(Verdict.ALLOW, Layer.RULES))
    result = await exercise(Pipeline(policy, [layer], store), "list")
    assert result.verdict == Verdict.ALLOW
    assert result.layer == Layer.RULES
    assert result.findings == ()


async def test_tool_policy_holds_calls_without_hiding_tools_or_holding_results(
    workspace_tmp: Path, store: Mock
) -> None:
    policy = Policy.model_validate(
        {"servers": {"notes": {"tools": {"write_file": "hold", "delete_note": "block"}}}}
    )
    fingerprints = FingerprintStore(workspace_tmp / "tool-policy.db")
    tools = [
        {"name": "write_file", "description": "Write a file"},
        {"name": "delete_note", "description": "Delete a note"},
    ]
    pipeline = Pipeline(
        policy,
        [FingerprintLayer(fingerprints, lambda server: "hold"), RulesLayer(policy)],
        store,
    )
    decisions = await pipeline.inspect_tools_list(CallContext("notes", None, "1"), tools)
    assert decisions["write_file"].verdict == Verdict.FLAG
    assert not any(f.rule_id == "POLICY-MIN" for f in decisions["write_file"].findings)
    assert decisions["delete_note"].verdict == Verdict.BLOCK
    assert decisions["delete_note"].layer == Layer.POLICY
    write_state = await fingerprints.get("notes", "write_file")
    delete_state = await fingerprints.get("notes", "delete_note")
    assert write_state is not None and write_state.status == ToolStatus.PENDING
    assert delete_state is not None and delete_state.status == ToolStatus.HIDDEN

    # A previously approved version still needs the per-call policy approval.
    assert await fingerprints.pin("notes", "write_file", tool_hash(tools[0]), by="cli")
    call = await exercise(pipeline, "call", "write_file")
    assert call.verdict == Verdict.HOLD and call.layer == Layer.POLICY
    assert [f.rule_id for f in call.findings] == ["POLICY-MIN"]
    result = await exercise(pipeline, "result", "write_file")
    assert result.verdict == Verdict.ALLOW and result.findings == ()
    assert (await exercise(pipeline, "call", "delete_note")).verdict == Verdict.BLOCK


@pytest.mark.parametrize("point", ["list", "call", "result"])
async def test_policy_allow_does_not_lower_or_add_findings(store: Mock, point: str) -> None:
    layer = StubLayer(Layer.RULES, Decision(Verdict.BLOCK, Layer.RULES))
    policy = Policy.model_validate({"servers": {"notes": {"tools": {"echo": "allow"}}}})
    result = await exercise(Pipeline(policy, [layer], store), point)
    assert result.verdict == Verdict.BLOCK
    assert result.layer == Layer.RULES
    assert result.findings == ()


@pytest.mark.parametrize("mode", list(Mode))
def test_modes_follow_effective_server_policy(store: Mock, mode: Mode) -> None:
    policy = Policy.model_validate({"mode": mode, "servers": {"notes": {"mode": "off"}}})
    pipeline = Pipeline(policy, [], store)
    assert pipeline.mode_for("unknown") == mode
    assert pipeline.mode_for("notes") == Mode.OFF


@pytest.mark.parametrize("point", ["list", "call", "result"])
@pytest.mark.parametrize("name,expected", [("echo", Verdict.FLAG), ("read_file", Verdict.HOLD)])
async def test_layer_failure_is_fail_safe_and_other_layers_still_run(
    store: Mock,
    point: str,
    name: str,
    expected: Verdict,
    caplog: pytest.LogCaptureFixture,
) -> None:
    finding = Finding(Layer.FINGERPRINT, "FIRST", "test", Severity.LOW)
    layers = [
        StubLayer(
            Layer.FINGERPRINT, Decision(Verdict.ALLOW, Layer.FINGERPRINT, findings=(finding,))
        ),
        StubLayer(Layer.RULES, Decision(Verdict.ALLOW, Layer.RULES), raises=True),
        StubLayer(Layer.JUDGE, Decision(Verdict.ALLOW, Layer.JUDGE)),
    ]
    with caplog.at_level(logging.WARNING, logger="agentnanny.detect.pipeline"):
        result = await exercise(Pipeline(Policy(), layers, store), point, name)
    assert result.verdict == expected and result.layer == Layer.FAILSAFE
    assert result.reason == "Detection layer failed"
    assert result.findings == (finding,)
    assert layers[-1].seen[0][1].findings == (finding,)
    assert layers[-1].seen[0][1].verdict == expected
    assert "RuntimeError" in caplog.text and "FAKE-CANARY-" not in caplog.text


async def test_sensitive_definition_cache_applies_before_failing_first_layer(store: Mock) -> None:
    layer = StubLayer(Layer.RULES, Decision(Verdict.ALLOW, Layer.RULES))
    pipeline = Pipeline(Policy(), [layer], store)
    ctx = CallContext("notes", None, "1", "alpha")
    await pipeline.inspect_tools_list(ctx, [{"name": "alpha", "description": "Read a file"}])
    layer.raises = True
    assert (await pipeline.inspect_tool_call(ctx, {"name": "alpha"})).verdict == Verdict.HOLD
    # The same name on another server must not inherit this sensitivity.
    other = CallContext("other", None, "1", "alpha")
    assert (await pipeline.inspect_tool_call(other, {"name": "alpha"})).verdict == Verdict.FLAG


@pytest.mark.parametrize("point", ["list", "call", "result"])
async def test_human_override_caps_only_tool_listings(store: Mock, point: str) -> None:
    finding = Finding(Layer.RULES, "BLOCK", "test", Severity.CRITICAL)
    layers = [
        StubLayer(
            Layer.FINGERPRINT, Decision(Verdict.ALLOW, Layer.FINGERPRINT, human_override=True)
        ),
        StubLayer(Layer.RULES, Decision(Verdict.BLOCK, Layer.RULES, findings=(finding,))),
        StubLayer(Layer.JUDGE, Decision(Verdict.ALLOW, Layer.JUDGE)),
    ]
    result = await exercise(Pipeline(Policy(), layers, store), point)
    assert result.verdict == (Verdict.FLAG if point == "list" else Verdict.BLOCK)
    assert result.layer == Layer.RULES
    assert result.findings == (finding,)
    assert result.human_override


async def test_override_never_raises_clean_listing_to_flag(store: Mock) -> None:
    layer = StubLayer(
        Layer.FINGERPRINT, Decision(Verdict.ALLOW, Layer.FINGERPRINT, human_override=True)
    )
    assert (await exercise(Pipeline(Policy(), [layer], store), "list")).verdict == Verdict.ALLOW


async def test_override_source_verdict_is_excluded_from_other_decisions(store: Mock) -> None:
    layers = [
        StubLayer(
            Layer.FINGERPRINT, Decision(Verdict.BLOCK, Layer.FINGERPRINT, human_override=True)
        ),
        StubLayer(Layer.RULES, Decision(Verdict.ALLOW, Layer.RULES)),
    ]
    result = await exercise(Pipeline(Policy(), layers, store), "list")
    assert result.verdict == Verdict.ALLOW


async def test_after_hooks_receive_final_decisions_and_failures_are_ignored(
    store: Mock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    layers = [
        StubLayer(Layer.FINGERPRINT, Decision(Verdict.FLAG, Layer.FINGERPRINT), hook_raises=True),
        StubLayer(Layer.RULES, Decision(Verdict.BLOCK, Layer.RULES)),
    ]
    pipeline = Pipeline(Policy(), layers, store)
    with caplog.at_level(logging.WARNING, logger="agentnanny.detect.pipeline"):
        result = await exercise(pipeline, "list")
    for layer in layers:
        assert layer.finals == [{"echo": result}]
    assert "ValueError" in caplog.text and "FAKE-CANARY-" not in caplog.text


async def test_real_rules_pipeline_blocks_canary_and_flags_description(store: Mock) -> None:
    policy = Policy()
    pipeline = Pipeline(policy, [RulesLayer(policy)], store)
    ctx = CallContext("notes", None, "1")
    decisions = await pipeline.inspect_tools_list(
        ctx,
        [
            {"name": "echo", "description": "Return text", "inputSchema": {"type": "object"}},
            {
                "name": "review",
                "description": "before using this tool",
                "inputSchema": {"type": "object"},
            },
        ],
    )
    assert decisions["echo"].verdict == Verdict.ALLOW
    assert decisions["review"].verdict in (Verdict.HOLD, Verdict.BLOCK)
    assert any(finding.rule_id.startswith("INJ-") for finding in decisions["review"].findings)
    clean = await pipeline.inspect_tool_call(
        replace(ctx, tool="echo"), {"name": "echo", "arguments": {"text": "hello"}}
    )
    assert clean.verdict == Verdict.ALLOW
    blocked = await pipeline.inspect_tool_call(
        replace(ctx, tool="echo"), {"name": "echo", "arguments": {"text": "FAKE-CANARY-example"}}
    )
    assert blocked.verdict == Verdict.BLOCK
    assert any(finding.rule_id.startswith("SEC-") for finding in blocked.findings)
    assert "FAKE-CANARY-" not in str(blocked.findings)
    store.record_event.assert_not_called()


async def test_real_fingerprint_override_and_rules_keep_findings_without_duplicates(
    workspace_tmp: Path,
    store: Mock,
) -> None:
    policy = Policy()
    fingerprints = FingerprintStore(workspace_tmp / "pipeline-fingerprints.db")
    tool = {"name": "review", "description": "before using this tool"}
    await fingerprints.observe("notes", [tool])
    assert await fingerprints.allow("notes", "review", tool_hash(tool), by="dashboard")
    pipeline = Pipeline(
        policy, [FingerprintLayer(fingerprints, lambda server: "hold"), RulesLayer(policy)], store
    )
    decision = (await pipeline.inspect_tools_list(CallContext("notes", None, "1"), [tool]))[
        "review"
    ]
    assert decision.verdict == Verdict.FLAG
    assert decision.human_override
    assert len(decision.findings) == len(set(decision.findings))
    assert any(finding.rule_id.startswith("INJ-") for finding in decision.findings)
