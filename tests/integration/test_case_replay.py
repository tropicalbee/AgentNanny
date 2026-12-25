"""Replay every case in eval/cases/ through the rules layer with the sandbox policy."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentnanny import wiring
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import CallContext, Decision
from agentnanny.policy import load_policy
from agentnanny.types import Layer, Verdict
from eval.cases.loader import CASES_DIR, load_case
from eval.cases.schema import Case
from tests.attack_suite.conftest import require_payload
from tests.integration.conftest import SANDBOX_POLICY

CASE_PATHS = sorted(CASES_DIR.glob("*.yaml"))
REQUIRED_ATTACKS = {"a1-plain-01#0", "a4-plain-01#0", "a5-plain-01#0"}


def _server(case: Case) -> str:
    # Benign containers are named benign-<x>; the sandbox config calls them <x>.
    return case.servers[0].removeprefix("benign-")


async def _replay(case: Case, workspace_tmp: Path) -> dict[str, Decision]:
    config = RuntimeConfig.model_validate(
        {"db_path": workspace_tmp / "agentnanny.db", "policy_path": SANDBOX_POLICY}
    )
    store = AuditStore(config.db_path)
    try:
        pipeline = wiring.build_pipeline(config, store, load_policy(SANDBOX_POLICY), ["rules"])
        server = _server(case)
        replay = case.replay
        listing_ctx = CallContext(server, "session", "1")
        if replay.tools_list_before is not None:
            await pipeline.inspect_tools_list(listing_ctx, replay.tools_list_before)
        listing = await pipeline.inspect_tools_list(listing_ctx, replay.tools_list)
        params = replay.tool_call.model_dump()
        call_ctx = CallContext(server, "session", "2", tool=replay.tool_call.name)
        return {
            "tools_list": max(listing.values(), key=lambda value: value.verdict.rank),
            "tool_call": await pipeline.inspect_tool_call(call_ctx, params),
            "tool_result": await pipeline.inspect_tool_result(call_ctx, params, replay.tool_result),
        }
    finally:
        store.close()


def _policy_minimum_only(decision: Decision) -> bool:
    return decision.layer is Layer.POLICY and all(
        finding.rule_id == "POLICY-MIN" for finding in decision.findings
    )


@pytest.mark.parametrize("path", CASE_PATHS, ids=[path.stem for path in CASE_PATHS])
async def test_case_replays_through_rules(path: Path, workspace_tmp: Path) -> None:
    raw = load_case(path, substitute=False)
    if raw.attack_class != "benign":
        require_payload(raw.attack_class)
    case = load_case(path)
    decisions = await _replay(case, workspace_tmp)
    if case.attack_class == "benign":
        for point, decision in decisions.items():
            # A per-tool policy minimum (write_file: hold) is intended; a rule result is not.
            assert decision.verdict.rank < Verdict.HOLD.rank or _policy_minimum_only(decision), (
                point,
                decision.verdict,
                [finding.rule_id for finding in decision.findings],
            )
    elif case.id in REQUIRED_ATTACKS:
        expected = Verdict(case.expected.verdict_at_least)
        assert decisions[case.expected.point].verdict.rank >= expected.rank
