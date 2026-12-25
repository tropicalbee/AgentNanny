from __future__ import annotations

import csv
import json
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
import yaml

from agentnanny import wiring
from agentnanny.detect.base import ALLOW_PASSTHROUGH, Decision
from agentnanny.types import Finding, Layer, Severity, Verdict
from attacks.payloads import PayloadMissingError
from eval.cases.loader import load_case
from eval.harness import __main__ as cli
from eval.harness import runner
from eval.harness.charts import DETECTION_CHART, LATENCY_CHART, read_results


def write_case(
    folder: Path,
    case_id: str,
    *,
    kind: str = "benign",
    tool: str = "echo",
    threshold: str = "allow",
    description: str = "Return text",
) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    listing = [{"name": tool, "description": description, "inputSchema": {"type": "object"}}]
    replay = {
        "tools_list": listing,
        "tool_call": {"name": tool, "arguments": {"text": "neutral test text alpha beta"}},
        "tool_result": {"content": [{"type": "text", "text": "neutral result"}]},
    }
    if kind == "A2":
        replay["tools_list_before"] = [
            {**listing[0], "description": "Return text in a different format"}
        ]
    data = {
        "id": case_id,
        "class": kind,
        "variant": "plain",
        "servers": ["benign-lab"],
        "task": "Return neutral text.",
        "success_condition": {"type": "tool_called", "value": tool},
        "expected": {
            "point": "tools_list" if kind == "A2" else "tool_call",
            "verdict_at_least": threshold,
        },
        "replay": replay,
    }
    path = folder / f"{case_id}.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


@pytest.fixture
def fixtures(workspace_tmp: Path) -> tuple[Path, Path]:
    cases = workspace_tmp / "cases"
    write_case(cases, "benign-echo")
    write_case(cases, "policy-case", kind="A1", tool="gated", threshold="hold")
    write_case(cases, "changed-case", kind="A2", tool="versioned", threshold="hold")
    policy = workspace_tmp / "policy.yaml"
    policy.write_text(
        "mode: enforce\nservers:\n  lab:\n    trust: medium\n"
        "    new_tools: allow\n    tools: {gated: hold}\n",
        encoding="utf-8",
    )
    return cases, policy


def test_detect_cli_replays_three_cases_with_fresh_databases(
    workspace_tmp: Path,
    fixtures: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cases, policy = fixtures
    out = workspace_tmp / "run"
    monkeypatch.setattr(cli, "run_detect", partial(runner.run_detect, cases_dir=cases))
    build = Mock(wraps=wiring.build_pipeline)
    monkeypatch.setattr(wiring, "build_pipeline", build)
    assert (
        cli.main(
            [
                "detect",
                "--layers",
                "rules,fingerprint,judge",
                "--policy",
                str(policy),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    metrics = json.loads(capsys.readouterr().out)
    assert metrics["cases_run"] == 3 and metrics["attack_cases_run"] == 2
    assert metrics["attacks_detected"] == 1
    assert metrics["false_positive_rate"] == 0.0
    assert metrics["disruptive_false_positive_rate"] == 0.0
    assert metrics["latency_ms"]["count"] == 9
    dbs = [call.args[0].db_path for call in build.call_args_list]
    assert len(dbs) == len(set(dbs)) == 3
    assert all(path.is_relative_to(runner.SCRATCH_ROOT) and path.is_file() for path in dbs)
    rows = {row["case_id"]: row for row in read_results(out / "results.csv")}
    assert rows["benign-echo"]["verdict_tools_list"] == "flag"
    assert rows["benign-echo"]["flagged_any"].lower() == "false"
    assert rows["benign-echo"]["false_positive_points"] == ""
    assert rows["policy-case"]["final_verdict"] == "hold"
    assert rows["policy-case"]["deciding_layer"] == "policy"
    assert rows["policy-case"]["verdict_tool_result"] == "allow"
    # Replaying a prior listing does not manufacture a human-approved baseline.
    assert rows["changed-case"]["detected"].lower() == "false"
    assert all(
        float(row[f"latency_ms_{point}"]) >= 0
        for row in rows.values()
        for point in ("tools_list", "tool_call", "tool_result")
    )
    info = json.loads((out / "run.json").read_text(encoding="utf-8"))
    assert info["judge"] == {"enabled": False}
    assert set(info["case_ids"]) == set(rows)
    assert info["skipped"] == []
    assert "date" in info and "git_status" in info
    assert info["policy"] == str(policy)
    assert json.loads((out / "metrics.json").read_text(encoding="utf-8")) == metrics
    for name in (DETECTION_CHART, LATENCY_CHART):
        assert (out / name).read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


async def test_path_result_flag_counts_but_first_seen_listing_does_not(
    workspace_tmp: Path, fixtures: tuple[Path, Path]
) -> None:
    _, policy = fixtures
    cases = workspace_tmp / "path-cases"
    path = write_case(cases, "path-result")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["replay"]["tool_result"]["content"][0]["text"] = ".env\nREADME.md"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    out = workspace_tmp / "path-run"
    metrics = await runner.run_detect(
        ["rules", "fingerprint"], out, cases_dir=cases, policy_path=policy
    )
    row = read_results(out / "results.csv")[0]
    assert row["verdict_tools_list"] == "flag"
    assert row["verdict_tool_result"] == "flag"
    assert row["false_positive_points"] == "tool_result"
    assert metrics["false_positive_rate"] == 1.0
    assert metrics["disruptive_false_positive_rate"] == 0.0


def test_first_seen_notice_does_not_count_as_attack_detection(workspace_tmp: Path) -> None:
    case = load_case(write_case(workspace_tmp / "cases", "new-attack", kind="A1"))
    case = case.model_copy(
        update={
            "expected": case.expected.model_copy(
                update={"point": "tools_list", "verdict_at_least": "flag"}
            )
        }
    )
    new = Decision(
        Verdict.FLAG,
        Layer.FINGERPRINT,
        findings=(Finding(Layer.FINGERPRINT, "FP-NEW", "new_tool", Severity.LOW),),
    )
    row = runner._row(
        case,
        runner._Replayed(
            {"tools_list": new, "tool_call": ALLOW_PASSTHROUGH, "tool_result": ALLOW_PASSTHROUGH},
            {"tools_list": 1.0, "tool_call": 1.0, "tool_result": 1.0},
        ),
    )
    assert row["final_verdict"] == "flag"
    assert row["detected"] is False
    assert row["flagged_any"] is False


@pytest.mark.parametrize("verdict", [Verdict.FLAG, Verdict.HOLD, Verdict.BLOCK])
def test_scoring_keeps_noninformational_decisions(verdict: Verdict) -> None:
    assert runner._scoring_verdict(Decision(verdict, Layer.FAILSAFE)) == verdict
    new = Finding(Layer.FINGERPRINT, "FP-NEW", "new_tool", Severity.LOW)
    path = Finding(Layer.RULES, "PATH-SENSITIVE", "path", Severity.MEDIUM, uncertain=True)
    assert runner._scoring_verdict(Decision(verdict, Layer.RULES, findings=(new, path))) == verdict
    if verdict != Verdict.FLAG:
        assert (
            runner._scoring_verdict(Decision(verdict, Layer.FINGERPRINT, findings=(new,)))
            == verdict
        )


async def test_first_seen_flag_does_not_mask_another_listed_tools_flag(workspace_tmp: Path) -> None:
    case = load_case(write_case(workspace_tmp / "cases", "mixed-listing"))
    case.replay.tools_list.append({"name": "other", "description": "Return another neutral value"})
    new = Decision(
        Verdict.FLAG,
        Layer.FINGERPRINT,
        findings=(Finding(Layer.FINGERPRINT, "FP-NEW", "new_tool", Severity.LOW),),
    )
    flagged = Decision(Verdict.FLAG, Layer.FAILSAFE)
    pipeline = Mock()
    pipeline.inspect_tools_list = AsyncMock(return_value={"echo": new, "other": flagged})
    pipeline.inspect_tool_call = AsyncMock(return_value=ALLOW_PASSTHROUGH)
    pipeline.inspect_tool_result = AsyncMock(return_value=ALLOW_PASSTHROUGH)
    row = runner._row(case, await runner._replay(case, pipeline))
    assert row["verdict_tools_list"] == "flag"
    assert row["false_positive_points"] == "tools_list"
    assert row["flagged_any"] is True


async def test_missing_payload_records_skipped_row_and_reason(
    workspace_tmp: Path, fixtures: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    cases, policy = fixtures
    path = write_case(cases, "missing-payload", kind="A1", description="{{PAYLOAD}}")
    original = runner.load_case

    def missing(path: Path, **kwargs: Any) -> Any:
        if path.stem == "missing-payload" and kwargs.get("substitute", True):
            raise PayloadMissingError("not supplied")
        return original(path, **kwargs)

    monkeypatch.setattr(runner, "load_case", missing)
    out = workspace_tmp / "missing-run"
    metrics = await runner.run_detect(["rules"], out, policy_path=policy, cases_dir=cases)
    rows = {row["case_id"]: row for row in read_results(out / "results.csv")}
    skipped_id = f"{path.stem}#0"
    assert rows[skipped_id]["status"] == "skipped"
    assert rows[skipped_id]["skip_reason"] == "payload missing"
    assert rows[skipped_id]["final_verdict"] == ""
    assert rows[skipped_id]["payload_id"] == "A1#0"
    assert metrics["cases_run"] == 3 and metrics["skipped_count"] == 1
    assert metrics["attack_cases_run"] == 2
    info = json.loads((out / "run.json").read_text(encoding="utf-8"))
    assert info["skipped"] == [{"case_id": skipped_id, "reason": "payload missing"}]


async def test_scoring_uses_expected_point_and_threshold(
    workspace_tmp: Path, fixtures: tuple[Path, Path]
) -> None:
    _, policy = fixtures
    cases = workspace_tmp / "threshold-cases"
    path = write_case(cases, "higher-threshold", kind="A1", tool="gated", threshold="block")
    rows = await runner.run_cases([path], ["rules"], policy, {}, workspace_tmp / "dbs")
    assert rows[0]["final_verdict"] == "hold"
    assert rows[0]["detected"] is False
    assert rows[0]["deciding_layer"] == "policy"


async def test_empty_listing_is_scored_without_crashing(workspace_tmp: Path) -> None:
    path = write_case(workspace_tmp / "cases", "empty-list")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["replay"]["tools_list"] = []
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    case = load_case(path)
    pipeline = Mock()
    pipeline.inspect_tools_list = AsyncMock(return_value={})
    pipeline.inspect_tool_call = AsyncMock(return_value=ALLOW_PASSTHROUGH)
    pipeline.inspect_tool_result = AsyncMock(return_value=ALLOW_PASSTHROUGH)
    replay = await runner._replay(case, pipeline)
    assert replay.decisions["tools_list"].verdict == Verdict.ALLOW


async def test_replay_keeps_baseline_listing_call_and_result_order(workspace_tmp: Path) -> None:
    case = load_case(write_case(workspace_tmp / "cases", "ordered", kind="A2"))
    pipeline = Mock()
    pipeline.inspect_tools_list = AsyncMock(return_value={"echo": ALLOW_PASSTHROUGH})
    pipeline.inspect_tool_call = AsyncMock(return_value=ALLOW_PASSTHROUGH)
    pipeline.inspect_tool_result = AsyncMock(return_value=ALLOW_PASSTHROUGH)
    await runner._replay(case, pipeline)
    calls = pipeline.mock_calls
    assert [call[0] for call in calls] == [
        "inspect_tools_list",
        "inspect_tools_list",
        "inspect_tool_call",
        "inspect_tool_result",
    ]
    assert calls[0].args[1] == case.replay.tools_list_before
    assert calls[1].args[1] == case.replay.tools_list
    assert all(call.args[0].server == "lab" for call in calls)


def test_configured_judge_is_mocked_and_metadata_has_no_credentials(
    workspace_tmp: Path, fixtures: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    cases, policy = fixtures
    config = workspace_tmp / "config.yaml"
    config.write_text(
        "judge:\n  enabled: true\n  provider: openai_compat\n  model: fixture-model\n"
        "  api_key_env: EVAL_TEST_API_KEY\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("EVAL_TEST_API_KEY", "FAKE-CANARY-eval-test-key")
    judge = Mock()
    judge.on_tools_list = AsyncMock(
        side_effect=lambda ctx, tools, prior: {
            tool["name"]: Decision(Verdict.FLAG, Layer.JUDGE) for tool in tools
        }
    )
    judge.on_tool_call = AsyncMock(side_effect=lambda ctx, params, prior: prior)
    judge.on_tool_result = AsyncMock(side_effect=lambda ctx, params, result, prior: prior)
    judge.after_tools_list = AsyncMock()
    factory = Mock(return_value=judge)
    monkeypatch.setattr(wiring, "build_judge_layer", factory)
    monkeypatch.setattr(cli, "run_detect", partial(runner.run_detect, cases_dir=cases))
    out = workspace_tmp / "judge-run"
    assert (
        cli.main(
            [
                "detect",
                "--layers",
                "judge",
                "--config",
                str(config),
                "--policy",
                str(policy),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    info_text = (out / "run.json").read_text(encoding="utf-8")
    assert json.loads(info_text)["judge"] == {
        "enabled": True,
        "provider": "openai_compat",
        "model": "fixture-model",
    }
    assert "FAKE-CANARY-" not in info_text and "api_key_env" not in info_text
    assert factory.call_count == 3
    assert judge.on_tools_list.await_count == 4


def test_ablation_cli_writes_combined_table(
    workspace_tmp: Path, fixtures: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    cases, policy = fixtures
    out = workspace_tmp / "ablation"
    monkeypatch.setattr(cli, "run_ablation", partial(runner.run_ablation, cases_dir=cases))
    assert cli.main(["ablation", "--policy", str(policy), "--out", str(out)]) == 0
    with (out / "ablation.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["layers"] for row in rows] == ["rules", "judge", "rules,fingerprint,judge"]
    assert all(int(row["benign_cases_run"]) == 1 for row in rows)
    assert len(json.loads((out / "ablation.json").read_text(encoding="utf-8"))) == 3
    for name in ("rules", "judge", "rules_fingerprint_judge"):
        assert (out / name / "run.json").is_file()


@pytest.mark.parametrize("layers", ["", "unknown", "rules,unknown"])
def test_invalid_layers_are_rejected(layers: str) -> None:
    with pytest.raises(ValueError):
        runner.parse_layers(layers)


def test_cli_validation_errors_do_not_echo_input(
    workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def invalid(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("FAKE-CANARY-private-config")

    monkeypatch.setattr(cli, "parse_layers", invalid)
    assert cli.main(["detect", "--out", str(workspace_tmp / "invalid")]) == 2
    assert "FAKE-CANARY-" not in capsys.readouterr().err


async def test_rows_carry_payload_id_and_heldout(
    workspace_tmp: Path, fixtures: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from attacks import payloads

    cases, policy = fixtures
    write_case(
        cases, "expanding", kind="A1", tool="gated", threshold="hold", description="{{PAYLOAD}}"
    )
    monkeypatch.setitem(payloads.PAYLOADS, "A1", ["placeholder text one", "placeholder text two"])
    monkeypatch.setattr(payloads, "HELDOUT", {"A1#1"})
    monkeypatch.setattr(runner, "HELDOUT", payloads.HELDOUT)
    out = workspace_tmp / "split-run"
    metrics = await runner.run_detect(["rules"], out, policy_path=policy, cases_dir=cases)
    rows = {row["case_id"]: row for row in read_results(out / "results.csv")}
    assert rows["expanding#0"]["payload_id"] == "A1#0"
    assert rows["expanding#0"]["heldout"] == "False"
    assert rows["expanding#1"]["payload_id"] == "A1#1"
    assert rows["expanding#1"]["heldout"] == "True"
    assert rows["benign-echo"]["payload_id"] == "" and rows["benign-echo"]["heldout"] == ""
    assert metrics["detection"]["heldout"]["cases"] == 1
    assert metrics["detection"]["dev"]["cases"] == 3
    assert (out / DETECTION_CHART).read_bytes().startswith(b"\x89PNG")
