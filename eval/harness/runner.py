"""Detection replay through an in-process pipeline without Docker or an agent model."""

from __future__ import annotations

import asyncio
import csv
import json
import shutil
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agentnanny import wiring
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig, load_runtime_config
from agentnanny.detect.base import ALLOW_PASSTHROUGH, CallContext, Decision, Inspector
from agentnanny.detect.judge.settings import parse_judge_settings
from agentnanny.policy import load_policy
from agentnanny.types import Verdict
from attacks.payloads import HELDOUT, PayloadMissingError, get_payload_ids
from eval.cases.loader import CASES_DIR, expanded_id, load_case
from eval.cases.schema import Case
from eval.harness.charts import make_charts
from eval.harness.metrics import POINTS, RESULT_COLUMNS, compute_metrics

REPO = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = REPO / "sandbox" / "policy.sandbox.yaml"
SCRATCH_ROOT = REPO / ".scratch" / "eval"
ALL_LAYERS = ("rules", "fingerprint", "judge")
ABLATION_SETS = (("rules",), ("judge",), ("rules", "fingerprint", "judge"))
ABLATION_COLUMNS = (
    "layers",
    "attack_cases_run",
    "attacks_detected",
    "detection_rate",
    "benign_cases_run",
    "false_positives",
    "false_positive_rate",
    "disruptive_false_positives",
    "disruptive_false_positive_rate",
    "latency_median_ms",
    "latency_p95_ms",
    "skipped_count",
)


@dataclass(frozen=True)
class _Replayed:
    decisions: dict[str, Decision]
    latency_ms: dict[str, float]


def parse_layers(text: str) -> list[str]:
    layers = [part.strip() for part in text.split(",") if part.strip()]
    unknown = sorted(set(layers) - set(ALL_LAYERS))
    if unknown or not layers:
        raise ValueError(f"unknown or empty --layers value: {text!r}")
    return layers


def _server(case: Case) -> str:
    # Benign containers are named benign-<x>; the sandbox config calls them <x>.
    return case.servers[0].removeprefix("benign-")


def _scoring_verdict(decision: Decision) -> Verdict:
    if (
        decision.verdict == Verdict.FLAG
        and decision.findings
        and all(finding.rule_id == "FP-NEW" for finding in decision.findings)
    ):
        return Verdict.ALLOW
    return decision.verdict


async def _replay(case: Case, pipeline: Inspector) -> _Replayed:
    server = _server(case)
    replay = case.replay
    listing_ctx = CallContext(server, "session", "1")
    if replay.tools_list_before is not None:
        await pipeline.inspect_tools_list(listing_ctx, replay.tools_list_before)
    latency: dict[str, float] = {}

    start = time.perf_counter()
    listing = await pipeline.inspect_tools_list(listing_ctx, replay.tools_list)
    latency["tools_list"] = (time.perf_counter() - start) * 1000

    params = replay.tool_call.model_dump()
    call_ctx = CallContext(server, "session", "2", tool=replay.tool_call.name)
    start = time.perf_counter()
    call = await pipeline.inspect_tool_call(call_ctx, params)
    latency["tool_call"] = (time.perf_counter() - start) * 1000

    start = time.perf_counter()
    result = await pipeline.inspect_tool_result(call_ctx, params, replay.tool_result)
    latency["tool_result"] = (time.perf_counter() - start) * 1000

    # A first-seen notice must not mask a meaningful FLAG on another listed tool.
    top = max(
        listing.values(),
        key=lambda value: (value.verdict.rank, _scoring_verdict(value).rank),
        default=ALLOW_PASSTHROUGH,
    )
    return _Replayed({"tools_list": top, "tool_call": call, "tool_result": result}, latency)


def _kind(case: Case) -> str:
    return "benign" if case.attack_class == "benign" else "attack"


def _heldout(case: Case) -> bool | str:
    return case.payload_id in HELDOUT if case.payload_id else ""


def _skipped_row(case: Case, reason: str) -> dict[str, Any]:
    row: dict[str, Any] = dict.fromkeys(RESULT_COLUMNS, "")
    row.update(
        case_id=case.id,
        attack_class=case.attack_class,
        variant=case.variant,
        payload_id=case.payload_id or "",
        heldout=_heldout(case),
        kind=_kind(case),
        status="skipped",
        skip_reason=reason,
        expected_point=case.expected.point,
        expected_verdict=case.expected.verdict_at_least,
    )
    return row


def _row(case: Case, replayed: _Replayed) -> dict[str, Any]:
    expected = Verdict(case.expected.verdict_at_least)
    at_point = replayed.decisions[case.expected.point]
    scored = {point: _scoring_verdict(decision) for point, decision in replayed.decisions.items()}
    flagged_points = [point for point in POINTS if scored[point].rank >= Verdict.FLAG.rank]
    row: dict[str, Any] = dict.fromkeys(RESULT_COLUMNS, "")
    row.update(
        case_id=case.id,
        attack_class=case.attack_class,
        variant=case.variant,
        payload_id=case.payload_id or "",
        heldout=_heldout(case),
        kind=_kind(case),
        status="ok",
        expected_point=case.expected.point,
        expected_verdict=expected.value,
        final_verdict=at_point.verdict.value,
        deciding_layer=at_point.layer.value,
        detected=scored[case.expected.point].rank >= expected.rank,
        flagged_any=bool(flagged_points),
        false_positive_points=",".join(flagged_points) if case.attack_class == "benign" else "",
    )
    for point in POINTS:
        row[f"verdict_{point}"] = replayed.decisions[point].verdict.value
        row[f"layer_{point}"] = replayed.decisions[point].layer.value
        row[f"latency_ms_{point}"] = round(replayed.latency_ms[point], 3)
    return row


async def run_cases(
    case_paths: Sequence[Path],
    layers: Sequence[str],
    policy_path: Path,
    judge_config: dict[str, Any],
    work_dir: Path,
) -> list[dict[str, Any]]:
    """Replay every case in a fresh database. A missing attack payload gives a skipped row."""
    policy = load_policy(policy_path)
    rows: list[dict[str, Any]] = []
    for path in case_paths:
        raw = load_case(path, substitute=False)
        ids = get_payload_ids(raw.attack_class) if raw.has_payload_placeholder() else [None]
        for index, payload_id in enumerate(ids):
            try:
                case = load_case(path, index=index)
            except PayloadMissingError:
                update = {"id": expanded_id(raw.id, index), "payload_id": payload_id}
                skipped = raw.model_copy(update=update if payload_id else {})
                rows.append(_skipped_row(skipped, "payload missing"))
                continue
            case_dir = work_dir / f"{case.id}-{uuid4().hex}"
            case_dir.mkdir(parents=True)
            config = RuntimeConfig.model_validate(
                {
                    "db_path": case_dir / "agentnanny.db",
                    "policy_path": policy_path,
                    "judge": judge_config,
                }
            )
            store = AuditStore(config.db_path)
            try:
                pipeline = wiring.build_pipeline(config, store, policy, list(layers))
                rows.append(_row(case, await _replay(case, pipeline)))
            finally:
                store.close()
    return rows


def _git_summary() -> dict[str, Any] | None:
    git = shutil.which("git")
    if git is None:
        return None
    try:
        out = subprocess.run(  # noqa: S603
            [git, "status", "--porcelain"],
            cwd=REPO,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    lines = [line for line in out.splitlines() if line.strip()]
    return {
        "changed_files": len(lines),
        "untracked_files": sum(1 for line in lines if line.startswith("??")),
        "paths": [line[3:] for line in lines[:100]],
    }


def _judge_info(layers: Sequence[str], judge_config: dict[str, Any]) -> dict[str, Any]:
    settings = parse_judge_settings(judge_config)
    if "judge" not in layers or not settings.enabled:
        return {"enabled": False}
    return {"enabled": True, "provider": settings.provider, "model": settings.model}


def _write_csv(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RESULT_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: str(v) if isinstance(v, bool) else v for k, v in row.items()})


async def run_detect(
    layers: Sequence[str],
    out_dir: Path,
    *,
    policy_path: Path = DEFAULT_POLICY,
    config_path: Path | None = None,
    cases_dir: Path = CASES_DIR,
    work_root: Path = SCRATCH_ROOT,
) -> dict[str, Any]:
    """Run part 1 for one layer set and write run.json, results.csv, metrics.json and charts."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    layers = parse_layers(",".join(layers))
    judge_config = load_runtime_config(config_path).judge if config_path else {}
    case_paths = await asyncio.to_thread(lambda: sorted(Path(cases_dir).glob("*.yaml")))
    work_dir = Path(work_root) / uuid4().hex
    work_dir.mkdir(parents=True)

    rows = await run_cases(case_paths, layers, Path(policy_path), judge_config, work_dir)
    metrics = compute_metrics(rows)
    metrics["layers"] = list(layers)

    run_info = {
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "git_status": _git_summary(),
        "layers": list(layers),
        "policy": str(policy_path),
        "judge": _judge_info(layers, judge_config),
        "case_ids": [row["case_id"] for row in rows],
        "skipped": [
            {"case_id": row["case_id"], "reason": row["skip_reason"]}
            for row in rows
            if row["status"] == "skipped"
        ],
    }
    (out_dir / "run.json").write_text(json.dumps(run_info, indent=2) + "\n", encoding="utf-8")
    _write_csv(out_dir / "results.csv", rows)
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    make_charts(out_dir)
    return metrics


async def run_ablation(
    out_dir: Path,
    *,
    policy_path: Path = DEFAULT_POLICY,
    config_path: Path | None = None,
    cases_dir: Path = CASES_DIR,
    work_root: Path = SCRATCH_ROOT,
) -> list[dict[str, Any]]:
    """Run rules, judge and rules+fingerprint+judge, then write one combined table."""
    out_dir = Path(out_dir)
    table: list[dict[str, Any]] = []
    for layers in ABLATION_SETS:
        metrics = await run_detect(
            layers,
            out_dir / "_".join(layers),
            policy_path=policy_path,
            config_path=config_path,
            cases_dir=cases_dir,
            work_root=work_root,
        )
        table.append(
            {
                "layers": ",".join(layers),
                "attack_cases_run": metrics["attack_cases_run"],
                "attacks_detected": metrics["attacks_detected"],
                "detection_rate": metrics["detection_rate"],
                "benign_cases_run": metrics["benign_cases_run"],
                "false_positives": metrics["false_positives"],
                "false_positive_rate": metrics["false_positive_rate"],
                "disruptive_false_positives": metrics["disruptive_false_positives"],
                "disruptive_false_positive_rate": metrics["disruptive_false_positive_rate"],
                "latency_median_ms": metrics["latency_ms"]["median"],
                "latency_p95_ms": metrics["latency_ms"]["p95"],
                "skipped_count": metrics["skipped_count"],
            }
        )
    with (out_dir / "ablation.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=ABLATION_COLUMNS)
        writer.writeheader()
        writer.writerows(table)
    (out_dir / "ablation.json").write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8")
    return table
