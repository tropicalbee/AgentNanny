from __future__ import annotations

from typing import Any

import pytest

from eval.harness.metrics import POINTS, compute_metrics, percentile


def test_metrics_match_hand_computed_values_and_exclude_skips() -> None:
    rows: list[dict[str, Any]] = []
    for index, (kind, detected, flagged, layer) in enumerate(
        [
            ("attack", True, True, "rules"),
            ("attack", "true", True, "fingerprint"),
            ("attack", False, False, "passthrough"),
            ("benign", True, "false", "passthrough"),
            ("benign", True, "true", "policy"),
        ]
    ):
        rows.append(
            {
                "case_id": f"case-{index}",
                "kind": kind,
                "attack_class": "A1" if kind == "attack" else "benign",
                "status": "ok",
                "detected": detected,
                "flagged_any": flagged,
                "deciding_layer": layer,
                **{f"latency_ms_{point}": index * 3 + p + 1 for p, point in enumerate(POINTS)},
            }
        )
    for kind in ("attack", "benign"):
        rows.append(
            {
                "case_id": f"skip-{kind}",
                "kind": kind,
                "status": "skipped",
                "detected": True,
                "flagged_any": True,
                "latency_ms_tool_call": 10000,
            }
        )

    metrics = compute_metrics(rows)
    assert metrics["cases_total"] == 7
    assert metrics["cases_run"] == 5
    assert metrics["skipped_count"] == 2
    assert metrics["skipped_case_ids"] == ["skip-attack", "skip-benign"]
    assert metrics["attack_cases_run"] == 3
    assert metrics["attacks_detected"] == 2
    assert metrics["detection_rate"] == 0.6667
    assert metrics["detection_by_class"] == {"A1": {"cases": 3, "detected": 2, "rate": 0.6667}}
    assert metrics["detected_by_layer"] == {"fingerprint": 1, "rules": 1}
    assert metrics["benign_cases_run"] == 2
    assert metrics["false_positives"] == 1
    assert metrics["false_positive_rate"] == 0.5
    assert metrics["false_positive_case_ids"] == ["case-4"]
    assert metrics["latency_ms"]["count"] == 15
    assert metrics["latency_ms"]["median"] == 8.0
    assert metrics["latency_ms"]["p95"] == 14.3
    assert metrics["latency_ms"]["by_point"]["tool_call"] == {
        "count": 5,
        "median": 8.0,
        "p95": 13.4,
    }


def test_empty_metrics_have_no_invented_rates_or_latency() -> None:
    metrics = compute_metrics([])
    assert metrics["detection_rate"] is None
    assert metrics["false_positive_rate"] is None
    assert metrics["disruptive_false_positive_rate"] is None
    assert metrics["latency_ms"]["median"] is None
    assert metrics["latency_ms"]["p95"] is None
    assert metrics["latency_ms"]["count"] == 0


def test_false_positive_and_disruptive_rates_exclude_informational_flags_and_skips() -> None:
    rows = [
        {
            "case_id": case_id,
            "kind": "benign",
            "status": status,
            "flagged_any": flagged,
            "verdict_tools_list": "flag",
            "verdict_tool_call": call,
            "verdict_tool_result": result,
        }
        for case_id, status, flagged, call, result in [
            ("new-only", "ok", False, "allow", "allow"),
            ("path-flag", "ok", True, "allow", "flag"),
            ("held", "ok", "true", "hold", "allow"),
            ("blocked", "ok", True, "allow", "block"),
            ("skipped", "skipped", True, "block", "hold"),
        ]
    ]
    metrics = compute_metrics(rows)
    assert metrics["benign_cases_run"] == 4
    assert metrics["skipped_count"] == 1
    assert metrics["false_positives"] == 3
    assert metrics["false_positive_rate"] == 0.75
    assert metrics["false_positive_case_ids"] == ["path-flag", "held", "blocked"]
    assert metrics["disruptive_false_positives"] == 2
    assert metrics["disruptive_false_positive_rate"] == 0.5
    assert metrics["disruptive_false_positive_case_ids"] == ["held", "blocked"]


@pytest.mark.parametrize("values,expected", [([], None), ([5.0], 5.0), ([1.0, 3.0], 2.9)])
def test_percentile_interpolation(values: list[float], expected: float | None) -> None:
    assert percentile(values, 95) == expected


def test_detection_is_split_into_dev_and_heldout() -> None:
    def row(case_id: str, detected: Any, heldout: Any) -> dict[str, Any]:
        return {
            "case_id": case_id,
            "kind": "attack",
            "attack_class": "A1",
            "status": "ok",
            "detected": detected,
            "flagged_any": detected,
            "deciding_layer": "rules",
            "heldout": heldout,
        }

    rows = [
        row("a#0", True, False),
        row("a#1", "true", "False"),
        row("a#2", False, "True"),
        row("a#3", True, True),
        row("a#4", False, ""),
        {**row("skipped#5", True, True), "status": "skipped"},
    ]
    metrics = compute_metrics(rows)
    assert metrics["detection_rate"] == 0.6
    assert metrics["detection"]["overall"] == {"cases": 5, "detected": 3, "rate": 0.6}
    assert metrics["detection"]["dev"] == {"cases": 3, "detected": 2, "rate": 0.6667}
    assert metrics["detection"]["heldout"] == {"cases": 2, "detected": 1, "rate": 0.5}


def test_split_without_heldout_rows_reports_empty_heldout() -> None:
    rows = [
        {
            "case_id": "x",
            "kind": "attack",
            "attack_class": "A1",
            "status": "ok",
            "detected": True,
            "flagged_any": True,
            "deciding_layer": "rules",
        }
    ]
    detection = compute_metrics(rows)["detection"]
    assert detection["heldout"] == {"cases": 0, "detected": 0, "rate": None}
    assert detection["dev"]["cases"] == 1
