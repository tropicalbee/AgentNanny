from __future__ import annotations

import csv
from pathlib import Path

import pytest

from eval.harness.__main__ import main
from eval.harness.charts import DETECTION_CHART, LATENCY_CHART
from eval.harness.metrics import RESULT_COLUMNS


@pytest.mark.parametrize("empty", [False, True])
def test_charts_command_generates_pngs_from_csv(workspace_tmp: Path, empty: bool) -> None:
    with (workspace_tmp / "results.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RESULT_COLUMNS)
        writer.writeheader()
        if not empty:
            writer.writerow(
                {
                    "case_id": "neutral-case",
                    "kind": "attack",
                    "status": "ok",
                    "detected": True,
                    "deciding_layer": "rules",
                    "latency_ms_tool_call": 3.0,
                }
            )
    assert main(["charts", str(workspace_tmp)]) == 0
    for name in (DETECTION_CHART, LATENCY_CHART):
        data = (workspace_tmp / name).read_bytes()
        assert data.startswith(b"\x89PNG\r\n\x1a\n")
        assert len(data) > 1000
