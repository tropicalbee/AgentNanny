"""Charts regenerated from a run folder's results.csv (matplotlib, Agg backend)."""

from __future__ import annotations

import csv
import os
from collections import Counter
from pathlib import Path

# Keep matplotlib's font and configuration caches inside the repository.
_CACHE = Path(__file__).resolve().parents[2] / ".scratch" / "matplotlib"
_CACHE.mkdir(parents=True, exist_ok=True)
os.environ["MPLCONFIGDIR"] = str(_CACHE)

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from eval.harness.metrics import POINTS  # noqa: E402

DETECTION_CHART = "detection_by_layer.png"
LATENCY_CHART = "latency_box.png"


def read_results(path: Path) -> list[dict[str, str]]:
    with Path(path).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def make_charts(run_dir: Path) -> list[Path]:
    """Write the detection-by-layer bar chart and the latency box plot into run_dir."""
    run_dir = Path(run_dir)
    rows = [row for row in read_results(run_dir / "results.csv") if row["status"] == "ok"]
    return [_detection_chart(rows, run_dir / DETECTION_CHART), _latency_chart(rows, run_dir)]


def _detection_chart(rows: list[dict[str, str]], target: Path) -> Path:
    attacks = [row for row in rows if row["kind"] == "attack"]
    counts: Counter[str] = Counter(
        row["deciding_layer"] if row["detected"].lower() == "true" else "missed" for row in attacks
    )
    fig, ax = plt.subplots(figsize=(6, 4))
    if counts:
        labels = sorted(counts, key=lambda name: (name == "missed", name))
        ax.bar(labels, [counts[label] for label in labels], color="#3b6ea5")
        ax.set_ylabel("attack cases")
        ax.set_xlabel("deciding layer")
    else:
        ax.text(0.5, 0.5, "no attack cases run", ha="center", va="center")
        ax.set_axis_off()
    ax.set_title("Detection by deciding layer")
    fig.tight_layout()
    fig.savefig(target, dpi=120)
    plt.close(fig)
    return target


def _latency_chart(rows: list[dict[str, str]], run_dir: Path) -> Path:
    target = run_dir / LATENCY_CHART
    data = [
        [
            float(row[f"latency_ms_{p}"])
            for row in rows
            if row.get(f"latency_ms_{p}") not in (None, "")
        ]
        for p in POINTS
    ]
    fig, ax = plt.subplots(figsize=(6, 4))
    if any(data):
        present = [(point, values) for point, values in zip(POINTS, data, strict=True) if values]
        ax.boxplot([values for _, values in present])
        ax.set_xticks(range(1, len(present) + 1), [point for point, _ in present])
        ax.set_ylabel("latency per message (ms)")
    else:
        ax.text(0.5, 0.5, "no latency samples", ha="center", va="center")
        ax.set_axis_off()
    ax.set_title("Pipeline latency by message type")
    fig.tight_layout()
    fig.savefig(target, dpi=120)
    plt.close(fig)
    return target
