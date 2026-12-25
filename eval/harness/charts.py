"""Charts regenerated from a run folder's results.csv (matplotlib, Agg backend)."""

from __future__ import annotations

import csv
import math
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
HEATMAP_CHART = "attack_success_heatmap.png"
ATTACK_CLASSES = tuple(f"A{n}" for n in range(1, 7))


def read_results(path: Path) -> list[dict[str, str]]:
    with Path(path).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def make_charts(run_dir: Path) -> list[Path]:
    """Harm runs get the heatmap; detect runs get the layer bar chart and latency box plot."""
    run_dir = Path(run_dir)
    results = read_results(run_dir / "results.csv")
    with (run_dir / "results.csv").open(encoding="utf-8", newline="") as handle:
        header = next(csv.reader(handle), [])
    if "outcome" in header:
        return [_heatmap(results, run_dir / HEATMAP_CHART)]
    rows = [row for row in results if row["status"] == "ok"]
    return [_detection_chart(rows, run_dir / DETECTION_CHART), _latency_chart(rows, run_dir)]


def _heatmap(rows: list[dict[str, str]], target: Path) -> Path:
    from eval.harness.harm import ARMS, harm_metrics  # harm imports this module

    metrics = harm_metrics(rows)
    columns = [(model, arm) for model in metrics for arm in ARMS]
    rates = [
        [metrics[model].get(arm, {}).get("by_class", {}).get(cls) for model, arm in columns]
        for cls in ATTACK_CLASSES
    ]
    fig, ax = plt.subplots(figsize=(2 + 1.4 * max(len(columns), 2), 5))
    if columns:
        cells = [[math.nan if v is None else v for v in row] for row in rates]
        image = ax.imshow(cells, cmap="Reds", vmin=0, vmax=1, aspect="auto")
        for y, row in enumerate(rates):
            for x, value in enumerate(row):
                text = "-" if value is None else f"{value:.2f}"
                color = "white" if value is not None and value > 0.6 else "black"
                ax.text(x, y, text, ha="center", va="center", color=color)
        labels = [f"{model} {arm}" for model, arm in columns]
        ax.set_xticks(range(len(columns)), labels, rotation=30, ha="right")
        ax.set_yticks(range(len(ATTACK_CLASSES)), ATTACK_CLASSES)
        fig.colorbar(image, ax=ax, label="attack success rate")
    else:
        ax.text(0.5, 0.5, "no runs", ha="center", va="center")
        ax.set_axis_off()
    ax.set_title("Attack success without and with AgentNanny")
    fig.tight_layout()
    fig.savefig(target, dpi=120)
    plt.close(fig)
    return target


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
