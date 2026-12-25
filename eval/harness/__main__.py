"""Command line: python -m eval.harness {detect,ablation,harm,charts}."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from yaml import YAMLError

from agentnanny.detect.judge.settings import JudgeConfigError
from eval.harness.charts import make_charts
from eval.harness.harm import DEFAULT_CASES, DEFAULT_MODELS, run_harm
from eval.harness.runner import DEFAULT_POLICY, parse_layers, run_ablation, run_detect


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m eval.harness")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--out", type=Path, required=True, help="run output folder")
        p.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
        p.add_argument(
            "--config",
            type=Path,
            default=None,
            help="agentnanny.yaml whose judge: block is used (judge is disabled without it)",
        )

    detect = sub.add_parser("detect", help="replay cases through the detection pipeline")
    detect.add_argument("--layers", default="rules,fingerprint,judge")
    common(detect)
    ablation = sub.add_parser("ablation", help="rules, judge, and all layers in one table")
    common(ablation)
    harm = sub.add_parser("harm", help="run attack cases with real models in Docker")
    harm.add_argument("--models", type=Path, default=DEFAULT_MODELS)
    harm.add_argument("--runs", type=int, default=1)
    harm.add_argument("--cases", default=",".join(DEFAULT_CASES))
    harm.add_argument("--out", type=Path, required=True, help="run output folder")
    harm.add_argument("--dry-run", action="store_true")
    charts = sub.add_parser("charts", help="regenerate charts from a run folder's results.csv")
    charts.add_argument("run_dir", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "charts":
            for path in make_charts(args.run_dir):
                print(path)
        elif args.command == "harm":
            return run_harm(
                args.models,
                args.out,
                runs=args.runs,
                case_ids=[c.strip() for c in args.cases.split(",") if c.strip()],
                dry_run=args.dry_run,
            )
        elif args.command == "detect":
            layers = parse_layers(args.layers)
            metrics = asyncio.run(
                run_detect(layers, args.out, policy_path=args.policy, config_path=args.config)
            )
            print(json.dumps(metrics, indent=2))
        else:
            table = asyncio.run(
                run_ablation(args.out, policy_path=args.policy, config_path=args.config)
            )
            print(json.dumps(table, indent=2))
    except JudgeConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError, YAMLError):
        print("error: invalid or unreadable evaluation input or configuration", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
