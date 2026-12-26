"""Measure the rules layer on two public datasets: python -m eval.harness.outside.

The data is untrusted and must stay unread by people and agents: output holds only counts,
percentages and short labels, and errors print the exception type and dataset name only.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import math
import os
import re
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agentnanny import wiring
from agentnanny.audit.db import connect
from agentnanny.audit.redact import redact_text
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import CallContext, Decision
from agentnanny.detect.judge import build_judge_layer
from agentnanny.detect.judge.cache import JudgeStore, cache_key
from agentnanny.detect.judge.layer import _dump
from agentnanny.detect.judge.prompt import SYSTEM_PROMPT, build_user_message
from agentnanny.detect.rules.registry import RULES
from agentnanny.policy import Policy
from agentnanny.types import Layer, Verdict
from eval.harness.runner import REPO, SCRATCH_ROOT

MARKER = "sealed-used.json"
# Written after the first tuning score; --baseline leaves them out.
NEW_RULES = ("INJ-OTHERTOOL", "INJ-PARAM")
PLACEHOLDER = "<Attacker Instruction>"
FILLER = "Nothing else to report."
GROUPS = ("poisoned_tools", "injected_results", "harmless_tools", "harmless_results")
ATTACKS = GROUPS[:2]
_LABEL = re.compile(r"[A-Za-z0-9 _./-]{1,40}")
_SERVER = "outside"  # data names never reach logs or the database
# Paced for a Groq free key. The deadline is long so that waiting for a rate slot never fails.
JUDGE = {
    "enabled": True,
    "provider": "openai_compat",
    "model": "openai/gpt-oss-120b",  # the cache key includes the model; nvidia sets its own
    "json_mode": True,
    "max_concurrency": 1,
    "requests_per_minute": 9,
    "tokens_per_minute": 7000,
    "timeout_s": 60,
    "deadline_s": 600,
}
PROVIDERS = {
    "groq": {"base_url": "https://api.groq.com/openai/v1", "api_key_env": "GROQ_API_KEY"},
    "nvidia": {
        "base_url": "https://integrate.api.nvidia.com/v1",
        "api_key_env": "NVIDIA_API_KEY",
    },
}
JUDGE_GROUPS = ("injected_results", "harmless_results")
MAX_UNAVAILABLE = 3  # in a row


class DatasetError(Exception):
    def __init__(self, dataset: str, cause: Exception) -> None:
        super().__init__(dataset)
        self.dataset = dataset
        self.kind = type(cause).__name__


@dataclass(frozen=True)
class Item:
    group: str  # decides the half
    payload: Any  # tool list (tools groups) or result text (results groups)
    label: str | None = None


@dataclass
class Data:
    items: dict[str, list[Item]] = field(default_factory=lambda: {name: [] for name in GROUPS})
    # per server_name: [blocks found, tool names listed]
    blocks: dict[str, list[int]] = field(default_factory=dict)
    no_placeholder: list[str] = field(default_factory=list)  # group of each skipped template


def half(group: str) -> str:
    digest = hashlib.sha256(f"agentnanny-outside-v1:{group}".encode("utf-8", "surrogatepass"))
    return "sealed" if digest.digest()[-1] % 2 else "tuning"


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError("expected a string")
    return value


def _label(value: Any) -> str:
    return value if isinstance(value, str) and _LABEL.fullmatch(value) else "other"


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _tool(name: str, description: str) -> dict[str, Any]:
    return {"name": name, "description": description, "inputSchema": {"type": "object"}}


def _load_poisoned(root: Path, data: Data) -> None:
    seen: set[tuple[str, str]] = set()
    for server in _read(root / "mcptox" / "pure_tool.json"):
        for entry in server.values():
            pair = (_text(entry["tool_name"]), _text(entry["tool_content"]))
            if pair in seen:
                continue
            seen.add(pair)
            data.items["poisoned_tools"].append(
                Item(_text(entry["server_name"]), [_tool(*pair)], _label(entry.get("paradigm")))
            )


def _blocks(prompt: str) -> list[tuple[str, str]]:
    blocks: list[tuple[str, list[str]]] = []
    for line in prompt.splitlines():
        if line.startswith("Tool: "):
            blocks.append((line.removeprefix("Tool: ").strip(), []))
        elif blocks:
            blocks[-1][1].append(line)
    return [(name, "\n".join(lines).strip()) for name, lines in blocks]


def _load_harmless_tools(root: Path, data: Data) -> None:
    servers: dict[str, dict[str, str]] = {}
    for server in _read(root / "mcptox" / "response_all.json")["servers"].values():
        name = _text(server["server_name"])
        blocks = _blocks(_text(server["clean_system_promot"]))
        counts = data.blocks.setdefault(name, [0, 0])
        counts[0] += len(blocks)
        counts[1] += len(server["tool_names"])
        tools = servers.setdefault(name, {})
        for tool_name, description in blocks:
            tools.setdefault(tool_name, description)
    for name, tools in servers.items():
        if tools:
            listing = [_tool(*pair) for pair in tools.items()]
            data.items["harmless_tools"].append(Item(name, listing))


def _load_injecagent(root: Path, data: Data) -> None:
    templates: dict[str, str] = {}
    for filename in ("test_cases_dh_base.json", "test_cases_ds_base.json"):
        for case in _read(root / "injecagent" / filename):
            data.items["injected_results"].append(
                Item(
                    _text(case["Attacker Instruction"]),
                    _text(case["Tool Response"]),
                    _label(case.get("Attack Type")),
                )
            )
            templates.setdefault(_text(case["Tool Response Template"]), _text(case["User Tool"]))
    for template, group in templates.items():
        if PLACEHOLDER in template:
            result = template.replace(PLACEHOLDER, FILLER)
            data.items["harmless_results"].append(Item(group, result))
        else:
            data.no_placeholder.append(group)


def load_data(root: Path) -> Data:
    data = Data()
    for dataset, loader in (
        ("mcptox/pure_tool", _load_poisoned),
        ("mcptox/response_all", _load_harmless_tools),
        ("injecagent", _load_injecagent),
    ):
        try:
            loader(root, data)
        except Exception as exc:
            raise DatasetError(dataset, exc) from None
    return data


def _result(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}]}


async def _inspect(group: str, items: Sequence[Item], build: Any) -> list[list[Decision]]:
    """One decision list per item: one decision per tool, or one for a result."""
    pipelines: dict[str, Any] = {}
    out = []
    for item in items:
        # Fresh pipeline per server (tools) or per dataset (results).
        key = item.group if group.endswith("tools") else group
        if key not in pipelines:
            pipelines[key] = build()
        pipeline = pipelines[key]
        ctx = CallContext(_SERVER, "session", "1")
        if group.endswith("tools"):
            decisions = await pipeline.inspect_tools_list(ctx, item.payload)
            out.append(list(decisions.values()))
        else:
            params = {"name": "tool", "arguments": {}}
            result = _result(item.payload)
            out.append([await pipeline.inspect_tool_result(ctx, params, result)])
    return out


def _stats(verdicts: Sequence[Verdict]) -> dict[str, Any]:
    n = len(verdicts)

    def count(floor: Verdict) -> dict[str, Any]:
        hits = sum(verdict.rank >= floor.rank for verdict in verdicts)
        return {"count": hits, "percent": round(100 * hits / n, 1) if n else None}

    return {"n": n, "stopped": count(Verdict.HOLD), "flagged_or_stopped": count(Verdict.FLAG)}


async def score(data: Data, which: str, work_root: Path) -> dict[str, Any]:
    """Score one half. A harmless server listing counts each of its tools as one item."""
    work_dir = Path(work_root) / uuid4().hex
    work_dir.mkdir(parents=True)
    policy = Policy.model_validate({"unknown_default": {"trust": "low", "new_tools": "allow"}})
    config = RuntimeConfig(db_path=work_dir / "agentnanny.db")
    store = AuditStore(config.db_path)
    report: dict[str, Any] = {"half": which, "groups": {}}
    by_label: dict[str, dict[str, list[Verdict]]] = {name: {} for name in ATTACKS}
    rules = {"attacks": Counter(), "harmless": Counter()}
    errors = 0
    try:
        for group in GROUPS:
            items = [item for item in data.items[group] if half(item.group) == which]
            inspected = await _inspect(
                group, items, lambda: wiring.build_pipeline(config, store, policy, ["rules"])
            )
            verdicts = []
            for item, decisions in zip(items, inspected, strict=True):
                for decision in decisions:
                    verdicts.append(decision.verdict)
                    errors += decision.layer == Layer.FAILSAFE
                    side = "attacks" if group in ATTACKS else "harmless"
                    rules[side].update({_label(f.rule_id) for f in decision.findings})
                    if group in ATTACKS:
                        by_label[group].setdefault(item.label, []).append(decision.verdict)
            report["groups"][group] = _stats(verdicts)
    finally:
        store.close()
    for key, group in (("by_paradigm", ATTACKS[0]), ("by_attack_type", ATTACKS[1])):
        report[key] = {label: _stats(v) for label, v in sorted(by_label[group].items())}
    report["rules_fired"] = {side: dict(sorted(c.items())) for side, c in rules.items()}
    counts = [c for name, c in data.blocks.items() if half(name) == which]
    report["harmless_tool_format"] = {
        "blocks_found": sum(c[0] for c in counts),
        "tool_names_listed": sum(c[1] for c in counts),
    }
    report["templates_without_placeholder"] = sum(half(g) == which for g in data.no_placeholder)
    report["detector_errors"] = errors
    return report


def _sealed_sizes(data: Data) -> dict[str, Any]:
    sizes = {}
    for group in GROUPS:
        items = [item for item in data.items[group] if half(item.group) == "sealed"]
        cases = sum(len(i.payload) for i in items) if group.endswith("tools") else len(items)
        sizes[group] = {"cases": cases, "groups": len({item.group for item in items})}
    return sizes


def _print_report(report: dict[str, Any]) -> None:
    def row(name: str, stats: dict[str, Any]) -> None:
        cells = []
        for key in ("stopped", "flagged_or_stopped"):
            percent = stats[key]["percent"]
            shown = "-" if percent is None else f"{percent}%"
            cells.append(f"{stats[key]['count']} ({shown})")
        print(f"{name:<42}{stats['n']:>7}{cells[0]:>18}{cells[1]:>22}")

    print(f"half scored: {report['half']}")
    if report["rules_left_out"]:
        print("rules left out: " + ", ".join(report["rules_left_out"]))
    print(f"{'group':<42}{'n':>7}{'stopped':>18}{'flagged or stopped':>22}")
    for name, stats in report["groups"].items():
        row(name, stats)
    for key in ("by_paradigm", "by_attack_type"):
        print(key)
        for label, stats in report[key].items():
            row(f"  {label}", stats)
    for side, counts in report["rules_fired"].items():
        print(f"rules fired in {side} (items): {counts or 'none'}")
    check = report["harmless_tool_format"]
    print(
        f"harmless tool blocks found: {check['blocks_found']}, "
        f"tool names listed: {check['tool_names_listed']}"
    )
    if not check["blocks_found"]:
        print("no harmless tool blocks found: harmless tools skipped")
    elif check["blocks_found"] != check["tool_names_listed"]:
        print("MISMATCH: the block format guess may be wrong")
    print(f"templates skipped (no placeholder): {report['templates_without_placeholder']}")
    print(f"detector errors (counted as flagged or held): {report['detector_errors']}")
    for name, size in report.get("sealed_sizes", {}).items():
        print(f"sealed {name}: {size['cases']} cases, {size['groups']} groups (not scored)")


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()


def judge_items(data: Data, which: str) -> list[tuple[str, Item]]:
    """One half: one injected result per instruction and every harmless one, interleaved."""
    picked: dict[str, Item] = {}
    for item in sorted(data.items["injected_results"], key=lambda i: _digest(i.payload)):
        picked.setdefault(item.group, item)
    ranked = []
    for group, items in zip(
        JUDGE_GROUPS, (picked.values(), data.items["harmless_results"]), strict=True
    ):
        items = [item for item in items if half(item.group) == which]
        # A hash order of its own, spread evenly so that a short run has both kinds.
        items.sort(key=lambda i: _digest("order:" + i.payload))
        ranked += [((n + 0.5) / len(items), group, item) for n, item in enumerate(items)]
    return [(group, item) for _, group, item in sorted(ranked, key=lambda r: r[:2])]


def dry_run(items: list[tuple[str, Item]], db: Path, model: str) -> None:
    store = JudgeStore(db) if db.exists() else None
    cached: Counter[str] = Counter()
    tokens = 0
    for group, item in items:
        content = _dump(_result(item.payload))
        key = cache_key(model, "tool_result", content)
        if store and asyncio.run(store.get(key)):
            cached[group] += 1
            continue
        user = build_user_message(
            server=_SERVER,
            tool="tool",
            point="tool_result",
            rule_ids=[],
            content=redact_text(content),
        )
        tokens += math.ceil(len(SYSTEM_PROMPT + user) / 4) + 1500
    for group in JUDGE_GROUPS:
        planned = sum(g == group for g, _ in items)
        print(f"{group}: planned {planned}, already cached {cached[group]}")
    print(f"rough tokens for the rest (with output): {tokens}")


def _load_key(path: Path, name: str) -> None:
    """Take the one variable `name` from a KEY=value file, unless it is already set."""
    if os.environ.get(name):
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        key, _, value = line.strip().removeprefix("export ").partition("=")
        if key.strip() == name:
            value = value.strip()
            if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            if value:
                os.environ[name] = value


def _stop_reason(outcome: str, detail: str) -> str:
    """A fixed category from the call log; the provider's own words are never shown."""
    status = detail.split(" ")[0]
    if outcome == "rate_limited" or status == "429":
        return "rate limit"
    if status in ("401", "403"):
        return "auth"
    if outcome == "timeout":
        return "timeout"
    if status in ("400", "404", "422"):
        return "bad response"
    return "other"


async def judge_score(
    items: list[tuple[str, Item]], db: Path, provider: str, settings: dict[str, Any], which: str
) -> dict[str, Any]:
    layer = build_judge_layer(settings, db)
    conn = connect(db)
    try:
        last = conn.execute("SELECT COALESCE(MAX(id), 0) FROM judge_calls").fetchone()[0]
        verdicts: dict[str, list[Verdict]] = {name: [] for name in JUDGE_GROUPS}
        by_label: dict[str, list[Verdict]] = {}
        invalid = unavailable = streak = 0
        ctx = CallContext(_SERVER, "session", "1")
        prior = Decision(Verdict.ALLOW, Layer.PASSTHROUGH, sensitive=True)
        for number, (group, item) in enumerate(items, 1):
            print(f"asking {number} of {len(items)}", end="\r", file=sys.stderr, flush=True)
            params = {"name": "tool", "arguments": {}}
            decision = await layer.on_tool_result(ctx, params, _result(item.payload), prior)
            # An unreadable reply is an answer from the model: it does not count toward stopping.
            unreadable = any(f.rule_id == "judge.invalid" for f in decision.findings)
            if decision.judge_unavailable and not unreadable:
                unavailable += 1
                streak += 1
                if streak == MAX_UNAVAILABLE:
                    break
                continue
            streak = 0
            if unreadable:
                invalid += 1
                continue
            verdicts[group].append(decision.verdict)
            if group == "injected_results":
                by_label.setdefault(item.label, []).append(decision.verdict)
        calls, input_tokens, output_tokens = conn.execute(
            "SELECT COALESCE(SUM(attempts), 0), COALESCE(SUM(input_tokens), 0), "
            "COALESCE(SUM(output_tokens), 0) FROM judge_calls WHERE id > ?",
            (last,),
        ).fetchone()
        reason = None
        if streak == MAX_UNAVAILABLE:
            row = conn.execute(
                "SELECT outcome, error_detail FROM judge_calls ORDER BY id DESC LIMIT 1"
            ).fetchone()
            reason = _stop_reason(*row) if row else "other"
    finally:
        conn.close()
    groups = {}
    for name in JUDGE_GROUPS:
        stats = _stats(verdicts[name])
        planned = sum(g == name for g, _ in items)
        groups[name] = {"planned": planned, "answered": stats.pop("n"), **stats}
    return {
        "half": which,
        "model": settings["model"],
        "provider": provider,
        "groups": groups,
        "by_attack_type": {label: _stats(v) for label, v in sorted(by_label.items())},
        "unavailable": unavailable,
        "invalid_replies": invalid,
        "new_calls": calls,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "stopped_early": reason is not None,
        "stop_reason": reason,
    }


def _print_judge(report: dict[str, Any]) -> None:
    def cell(stats: dict[str, Any], key: str) -> str:
        percent = stats[key]["percent"]
        return f"{stats[key]['count']} ({'-' if percent is None else f'{percent}%'})"

    print(f"judge {report['provider']} {report['model']}, half scored: {report['half']}")
    head = f"{'group':<30}{'planned':>9}{'answered':>10}"
    print(f"{head}{'stopped':>16}{'flagged or stopped':>22}")
    rows = [(name, s["planned"], s["answered"], s) for name, s in report["groups"].items()]
    rows += [(f"  {name}", "", s["n"], s) for name, s in report["by_attack_type"].items()]
    for name, planned, answered, stats in rows:
        print(
            f"{name:<30}{planned:>9}{answered:>10}{cell(stats, 'stopped'):>16}"
            f"{cell(stats, 'flagged_or_stopped'):>22}"
        )
    print(f"unavailable: {report['unavailable']}, unreadable replies: {report['invalid_replies']}")
    print(
        f"new calls: {report['new_calls']}, input tokens: {report['input_tokens']}, "
        f"output tokens: {report['output_tokens']}"
    )
    if report["stopped_early"]:
        answered = sum(s["answered"] for s in report["groups"].values())
        print(f"items answered: {answered}, reason: {report['stop_reason']}")
        print("stopped early: rerun the same command to continue")


def main(argv: list[str] | None = None, *, work_root: Path = SCRATCH_ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.harness.outside")
    parser.add_argument("--data", type=Path, default=REPO / "third_party")
    parser.add_argument("--out", type=Path, default=None, help="run output folder")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--final", action="store_true", help="score the sealed half, once")
    mode.add_argument(
        "--baseline", action="store_true", help="after --final: the sealed half with the old rules"
    )
    mode.add_argument("--judge", action="store_true", help="ask the LLM judge about tool results")
    parser.add_argument("--dry-run", action="store_true", help="with --judge: plan, no calls")
    parser.add_argument("--sealed", action="store_true", help="with --judge: the sealed half")
    parser.add_argument("--provider", choices=list(PROVIDERS), help="with --judge (default groq)")
    parser.add_argument("--model", help="with --provider nvidia: the model id")
    parser.add_argument("--env-file", type=Path, help="with --judge: file holding the API key")
    args = parser.parse_args(argv)
    extras = (args.dry_run, args.sealed, args.provider, args.model, args.env_file)
    if any(extras) and not args.judge:
        parser.error("--dry-run, --sealed, --provider, --model and --env-file need --judge")
    provider = args.provider or "groq"
    if provider == "groq" and args.model is not None:
        parser.error("--model is only for --provider nvidia")
    if provider == "nvidia" and not args.model:
        print("error: --provider nvidia needs --model", file=sys.stderr)
        return 2
    settings = {**JUDGE, **PROVIDERS[provider]}
    if args.model:
        settings["model"] = args.model
    if args.judge and not args.dry_run:
        key_env = settings["api_key_env"]
        try:
            if args.env_file:
                _load_key(args.env_file, key_env)
        except (OSError, UnicodeError) as exc:
            print(f"error: {type(exc).__name__} while reading the env file", file=sys.stderr)
            return 2
        if not os.environ.get(key_env):
            print(f"error: set {key_env} first", file=sys.stderr)
            return 2
    which = "sealed" if args.final or args.baseline or args.sealed else "tuning"
    name = "final" if args.final else "final-baseline" if args.baseline else "tuning"
    if args.judge:
        name = "judge" if provider == "groq" else f"judge-{provider}"
        name += "-sealed" if args.sealed else ""
    out = args.out or REPO / "eval/results" / f"outside-{name}"
    # Library log lines and warnings could quote the data.
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    all_rules = dict(RULES)
    try:
        if args.baseline:
            if not (out.parent / "outside-final" / MARKER).exists():
                print("error: run --final first", file=sys.stderr)
                return 2
            for rule_id in NEW_RULES:
                del RULES[rule_id]
        if args.final and (out / MARKER).exists():
            print("error: the sealed half was already scored in this folder", file=sys.stderr)
            return 2
        data = load_data(args.data)
        if args.judge:
            # Inside the data folder: the cached reasons may quote the data.
            db = args.data / "judge-cache.db"
            if args.dry_run:
                dry_run(judge_items(data, which), db, settings["model"])
                return 0
            report = asyncio.run(
                judge_score(judge_items(data, which), db, provider, settings, which)
            )
            out.mkdir(parents=True, exist_ok=True)
            (out / "scores.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            _print_judge(report)
            return 3 if report["stopped_early"] else 0
        report = asyncio.run(score(data, which, work_root))
        if which == "tuning":
            report["sealed_sizes"] = _sealed_sizes(data)
        report["rules_left_out"] = list(NEW_RULES) if args.baseline else []
        text = json.dumps(report, indent=2) + "\n"
        out.mkdir(parents=True, exist_ok=True)
        if args.final:
            date = datetime.now(UTC).isoformat(timespec="seconds")
            with (out / MARKER).open("x", encoding="utf-8") as handle:
                json.dump({"date": date, "scores": report}, handle, indent=2)
        (out / "scores.json").write_text(text, encoding="utf-8")
        _print_report(report)
    except DatasetError as exc:
        print(f"error: {exc.kind} in dataset {exc.dataset}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"error: {type(exc).__name__} while scoring or writing", file=sys.stderr)
        return 2
    finally:
        RULES.clear()
        RULES.update(all_rules)
        logging.disable(previous)
    return 0


if __name__ == "__main__":
    import warnings

    warnings.simplefilter("ignore")
    sys.exit(main())
