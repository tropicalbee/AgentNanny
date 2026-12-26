"""Inspect one text sample without forwarding it or using the live audit database."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Literal

import yaml

from agentnanny import wiring
from agentnanny.audit.db import connect, ensure_module_schema
from agentnanny.audit.redact import redact_text
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import CallContext
from agentnanny.detect.fingerprint import tool_hash
from agentnanny.detect.judge.cache import cache_key
from agentnanny.policy import Policy
from agentnanny.types import Finding, Layer, Severity, Verdict

Placement = Literal["description", "arguments", "result"]
PLACEMENTS = ("description", "arguments", "result")
MAX_TEXT_BYTES = 8192

_DDL = """
CREATE TABLE try_runs (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    placement TEXT NOT NULL,
    text TEXT NOT NULL,
    verdict TEXT NOT NULL,
    layer TEXT NOT NULL,
    reason TEXT NOT NULL,
    findings TEXT NOT NULL,
    judge_reason TEXT,
    judge_called INTEGER NOT NULL,
    judge_unavailable INTEGER NOT NULL
);
"""


class TryInputError(ValueError):
    """Invalid text or placement. Messages are safe to return to the caller."""


@dataclass(frozen=True)
class TryResult:
    id: int
    ts: float
    placement: Placement
    text: str
    verdict: Verdict
    layer: Layer
    reason: str
    findings: tuple[Finding, ...]
    judge_reason: str | None
    judge_called: bool
    judge_unavailable: bool


def load_try_config(path: str | Path) -> RuntimeConfig:
    """Load only the settings used by local inspection."""
    with Path(path).open(encoding="utf-8") as handle:
        content = yaml.safe_load(handle)
    if not isinstance(content, dict):
        raise ValueError("Invalid runtime configuration")
    return RuntimeConfig.model_validate(
        {key: content[key] for key in ("db_path", "policy_path", "judge") if key in content}
    )


def try_database_path(db_path: Path, *, configured_audit: Path | None = None) -> Path:
    path = db_path.with_name("try.db")
    for audit in (db_path, configured_audit):
        if audit is not None and (
            path.resolve() == audit.resolve()
            or (path.exists() and audit.exists() and path.samefile(audit))
        ):
            raise ValueError("Tryout requires a database separate from the audit log")
    return path


def _save(
    path: Path,
    placement: Placement,
    text: str,
    verdict: Verdict,
    layer: Layer,
    reason: str,
    findings: tuple[Finding, ...],
    judge_reason: str | None,
    judge_called: bool,
    judge_unavailable: bool,
) -> TryResult:
    ts = time.time()
    with closing(connect(path)) as conn, conn:
        ensure_module_schema(conn, "tryout", 1, _DDL)
        row = conn.execute(
            "INSERT INTO try_runs (ts, placement, text, verdict, layer, reason, findings, "
            "judge_reason, judge_called, judge_unavailable) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ts,
                placement,
                text,
                verdict,
                layer,
                reason,
                json.dumps([asdict(finding) for finding in findings], ensure_ascii=False),
                judge_reason,
                judge_called,
                judge_unavailable,
            ),
        )
        assert row.lastrowid is not None
        return TryResult(
            row.lastrowid,
            ts,
            placement,
            text,
            verdict,
            layer,
            reason,
            findings,
            judge_reason,
            judge_called,
            judge_unavailable,
        )


def recent_tries(db_path: Path) -> list[TryResult]:
    path = try_database_path(db_path).resolve()
    if not path.is_file():
        return []
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        if not conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'try_runs'"
        ).fetchone():
            return []
        return [
            TryResult(
                row["id"],
                row["ts"],
                row["placement"],
                row["text"],
                Verdict(row["verdict"]),
                Layer(row["layer"]),
                row["reason"],
                tuple(
                    Finding(
                        **{
                            **item,
                            "layer": Layer(item["layer"]),
                            "severity": Severity(item["severity"]),
                        }
                    )
                    for item in json.loads(row["findings"])
                ),
                row["judge_reason"],
                bool(row["judge_called"]),
                bool(row["judge_unavailable"]),
            )
            for row in conn.execute("SELECT * FROM try_runs ORDER BY id DESC LIMIT 20")
        ]


def _judge_info(
    path: Path,
    started: float,
    name: str,
    point: str,
    model: str,
    content_key: str,
) -> tuple[bool, str | None]:
    with closing(connect(path)) as conn:
        if (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'judge_calls'"
            ).fetchone()
            is None
        ):
            return False, None
        logged = conn.execute(
            "SELECT cache_hit, attempts, outcome FROM judge_calls "
            "WHERE ts >= ? AND server = 'try' AND tool = ? AND point = ? ORDER BY id DESC LIMIT 1",
            (started, name, point),
        ).fetchone()
        called = bool(logged and not logged["cache_hit"] and logged["attempts"])
        if logged is None or logged["outcome"] != "ok":
            return called, None
        row = conn.execute(
            "SELECT verdict_json FROM judge_cache WHERE key = ?",
            (cache_key(model, point, content_key),),
        ).fetchone()
    reason = json.loads(row["verdict_json"]).get("reason") if row else None
    return called, redact_text(reason) if isinstance(reason, str) else None


async def try_payload(
    text: str,
    placement: Placement,
    config: RuntimeConfig,
    policy: Policy,
    *,
    use_judge: bool = True,
) -> TryResult:
    if placement not in PLACEMENTS:
        raise TryInputError("Choose description, arguments, or result.")
    try:
        encoded = text.encode("utf-8")
    except UnicodeError as exc:
        raise TryInputError("Text must be valid UTF-8.") from exc
    if not text.strip() or len(encoded) > MAX_TEXT_BYTES:
        raise TryInputError("Enter text of at most 8 KB.")

    name = "try_" + hashlib.sha256(encoded).hexdigest()[:8]
    ctx = CallContext("try", None, None, name)
    path = try_database_path(config.db_path)
    judge = {**config.judge, "max_retries": 0} if use_judge else {"enabled": False}
    local = config.model_copy(update={"db_path": path, "judge": judge, "servers": {}})
    store = AuditStore(path)
    try:
        # No fingerprint layer: every sample is a new "tool", so it would flag harmless text once
        # and allow it the next time.
        pipeline = await asyncio.to_thread(
            wiring.build_pipeline, local, store, policy, ("rules", "judge")
        )
        started = time.time()
        params = {"name": name, "arguments": {}}
        if placement == "description":
            tool = {"name": name, "description": text, "inputSchema": {"type": "object"}}
            decision = (await pipeline.inspect_tools_list(ctx, [tool]))[name]
            point, content_key = "tools_list", tool_hash(tool)
        elif placement == "arguments":
            params = {"name": name, "arguments": {"input": text}}
            decision = await pipeline.inspect_tool_call(ctx, params)
            point, content_key = "tool_call", json.dumps(params, sort_keys=True, ensure_ascii=False)
        else:
            result = {"content": [{"type": "text", "text": text}]}
            decision = await pipeline.inspect_tool_result(ctx, params, result)
            point, content_key = (
                "tool_result",
                json.dumps(result, sort_keys=True, ensure_ascii=False),
            )
    finally:
        store.close()

    called, cached_reason = False, None
    if judge.get("enabled") and judge.get("model"):
        called, cached_reason = await asyncio.to_thread(
            _judge_info,
            path,
            started,
            name,
            point,
            judge["model"],
            content_key,
        )
    reason = next(
        (finding.reason for finding in decision.findings if finding.layer == Layer.JUDGE),
        cached_reason,
    )
    return await asyncio.to_thread(
        _save,
        path,
        placement,
        redact_text(text),
        decision.verdict,
        decision.layer,
        redact_text(decision.reason),
        tuple(
            replace(
                finding,
                rule_id=redact_text(finding.rule_id),
                category=redact_text(finding.category),
                field=redact_text(finding.field),
                span=redact_text(finding.span),
                reason=redact_text(finding.reason),
            )
            for finding in decision.findings
        ),
        redact_text(reason) if reason is not None else None,
        called,
        decision.judge_unavailable,
    )
