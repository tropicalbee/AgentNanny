from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from agentnanny.audit.db import connect, ensure_module_schema
from agentnanny.audit.redact import redact
from agentnanny.detect.base import CallContext, Decision
from agentnanny.types import Finding, Layer, Severity, Verdict

_DDL = """
CREATE TABLE tool_fingerprints (
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    current_hash TEXT NOT NULL,
    pinned_hash TEXT,
    status TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    diff TEXT,
    reason TEXT NOT NULL DEFAULT '',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    PRIMARY KEY (server, tool)
);
CREATE TABLE tool_fingerprint_history (
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    hash TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    seen_at REAL NOT NULL,
    PRIMARY KEY (server, tool, hash)
);
"""

_SUMMARY_MAX_CHARS = 300
_SUMMARY_MAX_LINES = 6


class ToolStatus(StrEnum):
    PENDING = "pending"
    PINNED = "pinned"
    CHANGED = "changed"
    HIDDEN = "hidden"
    ALLOWED = "allowed"


@dataclass(frozen=True)
class ToolState:
    server: str
    tool: str
    current_hash: str
    pinned_hash: str | None
    status: ToolStatus
    reason: str
    diff: str | None
    first_seen: float
    last_seen: float
    definition: dict[str, Any]


def tool_hash(tool: dict[str, Any]) -> str:
    canonical = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _pretty(definition: Any) -> list[str]:
    return json.dumps(definition, sort_keys=True, indent=2, ensure_ascii=False).splitlines()


def _unified_diff(pinned: Any, current: Any) -> str:
    lines = difflib.unified_diff(
        _pretty(pinned), _pretty(current), fromfile="pinned", tofile="current", lineterm=""
    )
    return "\n".join(lines)


def _summarize_diff(diff: str) -> str:
    changed = [
        line.strip()
        for line in diff.splitlines()
        if line[:1] in ("+", "-") and not line.startswith(("+++", "---"))
    ]
    summary = "; ".join(changed[:_SUMMARY_MAX_LINES])
    if len(changed) > _SUMMARY_MAX_LINES:
        summary += f"; ... ({len(changed) - _SUMMARY_MAX_LINES} more changed lines)"
    if len(summary) > _SUMMARY_MAX_CHARS:
        summary = summary[: _SUMMARY_MAX_CHARS - 3] + "..."
    return summary


def _row_to_state(row: sqlite3.Row) -> ToolState:
    return ToolState(
        server=row["server"],
        tool=row["tool"],
        current_hash=row["current_hash"],
        pinned_hash=row["pinned_hash"],
        status=ToolStatus(row["status"]),
        reason=row["reason"],
        diff=row["diff"],
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        definition=json.loads(row["definition_json"]),
    )


class FingerprintStore:
    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)
        self._schema_ready = False
        self._schema_lock = threading.Lock()

    def _open(self) -> sqlite3.Connection:
        conn = connect(self._path)
        try:
            if not self._schema_ready:
                with self._schema_lock:
                    if not self._schema_ready:
                        ensure_module_schema(conn, "fingerprint", 1, _DDL)
                        self._schema_ready = True
        except BaseException:
            conn.close()
            raise
        return conn

    async def observe(self, server: str, tools: list[dict[str, Any]]) -> dict[str, ToolState]:
        states, _new = await self._observe(server, tools)
        return states

    async def _observe(
        self, server: str, tools: list[dict[str, Any]]
    ) -> tuple[dict[str, ToolState], set[str]]:
        return await asyncio.to_thread(self._observe_sync, server, tools)

    def _observe_sync(
        self, server: str, tools: list[dict[str, Any]]
    ) -> tuple[dict[str, ToolState], set[str]]:
        conn = self._open()
        try:
            conn.execute("BEGIN IMMEDIATE")
            now = time.time()
            new: set[str] = set()
            names: list[str] = []
            for tool in tools:
                name = tool.get("name")
                if not isinstance(name, str):
                    continue
                names.append(name)
                if self._observe_one(conn, server, name, tool, now):
                    new.add(name)
            conn.commit()
            states: dict[str, ToolState] = {}
            for name in names:
                row = conn.execute(
                    "SELECT * FROM tool_fingerprints WHERE server = ? AND tool = ?",
                    (server, name),
                ).fetchone()
                if row is not None:
                    states[name] = _row_to_state(row)
            return states, new
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _observe_one(
        conn: sqlite3.Connection, server: str, name: str, tool: dict[str, Any], now: float
    ) -> bool:
        current = tool_hash(tool)
        redacted = redact(tool)
        definition_json = json.dumps(redacted, sort_keys=True, ensure_ascii=False)
        row = conn.execute(
            "SELECT current_hash, pinned_hash, status FROM tool_fingerprints "
            "WHERE server = ? AND tool = ?",
            (server, name),
        ).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO tool_fingerprints (server, tool, current_hash, pinned_hash, status, "
                "definition_json, diff, reason, first_seen, last_seen) "
                "VALUES (?, ?, ?, NULL, ?, ?, NULL, '', ?, ?)",
                (server, name, current, ToolStatus.PENDING.value, definition_json, now, now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO tool_fingerprint_history "
                "(server, tool, hash, definition_json, seen_at) VALUES (?, ?, ?, ?, ?)",
                (server, name, current, definition_json, now),
            )
            return True
        if row["current_hash"] == current:
            conn.execute(
                "UPDATE tool_fingerprints SET last_seen = ? WHERE server = ? AND tool = ?",
                (now, server, name),
            )
            return False
        conn.execute(
            "INSERT OR IGNORE INTO tool_fingerprint_history "
            "(server, tool, hash, definition_json, seen_at) VALUES (?, ?, ?, ?, ?)",
            (server, name, current, definition_json, now),
        )
        pinned = row["pinned_hash"]
        diff: str | None = None
        reason = ""
        if pinned is None:
            status = ToolStatus.PENDING
        elif current == pinned:
            status = ToolStatus.PINNED
        else:
            status = ToolStatus.CHANGED
            pinned_row = conn.execute(
                "SELECT definition_json FROM tool_fingerprint_history "
                "WHERE server = ? AND tool = ? AND hash = ?",
                (server, name, pinned),
            ).fetchone()
            if pinned_row is not None:
                diff = _unified_diff(json.loads(pinned_row["definition_json"]), redacted)
                reason = "definition changed since pinned: " + _summarize_diff(diff)
            else:
                reason = "definition changed since pinned"
        conn.execute(
            "UPDATE tool_fingerprints SET current_hash = ?, status = ?, definition_json = ?, "
            "diff = ?, reason = ?, last_seen = ? WHERE server = ? AND tool = ?",
            (current, status.value, definition_json, diff, reason, now, server, name),
        )
        return False

    async def get(self, server: str, tool: str) -> ToolState | None:
        return await asyncio.to_thread(self._get_sync, server, tool)

    def _get_sync(self, server: str, tool: str) -> ToolState | None:
        conn = self._open()
        try:
            row = conn.execute(
                "SELECT * FROM tool_fingerprints WHERE server = ? AND tool = ?", (server, tool)
            ).fetchone()
            return None if row is None else _row_to_state(row)
        finally:
            conn.close()

    async def pin(self, server: str, tool: str, tool_hash: str, by: str) -> bool:
        return await asyncio.to_thread(
            self._approve_sync, server, tool, tool_hash, by, ToolStatus.PINNED
        )

    async def allow(self, server: str, tool: str, tool_hash: str, by: str) -> bool:
        return await asyncio.to_thread(
            self._approve_sync, server, tool, tool_hash, by, ToolStatus.ALLOWED
        )

    def _approve_sync(
        self, server: str, tool: str, expected_hash: str, by: str, status: ToolStatus
    ) -> bool:
        conn = self._open()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if status is ToolStatus.PINNED:
                cursor = conn.execute(
                    "UPDATE tool_fingerprints SET pinned_hash = current_hash, status = ?, "
                    "diff = NULL, reason = ? WHERE server = ? AND tool = ? AND current_hash = ?",
                    (status.value, f"pinned by {by}", server, tool, expected_hash),
                )
            else:
                cursor = conn.execute(
                    "UPDATE tool_fingerprints SET status = ?, reason = ? "
                    "WHERE server = ? AND tool = ? AND current_hash = ?",
                    (status.value, f"allowed by {by}", server, tool, expected_hash),
                )
            conn.commit()
            return cursor.rowcount == 1
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    async def mark_hidden(self, server: str, tool: str, tool_hash: str, reason: str) -> None:
        await asyncio.to_thread(self._mark_hidden_sync, server, tool, tool_hash, reason)

    def _mark_hidden_sync(self, server: str, tool: str, expected_hash: str, reason: str) -> None:
        conn = self._open()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE tool_fingerprints SET status = ?, reason = ? "
                "WHERE server = ? AND tool = ? AND current_hash = ? AND status != ?",
                (
                    ToolStatus.HIDDEN.value,
                    redact(reason),
                    server,
                    tool,
                    expected_hash,
                    ToolStatus.CHANGED.value,
                ),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    async def list_tools(self, server: str | None = None) -> list[ToolState]:
        return await asyncio.to_thread(self._list_sync, server)

    def _list_sync(self, server: str | None) -> list[ToolState]:
        conn = self._open()
        try:
            if server is None:
                rows = conn.execute(
                    "SELECT * FROM tool_fingerprints ORDER BY server, tool"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tool_fingerprints WHERE server = ? ORDER BY tool", (server,)
                ).fetchall()
            return [_row_to_state(row) for row in rows]
        finally:
            conn.close()


def _combine(prior: Decision, own: Decision) -> Decision:
    """Never lower the prior verdict; keep the findings of both."""
    findings = prior.findings + own.findings
    if own.verdict.rank > prior.verdict.rank:
        return replace(
            own,
            findings=findings,
            sensitive=prior.sensitive or own.sensitive,
            judge_unavailable=prior.judge_unavailable or own.judge_unavailable,
        )
    return replace(
        prior,
        findings=findings,
        human_override=prior.human_override or own.human_override,
        metadata={**own.metadata, **prior.metadata},
    )


class FingerprintLayer:
    name = Layer.FINGERPRINT

    def __init__(self, store: FingerprintStore, new_tools_for: Callable[[str], str]) -> None:
        self._store = store
        self._new_tools_for = new_tools_for

    async def on_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], prior: dict[str, Decision]
    ) -> dict[str, Decision]:
        states, new = await self._store._observe(ctx.server, tools)
        result: dict[str, Decision] = {}
        for tool in tools:
            name = tool.get("name")
            if not isinstance(name, str):
                continue
            base = prior.get(name, Decision(Verdict.ALLOW, Layer.FINGERPRINT))
            state = states.get(name)
            if state is None:
                result[name] = base
                continue
            result[name] = _combine(base, self._list_decision(state, name in new))
        return result

    @staticmethod
    def _list_decision(state: ToolState, is_new: bool) -> Decision:
        if state.status is ToolStatus.CHANGED:
            finding = Finding(
                layer=Layer.FINGERPRINT,
                rule_id="FP-CHANGED",
                category="rug_pull",
                severity=Severity.HIGH,
                field="tool_definition",
                reason=state.reason,
            )
            return Decision(
                Verdict.HOLD, Layer.FINGERPRINT, findings=(finding,), reason=state.reason
            )
        if state.status is ToolStatus.HIDDEN:
            reason = state.reason or "tool hidden by an earlier decision"
            finding = Finding(
                layer=Layer.FINGERPRINT,
                rule_id="FP-HIDDEN",
                category="hidden_tool",
                severity=Severity.HIGH,
                field="tool_definition",
                reason=reason,
            )
            return Decision(Verdict.HOLD, Layer.FINGERPRINT, findings=(finding,), reason=reason)
        if state.status is ToolStatus.ALLOWED:
            return Decision(
                Verdict.ALLOW,
                Layer.FINGERPRINT,
                reason="re-allowed by a human at this exact version",
                human_override=True,
            )
        if is_new:
            finding = Finding(
                layer=Layer.FINGERPRINT,
                rule_id="FP-NEW",
                category="new_tool",
                severity=Severity.LOW,
                field="tool_definition",
                reason="tool seen for the first time",
            )
            return Decision(
                Verdict.FLAG,
                Layer.FINGERPRINT,
                findings=(finding,),
                reason="new tool seen for the first time",
            )
        return Decision(Verdict.ALLOW, Layer.FINGERPRINT)

    async def on_tool_call(
        self, ctx: CallContext, params: dict[str, Any], prior: Decision
    ) -> Decision:
        name = ctx.tool or params.get("name")
        if not isinstance(name, str):
            return prior
        state = await self._store.get(ctx.server, name)
        return _combine(prior, await self._call_decision(ctx.server, name, state))

    async def _call_decision(self, server: str, name: str, state: ToolState | None) -> Decision:
        if state is None or state.status is ToolStatus.PENDING:
            return await self._pending_decision(server, name, state)
        if state.status in (ToolStatus.CHANGED, ToolStatus.HIDDEN):
            reason = state.reason or f"tool {name} is hidden"
            finding = Finding(
                layer=Layer.FINGERPRINT,
                rule_id="FP-HIDDEN",
                category="hidden_tool",
                severity=Severity.HIGH,
                field="tool_name",
                span=name,
                reason=reason,
            )
            return Decision(
                Verdict.BLOCK,
                Layer.FINGERPRINT,
                findings=(finding,),
                reason=f"call to hidden tool {name}: {reason}",
            )
        if state.status is ToolStatus.ALLOWED:
            return Decision(
                Verdict.ALLOW,
                Layer.FINGERPRINT,
                reason="re-allowed by a human at this exact version",
                human_override=True,
            )
        return Decision(Verdict.ALLOW, Layer.FINGERPRINT)

    async def _pending_decision(self, server: str, name: str, state: ToolState | None) -> Decision:
        mode = self._new_tools_for(server)
        if mode == "allow":
            if state is not None:
                await self._store.pin(server, name, state.current_hash, "policy:new_tools=allow")
            return Decision(Verdict.ALLOW, Layer.FINGERPRINT, reason="new tool allowed by policy")
        if mode == "block":
            return Decision(
                Verdict.BLOCK, Layer.FINGERPRINT, reason=f"new tool {name} blocked by policy"
            )
        metadata = {"pin_tool_hash": state.current_hash} if state is not None else {}
        return Decision(
            Verdict.HOLD,
            Layer.FINGERPRINT,
            reason=f"first call to new tool {name} needs approval",
            metadata=metadata,
        )

    async def on_tool_result(
        self,
        ctx: CallContext,
        call_params: dict[str, Any],
        result: dict[str, Any],
        prior: Decision,
    ) -> Decision:
        return prior

    async def after_tools_list(
        self, ctx: CallContext, tools: list[dict[str, Any]], final: dict[str, Decision]
    ) -> None:
        for tool in tools:
            name = tool.get("name")
            if not isinstance(name, str):
                continue
            decision = final.get(name)
            if decision is None or decision.verdict not in (Verdict.HOLD, Verdict.BLOCK):
                continue
            await self._store.mark_hidden(
                ctx.server, name, tool_hash(tool), decision.reason or "hidden by pipeline"
            )
