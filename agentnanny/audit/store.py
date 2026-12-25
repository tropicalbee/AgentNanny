from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

from agentnanny.audit.db import connect, ensure_module_schema
from agentnanny.audit.redact import redact, redact_text
from agentnanny.types import Direction, Finding, Layer, Mode, Verdict

MAX_PAYLOAD_BYTES = 64 * 1024

_DDL = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    server TEXT NOT NULL,
    direction TEXT NOT NULL,
    method TEXT,
    payload TEXT NOT NULL,
    jsonrpc_id TEXT,
    session_id TEXT,
    tool TEXT,
    verdict TEXT NOT NULL,
    layer TEXT NOT NULL,
    mode TEXT NOT NULL,
    reason TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms REAL,
    judge_unavailable INTEGER NOT NULL,
    ts REAL NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE findings (
    event_id INTEGER NOT NULL REFERENCES events(id),
    layer TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    span TEXT NOT NULL,
    field TEXT NOT NULL,
    reason TEXT NOT NULL,
    confidence REAL,
    uncertain INTEGER NOT NULL
);
CREATE INDEX events_ts ON events(ts);
CREATE INDEX events_server_ts ON events(server, ts);
CREATE INDEX events_verdict ON events(verdict);
"""


@dataclass
class EventRecord:
    server: str
    direction: Direction
    method: str | None
    payload: Any
    jsonrpc_id: str | None = None
    session_id: str | None = None
    tool: str | None = None
    verdict: Verdict = Verdict.ALLOW
    layer: Layer = Layer.PASSTHROUGH
    mode: Mode = Mode.OFF
    reason: str = ""
    action: str = "forwarded"
    latency_ms: float | None = None
    judge_unavailable: bool = False
    ts: float | None = None


class AuditStore:
    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._closed = False
        self._schema_ready = False
        self._schema_lock = threading.Lock()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if self._closed:
            raise RuntimeError("AuditStore is closed")
        conn = connect(self._path)
        try:
            with self._schema_lock:
                if not self._schema_ready:
                    ensure_module_schema(conn, "audit_log", 1, _DDL)
                    self._schema_ready = True
            yield conn
        finally:
            conn.close()

    async def record_event(self, event: EventRecord, findings: Sequence[Finding] = ()) -> int:
        return await asyncio.to_thread(self._record_event, event, tuple(findings))

    def _record_event(self, event: EventRecord, findings: Sequence[Finding]) -> int:
        payload = json.dumps(redact(event.payload), ensure_ascii=False, separators=(",", ":"))
        encoded = payload.encode("utf-8")
        truncated = len(encoded) > MAX_PAYLOAD_BYTES
        if truncated:
            payload = encoded[:MAX_PAYLOAD_BYTES].decode("utf-8", errors="ignore")
        # Summary fields can also contain untrusted strings from a server.
        values: dict[str, Any] = {}
        for field in fields(event):
            if field.name != "payload":
                value = getattr(event, field.name)
                values[field.name] = redact_text(value) if isinstance(value, str) else value
        values["payload"] = payload
        values["ts"] = event.ts if event.ts is not None else time.time()
        values["truncated"] = int(truncated)
        finding_values = [
            tuple(
                redact_text(value) if isinstance(value, str) else value
                for value in asdict(finding).values()
            )
            for finding in findings
        ]
        with self._connection() as conn, conn:
            cursor = conn.execute(
                "INSERT INTO events (server, direction, method, payload, jsonrpc_id, session_id, "
                "tool, verdict, layer, mode, reason, action, latency_ms, judge_unavailable, ts, "
                "truncated) VALUES (:server, :direction, :method, :payload, :jsonrpc_id, "
                ":session_id, :tool, :verdict, :layer, :mode, :reason, :action, :latency_ms, "
                ":judge_unavailable, :ts, :truncated)",
                values,
            )
            event_id = cursor.lastrowid
            if event_id is None:
                raise RuntimeError("SQLite did not assign an event id")
            conn.executemany(
                "INSERT INTO findings (event_id, layer, rule_id, category, severity, span, field, "
                "reason, confidence, uncertain) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(event_id, *finding) for finding in finding_values],
            )
        return event_id

    async def set_action(self, event_id: int, action: str) -> None:
        await asyncio.to_thread(self._set_action, event_id, action)

    async def update_decision(
        self,
        event_id: int,
        *,
        verdict: Verdict,
        layer: Layer,
        reason: str,
        action: str,
        latency_ms: float | None,
        judge_unavailable: bool,
        findings: Sequence[Finding] = (),
    ) -> None:
        findings = tuple(findings)

        def update() -> None:
            finding_values = [
                tuple(
                    redact_text(value) if isinstance(value, str) else value
                    for value in asdict(finding).values()
                )
                for finding in findings
            ]
            with self._connection() as conn, conn:
                conn.execute(
                    "UPDATE events SET verdict = ?, layer = ?, reason = ?, action = ?, "
                    "latency_ms = ?, judge_unavailable = ? WHERE id = ?",
                    (
                        verdict,
                        layer,
                        redact_text(reason),
                        redact_text(action),
                        latency_ms,
                        judge_unavailable,
                        event_id,
                    ),
                )
                conn.executemany(
                    "INSERT INTO findings "
                    "(event_id, layer, rule_id, category, severity, span, field, "
                    "reason, confidence, uncertain) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(event_id, *finding) for finding in finding_values],
                )

        await asyncio.to_thread(update)

    def _set_action(self, event_id: int, action: str) -> None:
        with self._connection() as conn, conn:
            conn.execute(
                "UPDATE events SET action = ? WHERE id = ?", (redact_text(action), event_id)
            )

    async def recent_events(
        self, limit: int = 200, server: str | None = None
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._recent_events, limit, server)

    def _recent_events(self, limit: int, server: str | None) -> list[dict[str, Any]]:
        if limit < 0:
            raise ValueError("limit must be non-negative")
        with self._connection() as conn:
            if server is None:
                rows = conn.execute(
                    "SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT ?", (limit,)
                )
            else:
                rows = conn.execute(
                    "SELECT * FROM events WHERE server = ? ORDER BY ts DESC, id DESC LIMIT ?",
                    (redact_text(server), limit),
                )
            return [dict(row) for row in rows]

    async def get_event(self, event_id: int) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._get_event, event_id)

    def _get_event(self, event_id: int) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
            return dict(row) if row is not None else None

    async def findings_for(self, event_id: int) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._findings_for, event_id)

    def _findings_for(self, event_id: int) -> list[dict[str, Any]]:
        with self._connection() as conn:
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM findings WHERE event_id = ? ORDER BY rowid", (event_id,)
                )
            ]

    def close(self) -> None:
        # Connections are opened and closed in the same worker operation. There
        # are no thread-owned SQLite handles for the calling thread to close.
        self._closed = True
