from __future__ import annotations

import asyncio
import math
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from agentnanny.audit.db import connect, ensure_module_schema
from agentnanny.audit.redact import redact_text
from agentnanny.detect.base import CallContext, Decision

_DDL = """
CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    event_id INTEGER,
    server TEXT NOT NULL,
    tool TEXT,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    decided_at REAL,
    decided_by TEXT,
    pin_tool_hash TEXT
);
CREATE INDEX approvals_status ON approvals(status, created_at);
"""


class ApprovalQueue:
    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)
        self._schema_ready = False
        self._schema_lock = threading.Lock()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = connect(self._path)
        try:
            with self._schema_lock:
                if not self._schema_ready:
                    ensure_module_schema(conn, "approval", 1, _DDL)
                    self._schema_ready = True
            yield conn
        finally:
            conn.close()

    async def create(
        self, ctx: CallContext, kind: str, decision: Decision, summary: str, timeout_s: float
    ) -> str:
        if kind not in ("call", "result"):
            raise ValueError("approval kind must be call or result")
        if not math.isfinite(timeout_s) or timeout_s < 0:
            raise ValueError("approval timeout must be finite and nonnegative")
        return await asyncio.to_thread(self._create, ctx, kind, decision, summary, timeout_s)

    def _create(
        self, ctx: CallContext, kind: str, decision: Decision, summary: str, timeout_s: float
    ) -> str:
        pin_hash = decision.metadata.get("pin_tool_hash")
        with self._connection() as conn:
            while True:
                identifier = secrets.token_hex(4)
                now = time.time()
                try:
                    with conn:
                        conn.execute(
                            "INSERT INTO approvals (id, event_id, server, tool, kind, summary, "
                            "reason, status, created_at, expires_at, pin_tool_hash) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
                            (
                                identifier,
                                ctx.event_id,
                                redact_text(ctx.server),
                                redact_text(ctx.tool) if ctx.tool is not None else None,
                                kind,
                                redact_text(summary)[:500],
                                redact_text(decision.reason)[:500],
                                now,
                                now + timeout_s,
                                redact_text(pin_hash) if pin_hash else None,
                            ),
                        )
                    return identifier
                except sqlite3.IntegrityError as exc:
                    if exc.sqlite_errorname not in (
                        "SQLITE_CONSTRAINT_PRIMARYKEY",
                        "SQLITE_CONSTRAINT_UNIQUE",
                    ):
                        raise

    async def wait(self, approval_id: str, poll_s: float = 0.25) -> str:
        if not math.isfinite(poll_s) or poll_s <= 0:
            raise ValueError("approval poll interval must be finite and positive")
        while True:
            row = await asyncio.to_thread(self._get, approval_id)
            if row is None:
                raise LookupError("Approval not found")
            if row["status"] != "pending":
                return row["status"]
            await asyncio.sleep(min(poll_s, max(0, row["expires_at"] - time.time())))

    def _get(self, approval_id: str) -> dict[str, Any] | None:
        with self._connection() as conn, conn:
            now = time.time()
            conn.execute(
                "UPDATE approvals SET status = 'expired', decided_at = ?, decided_by = 'timeout' "
                "WHERE id = ? AND status = 'pending' AND expires_at <= ?",
                (now, approval_id, now),
            )
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return dict(row) if row is not None else None

    async def decide(self, approval_id: str, approve: bool, by: str) -> bool:
        if by not in ("cli", "dashboard"):
            raise ValueError("approval decision source must be cli or dashboard")
        return await asyncio.to_thread(self._decide, approval_id, approve, by)

    def _decide(self, approval_id: str, approve: bool, by: str) -> bool:
        with self._connection() as conn, conn:
            now = time.time()
            cursor = conn.execute(
                "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ? "
                "WHERE id = ? AND status = 'pending' AND expires_at > ?",
                ("approved" if approve else "denied", now, by, approval_id, now),
            )
            return cursor.rowcount == 1

    async def pending(self) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._pending)

    def _pending(self) -> list[dict[str, Any]]:
        with self._connection() as conn, conn:
            now = time.time()
            conn.execute(
                "UPDATE approvals SET status = 'expired', decided_at = ?, decided_by = 'timeout' "
                "WHERE status = 'pending' AND expires_at <= ?",
                (now, now),
            )
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM approvals WHERE status = 'pending' ORDER BY created_at, id"
                )
            ]

    async def _cancel(self, approval_id: str) -> None:
        def cancel() -> None:
            with self._connection() as conn, conn:
                conn.execute(
                    "UPDATE approvals SET status = 'cancelled', decided_at = ?, "
                    "decided_by = 'client' "
                    "WHERE id = ? AND status = 'pending'",
                    (time.time(), approval_id),
                )

        await asyncio.to_thread(cancel)
