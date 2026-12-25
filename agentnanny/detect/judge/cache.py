from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path

from agentnanny.audit.db import connect, ensure_module_schema
from agentnanny.audit.redact import redact_text
from agentnanny.detect.judge.prompt import JudgeVerdict
from agentnanny.types import Verdict

_DDL = """
CREATE TABLE judge_cache (
    key TEXT PRIMARY KEY,
    verdict_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE judge_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    server TEXT NOT NULL,
    tool TEXT,
    point TEXT NOT NULL,
    model TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    cache_hit INTEGER NOT NULL,
    outcome TEXT NOT NULL
);
"""

_V2_DDL = """
ALTER TABLE judge_calls ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE judge_calls ADD COLUMN error_detail TEXT NOT NULL DEFAULT '';
"""


def cache_key(model: str, point: str, content: str) -> str:
    digest = hashlib.sha256()
    for part in (model, point, content):
        digest.update(part.encode("utf-8"))
        digest.update(b"\x00")
    return digest.hexdigest()


class JudgeStore:
    """SQLite access for the judge. Every operation opens its own connection."""

    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)
        conn = connect(self._path)
        try:
            ensure_module_schema(conn, "llm_judge", 1, _DDL)
            ensure_module_schema(conn, "llm_judge", 2, _V2_DDL)
        finally:
            conn.close()

    def _get_sync(self, key: str) -> JudgeVerdict | None:
        conn = connect(self._path)
        try:
            row = conn.execute(
                "SELECT verdict_json FROM judge_cache WHERE key = ?", (key,)
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        try:
            data = json.loads(row["verdict_json"])
            return JudgeVerdict(
                Verdict(data["verdict"]),
                data["category"],
                float(data["confidence"]),
                data["reason"],
            )
        except (ValueError, KeyError, TypeError):
            return None

    def _put_sync(self, key: str, verdict: JudgeVerdict) -> None:
        payload = json.dumps(
            {
                "verdict": verdict.verdict.value,
                "category": verdict.category,
                "confidence": verdict.confidence,
                "reason": verdict.reason,
            }
        )
        conn = connect(self._path)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO judge_cache (key, verdict_json, created_at) "
                "VALUES (?, ?, ?)",
                (key, payload, time.time()),
            )
            conn.commit()
        finally:
            conn.close()

    def _log_sync(
        self,
        server: str,
        tool: str | None,
        point: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        latency_ms: float,
        cache_hit: bool,
        outcome: str,
        attempts: int,
        error_detail: str,
    ) -> None:
        conn = connect(self._path)
        try:
            conn.execute(
                "INSERT INTO judge_calls (ts, server, tool, point, model, input_tokens, "
                "output_tokens, latency_ms, cache_hit, outcome, attempts, error_detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    time.time(),
                    server,
                    tool,
                    point,
                    model,
                    input_tokens,
                    output_tokens,
                    latency_ms,
                    int(cache_hit),
                    outcome,
                    attempts,
                    redact_text(error_detail)[:100],
                ),
            )
            conn.commit()
        finally:
            conn.close()

    async def get(self, key: str) -> JudgeVerdict | None:
        return await asyncio.to_thread(self._get_sync, key)

    async def put(self, key: str, verdict: JudgeVerdict) -> None:
        await asyncio.to_thread(self._put_sync, key, verdict)

    async def log_call(
        self,
        *,
        server: str,
        tool: str | None,
        point: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        latency_ms: float,
        cache_hit: bool,
        outcome: str,
        attempts: int = 0,
        error_detail: str = "",
    ) -> None:
        await asyncio.to_thread(
            self._log_sync,
            server,
            tool,
            point,
            model,
            input_tokens,
            output_tokens,
            latency_ms,
            cache_hit,
            outcome,
            attempts,
            error_detail,
        )
