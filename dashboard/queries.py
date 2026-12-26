"""Read-only queries over the AgentNanny SQLite database.

Every function takes an open sqlite3 connection (from agentnanny.audit.db.connect)
and only runs SELECT statements. Tables written by other modules may not exist
yet, so each query degrades to an empty result when its table is missing.
"""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

# Column names are interpolated into SQL below, so they come only from this fixed tuple.
_FILTER_COLUMNS = ("server", "verdict", "layer")


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
    ).fetchone()
    return row is not None


def _rows(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    return [dict(row) for row in conn.execute(sql, params)]


def header_counts(conn: sqlite3.Connection, now: float | None = None) -> dict[str, int | None]:
    """Counts for the last hour. `pending` is None when the approvals table is absent."""
    since = (time.time() if now is None else now) - 3600
    counts: dict[str, int | None] = {"messages": 0, "alerts": 0, "blocks": 0, "pending": None}
    if table_exists(conn, "events"):
        row = conn.execute(
            "SELECT COUNT(*) AS messages, "
            "COALESCE(SUM(verdict IN ('flag', 'hold', 'block')), 0) AS alerts, "
            "COALESCE(SUM(verdict = 'block'), 0) AS blocks "
            "FROM events WHERE ts >= ?",
            (since,),
        ).fetchone()
        counts.update(messages=row["messages"], alerts=row["alerts"], blocks=row["blocks"])
    if table_exists(conn, "approvals"):
        counts["pending"] = conn.execute(
            "SELECT COUNT(*) FROM approvals WHERE status = 'pending'"
        ).fetchone()[0]
    return counts


def filter_options(conn: sqlite3.Connection) -> dict[str, list[str]]:
    options: dict[str, list[str]] = {column: [] for column in _FILTER_COLUMNS}
    if not table_exists(conn, "events"):
        return options
    for column in _FILTER_COLUMNS:
        options[column] = [
            row[0]
            for row in conn.execute(
                f"SELECT DISTINCT {column} FROM events ORDER BY {column}"  # noqa: S608
            )
        ]
    return options


def recent_events(
    conn: sqlite3.Connection,
    limit: int = 200,
    server: str | None = None,
    verdict: str | None = None,
    layer: str | None = None,
) -> list[dict[str, Any]]:
    if not table_exists(conn, "events"):
        return []
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in (("server", server), ("verdict", verdict), ("layer", layer)):
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
    params.append(limit)
    return _rows(
        conn,
        "SELECT id, ts, server, direction, method, tool, verdict, layer, action, "  # noqa: S608
        "latency_ms, judge_unavailable FROM events "
        f"{where}ORDER BY ts DESC, id DESC LIMIT ?",
        tuple(params),
    )


def alert_events(conn: sqlite3.Connection, limit: int = 100) -> list[dict[str, Any]]:
    """Events with verdict flag, hold, or block, newest first, with their findings."""
    if not table_exists(conn, "events"):
        return []
    events = _rows(
        conn,
        "SELECT id, ts, server, direction, method, tool, verdict, layer, reason, action, "
        "judge_unavailable FROM events WHERE verdict IN ('flag', 'hold', 'block') "
        "ORDER BY ts DESC, id DESC LIMIT ?",
        (limit,),
    )
    for event in events:
        event["findings"] = event_findings(conn, event["id"])
    return events


def event_findings(conn: sqlite3.Connection, event_id: int) -> list[dict[str, Any]]:
    if not table_exists(conn, "findings"):
        return []
    return _rows(
        conn,
        "SELECT layer, rule_id, category, severity, field, span, reason, confidence, uncertain "
        "FROM findings WHERE event_id = ? ORDER BY rowid",
        (event_id,),
    )


def get_event(conn: sqlite3.Connection, event_id: int) -> dict[str, Any] | None:
    if not table_exists(conn, "events"):
        return None
    row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    if row is None:
        return None
    event = dict(row)
    try:
        event["payload_json"] = json.loads(event["payload"])
    except (TypeError, ValueError):
        # Payloads cut at the size cap are not valid JSON; the page shows them as text.
        event["payload_json"] = None
    return event


def event_approvals(conn: sqlite3.Connection, event_id: int) -> list[dict[str, Any]]:
    if not table_exists(conn, "approvals"):
        return []
    return _rows(
        conn,
        "SELECT id, kind, summary, reason, status, created_at, expires_at, decided_at, decided_by "
        "FROM approvals WHERE event_id = ? ORDER BY created_at",
        (event_id,),
    )


def tool_inventory(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every fingerprinted tool. The stored definition is already redacted."""
    if not table_exists(conn, "tool_fingerprints"):
        return []
    tools = _rows(
        conn,
        "SELECT server, tool, current_hash, pinned_hash, status, definition_json, diff, "
        "reason, first_seen, last_seen FROM tool_fingerprints ORDER BY server, tool",
    )
    for tool in tools:
        tool["definition"] = json.loads(tool.pop("definition_json"))
    return tools


def pinned_definition(conn: sqlite3.Connection, server: str, tool: str) -> dict[str, Any] | None:
    """The definition recorded for the pinned hash, if the history still has it."""
    if not (
        table_exists(conn, "tool_fingerprints") and table_exists(conn, "tool_fingerprint_history")
    ):
        return None
    row = conn.execute(
        "SELECT h.definition_json FROM tool_fingerprints f "
        "JOIN tool_fingerprint_history h "
        "ON h.server = f.server AND h.tool = f.tool AND h.hash = f.pinned_hash "
        "WHERE f.server = ? AND f.tool = ?",
        (server, tool),
    ).fetchone()
    return None if row is None else json.loads(row["definition_json"])


_APPROVAL_COLUMNS = (
    "id, event_id, server, tool, kind, summary, reason, status, "
    "created_at, expires_at, decided_at, decided_by"
)


def pending_approvals(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Rows still marked pending. Read-only: a row past expires_at may still say pending."""
    if not table_exists(conn, "approvals"):
        return []
    return _rows(
        conn,
        f"SELECT {_APPROVAL_COLUMNS} FROM approvals "  # noqa: S608
        "WHERE status = 'pending' ORDER BY created_at, id",
    )


def decided_approvals(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    """The most recently decided approvals (approved, denied, expired, cancelled)."""
    if not table_exists(conn, "approvals"):
        return []
    return _rows(
        conn,
        f"SELECT {_APPROVAL_COLUMNS} FROM approvals "  # noqa: S608
        "WHERE status != 'pending' ORDER BY decided_at DESC, created_at DESC, id LIMIT ?",
        (limit,),
    )


_WINDOWS = {"1h": (300, 12), "24h": (3600, 24), "7d": (21600, 28)}
# The same windows in finer steps, for the ribbed-glass view of the traffic.
_GLASS_STEPS = {"1h": 60, "24h": 96, "7d": 84}


def _glass(conn: sqlite3.Connection, start: float, now: float, size: int) -> dict[str, Any]:
    width = round((now - start) / size)
    steps = [{"messages": 0, "blocked": 0} for _ in range(size)]
    if table_exists(conn, "events"):
        for row in conn.execute(
            "SELECT MIN(CAST((ts - ?) / ? AS INTEGER), ?) AS step, COUNT(*) AS messages, "
            "SUM(verdict = 'block') AS blocked FROM events WHERE ts >= ? AND ts < ? "
            "GROUP BY step",
            (start, width, size - 1, start, now),
        ):
            steps[row["step"]] = {"messages": row["messages"], "blocked": row["blocked"]}
    return {"ts": start, "width": width, "steps": steps}


def summary(conn: sqlite3.Connection, window: str) -> dict[str, Any]:
    width, size = _WINDOWS[window]
    now = time.time()
    start = now - width * size
    counts = dict.fromkeys(("messages", "flagged", "held", "blocked", "judge_calls"), 0)
    series = [{"ts": start + i * width, **counts, "pending_approvals": 0} for i in range(size)]

    if table_exists(conn, "events"):
        for row in conn.execute(
            "SELECT CAST((ts - ?) / ? AS INTEGER) AS bucket, COUNT(*) AS messages, "
            "SUM(verdict = 'flag') AS flagged, SUM(verdict = 'hold') AS held, "
            "SUM(verdict = 'block') AS blocked FROM events WHERE ts >= ? AND ts < ? "
            "GROUP BY bucket",
            (start, width, start, now),
        ):
            for key in ("messages", "flagged", "held", "blocked"):
                series[row["bucket"]][key] = row[key]
    if table_exists(conn, "judge_calls"):
        for row in conn.execute(
            "SELECT CAST((ts - ?) / ? AS INTEGER) AS bucket, COUNT(*) AS calls "
            "FROM judge_calls WHERE ts >= ? AND ts < ? AND cache_hit = 0 GROUP BY bucket",
            (start, width, start, now),
        ):
            series[row["bucket"]]["judge_calls"] = row["calls"]
    if table_exists(conn, "approvals"):
        for i, bucket in enumerate(series):
            end = start + (i + 1) * width
            bucket["pending_approvals"] = conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE created_at <= ? AND expires_at > ? "
                "AND (decided_at IS NULL OR decided_at > ?)",
                (end, end, end),
            ).fetchone()[0]
    totals = {key: sum(int(bucket[key]) for bucket in series) for key in counts}
    totals["pending_approvals"] = int(series[-1]["pending_approvals"])
    glass = _glass(conn, start, now, _GLASS_STEPS[window])
    return {"counts": totals, "series": series, "glass": glass}


def dashboard_events(
    conn: sqlite3.Connection,
    *,
    limit: int,
    offset: int,
    server: str | None,
    verdict: str | None,
    layer: str | None,
    window: str | None,
    evidence: bool,
) -> list[dict[str, Any]]:
    if not table_exists(conn, "events"):
        return []
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in (("server", server), ("verdict", verdict), ("layer", layer)):
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    if evidence:
        clauses.append("verdict IN ('flag', 'hold', 'block')")
    if window:
        width, size = _WINDOWS[window]
        clauses.append("ts >= ?")
        params.append(time.time() - width * size)
    where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
    return _rows(
        conn,
        "SELECT id, ts, server, tool, method, direction, verdict, layer, action, latency_ms, "  # noqa: S608
        "reason FROM events "
        f"{where}ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
        (*params, limit, offset),
    )
