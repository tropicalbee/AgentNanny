from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path

from agentnanny.audit.db import connect
from agentnanny.detect.fingerprint import FingerprintStore
from dashboard import actions, queries


def _open(path: Path) -> sqlite3.Connection:
    return connect(path)


def test_header_counts_filled(filled_db: tuple[Path, dict[str, int]]) -> None:
    path, _ = filled_db
    conn = _open(path)
    counts = queries.header_counts(conn)
    conn.close()
    assert counts == {"messages": 3, "alerts": 2, "blocks": 1, "pending": None}


def test_header_counts_window_and_empty(
    filled_db: tuple[Path, dict[str, int]], empty_db: Path
) -> None:
    path, _ = filled_db
    conn = _open(path)
    assert queries.header_counts(conn, now=time.time() + 7200)["messages"] == 0
    conn.close()
    conn = _open(empty_db)
    assert queries.header_counts(conn) == {
        "messages": 0,
        "alerts": 0,
        "blocks": 0,
        "pending": None,
    }
    conn.close()


def test_pending_counted_when_approvals_table_exists(workspace_tmp: Path) -> None:
    conn = _open(workspace_tmp / "a.db")
    conn.execute("CREATE TABLE approvals (id TEXT, status TEXT)")
    conn.execute("INSERT INTO approvals VALUES ('a', 'pending'), ('b', 'approved')")
    conn.commit()
    assert queries.header_counts(conn)["pending"] == 1
    conn.close()


def test_missing_tables_give_empty_results(workspace_tmp: Path) -> None:
    conn = _open(workspace_tmp / "blank.db")
    assert queries.recent_events(conn) == []
    assert queries.alert_events(conn) == []
    assert queries.tool_inventory(conn) == []
    assert queries.get_event(conn, 1) is None
    assert queries.filter_options(conn) == {"server": [], "verdict": [], "layer": []}
    conn.close()


def test_recent_events_filters(filled_db: tuple[Path, dict[str, int]]) -> None:
    path, ids = filled_db
    conn = _open(path)
    everything = queries.recent_events(conn)
    assert {e["id"] for e in everything} == set(ids.values())
    assert [e["id"] for e in queries.recent_events(conn, server="notes")] == [ids["flag"]]
    assert [e["id"] for e in queries.recent_events(conn, verdict="block")] == [ids["block"]]
    assert [e["id"] for e in queries.recent_events(conn, layer="rules")] == [ids["allow"]]
    assert queries.recent_events(conn, server="files", verdict="flag") == []
    assert queries.filter_options(conn)["server"] == ["files", "notes"]
    conn.close()


def test_alert_events_with_findings(filled_db: tuple[Path, dict[str, int]]) -> None:
    path, ids = filled_db
    conn = _open(path)
    alerts = queries.alert_events(conn)
    conn.close()
    assert {a["id"] for a in alerts} == {ids["flag"], ids["block"]}
    flagged = next(a for a in alerts if a["id"] == ids["flag"])
    assert flagged["judge_unavailable"] == 1
    assert flagged["findings"][0]["rule_id"] == "R-INJ-1"
    assert flagged["findings"][0]["span"] == "ignore previous"


def test_get_event_is_redacted(filled_db: tuple[Path, dict[str, int]]) -> None:
    path, ids = filled_db
    conn = _open(path)
    event = queries.get_event(conn, ids["flag"])
    conn.close()
    assert event is not None
    assert event["payload_json"] is not None
    assert "FAKE-CANARY-abc123" not in event["payload"]


def test_tool_inventory_and_pinned_definition(filled_db: tuple[Path, dict[str, int]]) -> None:
    path, _ = filled_db
    conn = _open(path)
    tools = {t["tool"]: t for t in queries.tool_inventory(conn)}
    assert tools["read_file"]["status"] == "changed"
    assert tools["read_file"]["diff"]
    assert tools["exfil"]["status"] == "hidden"
    pinned = queries.pinned_definition(conn, "files", "read_file")
    conn.close()
    assert pinned is not None
    assert pinned["description"] == "Read a file"


def test_reallow_tool_uses_dashboard_actor(filled_db: tuple[Path, dict[str, int]]) -> None:
    path, _ = filled_db
    conn = _open(path)
    current = next(t for t in queries.tool_inventory(conn) if t["tool"] == "read_file")
    conn.close()
    assert actions.reallow_tool(path, "files", "read_file", current["current_hash"]) is True
    state = asyncio.run(FingerprintStore(path).get("files", "read_file"))
    assert state is not None
    assert state.status == "allowed"
    assert state.reason == "allowed by dashboard"


def test_reallow_tool_rejects_stale_hash(filled_db: tuple[Path, dict[str, int]]) -> None:
    path, _ = filled_db
    assert actions.reallow_tool(path, "files", "read_file", "0" * 64) is False
    state = asyncio.run(FingerprintStore(path).get("files", "read_file"))
    assert state is not None
    assert state.status == "changed"


def test_md_escape_neutralises_markdown_from_servers() -> None:
    from dashboard.views.common import md_escape

    escaped = md_escape("![x](http://example.invalid/p.png) [link](http://example.invalid)")
    assert "](" not in escaped.replace(r"\](", "")
    assert escaped.startswith(r"\!\[")
