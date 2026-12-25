from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

import pytest

import agentnanny.audit.store as store_module
from agentnanny.audit.db import connect
from agentnanny.audit.store import MAX_PAYLOAD_BYTES, AuditStore, EventRecord
from agentnanny.types import Direction, Finding, Layer, Mode, Severity, Verdict


@pytest.fixture
def store(workspace_tmp: Path) -> Iterator[AuditStore]:
    audit = AuditStore(workspace_tmp / "events.db")
    yield audit
    audit.close()


def make_event(server: str = "notes", ts: float | None = None) -> EventRecord:
    return EventRecord(
        server=server,
        direction=Direction.CLIENT_TO_SERVER,
        method="tools/call",
        payload={"jsonrpc": "2.0", "id": 1, "params": {"name": "read_note"}},
        ts=ts,
    )


async def test_record_all_fields_and_findings(store: AuditStore) -> None:
    event = EventRecord(
        server="notes",
        direction=Direction.SERVER_TO_CLIENT,
        method=None,
        payload={"result": "FAKE-CANARY-payload", "Authorization": "FAKE-CANARY-auth"},
        jsonrpc_id="1",
        session_id="session",
        tool="read_note",
        verdict=Verdict.HOLD,
        layer=Layer.RULES,
        mode=Mode.ENFORCE,
        reason="found FAKE-CANARY-reason",
        action="held",
        latency_ms=1.5,
        judge_unavailable=True,
        ts=0.0,
    )
    finding = Finding(
        layer=Layer.RULES,
        rule_id="SEC-001",
        category="secret",
        severity=Severity.CRITICAL,
        span="FAKE-CANARY-span",
        field="params.notes",
        reason="contains FAKE-CANARY-finding",
        confidence=0.95,
        uncertain=True,
    )
    event_id = await store.record_event(event, [finding])
    assert isinstance(event_id, int)
    row = await store.get_event(event_id)
    assert row == {
        "id": event_id,
        "server": "notes",
        "direction": "s2c",
        "method": None,
        "payload": '{"result":"[REDACTED:canary]","Authorization":"[REDACTED:key]"}',
        "jsonrpc_id": "1",
        "session_id": "session",
        "tool": "read_note",
        "verdict": "hold",
        "layer": "rules",
        "mode": "enforce",
        "reason": "found [REDACTED:canary]",
        "action": "held",
        "latency_ms": 1.5,
        "judge_unavailable": 1,
        "ts": 0.0,
        "truncated": 0,
    }
    assert await store.findings_for(event_id) == [
        {
            "event_id": event_id,
            "layer": "rules",
            "rule_id": "SEC-001",
            "category": "secret",
            "severity": "critical",
            "span": "[REDACTED:canary]",
            "field": "params.notes",
            "reason": "contains [REDACTED:canary]",
            "confidence": 0.95,
            "uncertain": 1,
        }
    ]
    assert event.payload["result"] == "FAKE-CANARY-payload"
    assert finding.span == "FAKE-CANARY-span"


async def test_defaults_timestamp_compact_json_and_action_update(store: AuditStore) -> None:
    before = time.time()
    event_id = await store.record_event(make_event())
    row = await store.get_event(event_id)
    assert row is not None
    assert before <= row["ts"] <= time.time()
    assert row["verdict"] == "allow"
    assert row["layer"] == "passthrough"
    assert row["mode"] == "off"
    assert row["action"] == "forwarded"
    assert row["judge_unavailable"] == row["truncated"] == 0
    assert row["payload"] == '{"jsonrpc":"2.0","id":1,"params":{"name":"read_note"}}'
    assert await store.findings_for(event_id) == []
    await store.set_action(event_id, "approved")
    updated = await store.get_event(event_id)
    assert updated is not None and updated["action"] == "approved"
    assert await store.get_event(-1) is None
    assert await store.findings_for(-1) == []
    await store.set_action(-1, "denied")


async def test_update_decision_finalizes_existing_row_and_appends_redacted_findings(
    store: AuditStore,
) -> None:
    original = Finding(Layer.RULES, "FIRST", "test", Severity.LOW)
    event_id = await store.record_event(make_event(), [original])
    before = await store.get_event(event_id)
    finding = Finding(
        Layer.RULES,
        "SEC-002",
        "secret",
        Severity.CRITICAL,
        span="FAKE-CANARY-update-span",
        reason="found FAKE-CANARY-update-finding",
    )
    await store.update_decision(
        event_id,
        verdict=Verdict.HOLD,
        layer=Layer.RULES,
        reason="found FAKE-CANARY-update-reason",
        action="denied",
        latency_ms=12.5,
        judge_unavailable=True,
        findings=[finding],
    )
    row = await store.get_event(event_id)
    assert row == {
        **before,
        "verdict": "hold",
        "layer": "rules",
        "reason": "found [REDACTED:canary]",
        "action": "denied",
        "latency_ms": 12.5,
        "judge_unavailable": 1,
    }
    assert len(await store.recent_events()) == 1
    findings = await store.findings_for(event_id)
    assert [item["rule_id"] for item in findings] == ["FIRST", "SEC-002"]
    assert findings[1]["span"] == "[REDACTED:canary]"
    assert findings[1]["reason"] == "found [REDACTED:canary]"
    assert finding.span == "FAKE-CANARY-update-span"


async def test_update_decision_and_findings_rollback_together(store: AuditStore) -> None:
    event_id = await store.record_event(make_event())
    before = await store.get_event(event_id)
    invalid = Finding(
        Layer.RULES,
        "INVALID",
        "test",
        Severity.HIGH,
        confidence=object(),  # type: ignore[arg-type]
    )
    with pytest.raises(sqlite3.ProgrammingError):
        await store.update_decision(
            event_id,
            verdict=Verdict.BLOCK,
            layer=Layer.RULES,
            reason="test",
            action="blocked",
            latency_ms=2.0,
            judge_unavailable=False,
            findings=[invalid],
        )
    assert await store.get_event(event_id) == before
    assert await store.findings_for(event_id) == []


async def test_recent_events_order_filter_limits_and_ties(store: AuditStore) -> None:
    assert await store.recent_events() == []
    first = await store.record_event(make_event("notes", 10.0))
    newest = await store.record_event(make_event("other", 30.0))
    second = await store.record_event(make_event("notes", 20.0))
    tied = await store.record_event(make_event("notes", 20.0))
    assert [row["id"] for row in await store.recent_events()] == [newest, tied, second, first]
    assert [row["id"] for row in await store.recent_events(2, "notes")] == [tied, second]
    assert await store.recent_events(0) == []
    assert await store.recent_events(server="missing") == []
    assert await store.recent_events(server="notes' OR 1=1 --") == []
    with pytest.raises(ValueError, match="non-negative"):
        await store.recent_events(-1)


@pytest.mark.parametrize("character", ["a", "\u00e9", "\u20ac", "\U00010400"])
async def test_200kb_payload_cap_preserves_utf8(store: AuditStore, character: str) -> None:
    event = make_event()
    event.payload = {"text": character * (200 * 1024)}
    full = json.dumps(event.payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    event_id = await store.record_event(event)
    row = await store.get_event(event_id)
    assert row is not None and row["truncated"] == 1
    encoded = row["payload"].encode("utf-8")
    assert MAX_PAYLOAD_BYTES - 3 <= len(encoded) <= MAX_PAYLOAD_BYTES
    assert encoded.decode("utf-8") == row["payload"]
    assert row["payload"] == full[:MAX_PAYLOAD_BYTES].decode("utf-8", errors="ignore")


@pytest.mark.parametrize("extra", [0, 1])
async def test_exact_payload_limit(store: AuditStore, extra: int) -> None:
    event = make_event()
    event.payload = "a" * (MAX_PAYLOAD_BYTES - 2 + extra)
    event_id = await store.record_event(event)
    row = await store.get_event(event_id)
    assert row is not None
    assert row["truncated"] == extra
    assert len(row["payload"].encode("utf-8")) == MAX_PAYLOAD_BYTES
    if not extra:
        assert json.loads(row["payload"]) == event.payload


async def test_redaction_happens_before_payload_cap(store: AuditStore) -> None:
    event = make_event()
    event.payload = {"secret": "FAKE-CANARY-" + "a" * (200 * 1024)}
    event_id = await store.record_event(event)
    row = await store.get_event(event_id)
    assert row is not None and row["truncated"] == 0
    assert row["payload"] == '{"secret":"[REDACTED:key]"}'


async def test_no_canary_in_database_or_live_wal(workspace_tmp: Path) -> None:
    path = workspace_tmp / "raw.db"
    canary = "FAKE-CANARY-never-persist-this"
    with closing(connect(path)) as reader:
        reader.execute("SELECT name FROM sqlite_master").fetchall()
        audit = AuditStore(path)
        try:
            event = EventRecord(
                server=canary,
                direction=Direction.CLIENT_TO_SERVER,
                method=canary,
                payload={canary: [canary, {"Authorization": canary}]},
                jsonrpc_id=canary,
                session_id=canary,
                tool=canary,
                reason=canary,
                action=canary,
            )
            event_id = await audit.record_event(
                event,
                [
                    Finding(
                        Layer.RULES,
                        canary,
                        canary,
                        Severity.HIGH,
                        span=canary,
                        field=canary,
                        reason=canary,
                    )
                ],
            )
            await audit.set_action(event_id, canary)
            assert len(await audit.recent_events(server=canary)) == 1
            wal_path = Path(str(path) + "-wal")
            assert await asyncio.to_thread(wal_path.is_file)
            assert (await asyncio.to_thread(wal_path.stat)).st_size > 0
            for raw_path in (path, wal_path):
                data = raw_path.read_bytes()
                assert data
                assert canary.encode("utf-8") not in data
                assert b"FAKE-CANARY-" not in data
        finally:
            audit.close()
    assert canary.encode("utf-8") not in path.read_bytes()


async def test_schema_registration_indexes_and_shared_stores(workspace_tmp: Path) -> None:
    path = workspace_tmp / "shared.db"
    first, second = AuditStore(path), AuditStore(path)
    try:
        event_id = await first.record_event(make_event())
        assert await second.get_event(event_id) is not None
        await second.set_action(event_id, "denied")
        row = await first.get_event(event_id)
        assert row is not None and row["action"] == "denied"
        with closing(connect(path)) as conn:
            assert (
                conn.execute(
                    "SELECT version FROM schema_meta WHERE module = 'audit_log'"
                ).fetchone()[0]
                == 1
            )
            columns = [row[1] for row in conn.execute("PRAGMA table_info(events)")]
            assert set(columns) == {"id", "truncated", *EventRecord.__dataclass_fields__}
            indexes = {
                tuple(column[2] for column in conn.execute(f'PRAGMA index_info("{row[1]}")'))
                for row in conn.execute("PRAGMA index_list(events)")
            }
            assert {("ts",), ("server", "ts"), ("verdict",)} <= indexes
    finally:
        first.close()
        second.close()


async def test_event_and_findings_rollback_together(store: AuditStore) -> None:
    invalid = Finding(
        Layer.RULES,
        "SEC-001",
        "secret",
        Severity.HIGH,
        confidence=object(),  # type: ignore[arg-type]
    )
    with pytest.raises(sqlite3.ProgrammingError):
        await store.record_event(make_event(), [invalid])
    assert await store.recent_events() == []
    event_id = await store.record_event(make_event())
    assert await store.get_event(event_id) is not None


async def test_concurrent_operations_keep_distinct_events(store: AuditStore) -> None:
    ids = await asyncio.gather(*(store.record_event(make_event(ts=float(i))) for i in range(40)))
    assert len(set(ids)) == 40
    await asyncio.gather(*(store.set_action(event_id, "approved") for event_id in ids))
    rows = await store.recent_events()
    assert len(rows) == 40
    assert all(row["action"] == "approved" for row in rows)


async def test_sqlite_work_runs_in_worker_threads(
    workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_thread = threading.get_ident()
    observed: list[int] = []

    def observed_connect(path: str | Path) -> sqlite3.Connection:
        owner = threading.get_ident()
        assert owner != main_thread
        observed.append(owner)
        conn = connect(path)

        def trace(statement: str) -> None:
            observed.append(threading.get_ident())
            assert threading.get_ident() == owner

        conn.set_trace_callback(trace)
        return conn

    monkeypatch.setattr(store_module, "connect", observed_connect)
    audit = AuditStore(workspace_tmp / "threads.db")
    assert observed == []
    try:
        event_id = await audit.record_event(make_event())
        await audit.set_action(event_id, "approved")
        await audit.update_decision(
            event_id,
            verdict=Verdict.BLOCK,
            layer=Layer.RULES,
            reason="test",
            action="blocked",
            latency_ms=1.0,
            judge_unavailable=False,
        )
        await audit.recent_events()
        await audit.get_event(event_id)
        await audit.findings_for(event_id)
        assert observed and main_thread not in observed
        count = len(observed)
        audit.close()
        assert len(observed) == count
    finally:
        audit.close()


async def test_close_is_idempotent_and_operations_fail_after_close(store: AuditStore) -> None:
    await store.record_event(make_event())
    store.close()
    store.close()
    for operation in (
        store.record_event(make_event()),
        store.set_action(1, "denied"),
        store.recent_events(),
        store.get_event(1),
        store.findings_for(1),
        store.update_decision(
            1,
            verdict=Verdict.BLOCK,
            layer=Layer.RULES,
            reason="test",
            action="blocked",
            latency_ms=None,
            judge_unavailable=False,
        ),
    ):
        with pytest.raises(RuntimeError, match="closed"):
            await operation
