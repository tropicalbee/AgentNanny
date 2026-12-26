from __future__ import annotations

import asyncio
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from agentnanny.approval.queue import ApprovalQueue
from agentnanny.detect.base import CallContext, Decision
from agentnanny.detect.judge.cache import JudgeStore
from agentnanny.types import Layer, Verdict
from dashboard import api
from dashboard.__main__ import resolve_db_path
from dashboard.api import create_app

ORIGIN = "http://127.0.0.1:8601"


@pytest.fixture
def build(workspace_tmp: Path) -> Path:
    dist = workspace_tmp / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text("<html><head></head><body>AgentNanny</body></html>")
    (assets / "app.js").write_text("void 0;")
    return dist


def client_for(db: Path, dist: Path) -> TestClient:
    return TestClient(create_app(db, dist=dist), base_url=ORIGIN)


def headers(client: TestClient) -> dict[str, str]:
    page = client.get("/")
    match = re.search(r'name="agentnanny-token" content="([^"]+)"', page.text)
    assert match is not None
    return {
        "Origin": ORIGIN,
        "X-AgentNanny-Token": match.group(1),
        "Content-Type": "application/json",
    }


@pytest.mark.parametrize("window", ["1h", "24h", "7d"])
def test_empty_endpoints_and_nonexistent_database(
    workspace_tmp: Path, build: Path, window: str
) -> None:
    path = workspace_tmp / "missing.db"
    with client_for(path, build) as client:
        summary = client.get("/api/summary", params={"window": window})
        assert summary.status_code == 200
        assert set(summary.json()["counts"].values()) == {0}
        assert len(summary.json()["series"]) == {"1h": 12, "24h": 24, "7d": 28}[window]
        glass = summary.json()["glass"]
        assert (len(glass["steps"]), glass["width"]) == {
            "1h": (60, 60),
            "24h": (96, 900),
            "7d": (84, 7200),
        }[window]
        assert client.get("/api/events").json()["events"] == []
        assert client.get("/api/events/1").status_code == 404
        assert client.get("/api/approvals").json() == {"pending": [], "decided": []}
        assert client.get("/api/tools").json() == {"tools": []}
        token = headers(client)
        assert (
            client.post("/api/approvals/absent", json={"approve": True}, headers=token).status_code
            == 409
        )
        assert (
            client.post(
                "/api/tools/reallow",
                json={"server": "files", "tool": "read", "hash": "stale"},
                headers=token,
            ).status_code
            == 409
        )
    assert not path.exists()


def test_records_and_actions(filled_db: tuple[Path, dict[str, int]], build: Path) -> None:
    path, ids = filled_db
    hold = Decision(Verdict.HOLD, Layer.POLICY, reason="Review requested")
    ctx = CallContext("files", None, None, "read_file", event_id=ids["flag"])
    queue = ApprovalQueue(path)
    pending = asyncio.run(queue.create(ctx, "call", hold, "Read a file", 300))
    denied = asyncio.run(queue.create(ctx, "call", hold, "Read a file", 300))
    expired = asyncio.run(queue.create(ctx, "result", hold, "Read a file", 0))
    for cache_hit in (False, True):
        asyncio.run(
            JudgeStore(path).log_call(
                server="files",
                tool="read_file",
                point="tool_call",
                model="test",
                input_tokens=1,
                output_tokens=1,
                latency_ms=2,
                cache_hit=cache_hit,
                outcome="ok",
            )
        )

    with client_for(path, build) as client:
        rows = client.get("/api/events", params={"limit": 2}).json()
        assert [event["id"] for event in rows["events"]] == [ids["block"], ids["flag"]]
        assert rows["more"]
        assert rows["events"][0]["reason"] == "hidden tool"
        assert client.get("/api/events?offset=2").json()["events"][0]["id"] == ids["allow"]
        filtered = client.get("/api/events?server=notes&verdict=flag&layer=judge").json()
        assert [event["id"] for event in filtered["events"]] == [ids["flag"]]
        assert client.get("/api/events?evidence=1h").json()["events"] == rows["events"]
        detail_response = client.get(f"/api/events/{ids['flag']}")
        assert "FAKE-CANARY-" not in detail_response.text
        detail = detail_response.json()
        assert "[REDACTED:" in detail["payload"]
        assert detail["findings"][0]["rule_id"] == "R-INJ-1"
        assert detail["judge_reason"] is None and detail["judge_unavailable"]
        assert {row["id"] for row in detail["approvals"]} == {pending, denied, expired}

        summary = client.get("/api/summary").json()
        assert summary["counts"] == {
            "messages": 3,
            "flagged": 1,
            "held": 0,
            "blocked": 1,
            "judge_calls": 1,
            "pending_approvals": 2,
        }
        assert sum(bucket["messages"] for bucket in summary["series"]) == 3
        for key in ("messages", "blocked"):
            assert sum(step[key] for step in summary["glass"]["steps"]) == summary["counts"][key]
        assert summary["series"][-1]["pending_approvals"] == 2
        assert pending in {row["id"] for row in client.get("/api/approvals").json()["pending"]}
        token = headers(client)
        for approval, approve in ((pending, True), (denied, False)):
            assert (
                client.post(
                    f"/api/approvals/{approval}", json={"approve": approve}, headers=token
                ).status_code
                == 200
            )
        for approval in (pending, expired):
            assert (
                client.post(
                    f"/api/approvals/{approval}", json={"approve": False}, headers=token
                ).status_code
                == 409
            )
        assert {row["status"] for row in client.get("/api/approvals").json()["decided"]} == {
            "approved",
            "denied",
        }
        tools = client.get("/api/tools").json()["tools"]
        changed = next(tool for tool in tools if tool["status"] == "changed")
        assert changed["pinned_definition"] != changed["definition"]
        body = {"server": changed["server"], "tool": changed["tool"]}
        for version, expected in ((changed["pinned_hash"], 409), (changed["current_hash"], 200)):
            assert (
                client.post(
                    "/api/tools/reallow", json={**body, "hash": version}, headers=token
                ).status_code
                == expected
            )
        assert "allowed" in {tool["status"] for tool in client.get("/api/tools").json()["tools"]}


def test_security_headers_and_same_origin(empty_db: Path, build: Path) -> None:
    with client_for(empty_db, build) as client:
        token = headers(client)
        assert headers(client) == token
        for path in ("/", "/evidence/42", "/assets/app.js", "/api/events", "/api/missing"):
            response = client.get(path)
            assert response.headers["content-security-policy"] == (
                "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
            )
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["referrer-policy"] == "no-referrer"
            assert "access-control-allow-origin" not in response.headers
        assert token["X-AgentNanny-Token"] in client.get("/evidence/42").text
        assert client.get("/assets/app.js").text == "void 0;"
        assert client.get("/assets/absent.js").status_code == 404
        assert client.get("/api/missing").status_code == 404
        assert client.get("/api/events", headers={"Host": "localhost:8601"}).status_code == 200
        assert client.get("/api/events", headers={"Host": "localhost:8602"}).status_code == 400
        assert (
            client.get("/api/events", headers={"Host": "example.invalid:8601"}).status_code == 400
        )
        assert client.post("/api/approvals/test", json={"approve": True}).status_code == 403
        for header, value, status in (
            ("Origin", "http://localhost:8601", 403),
            ("Origin", "https://127.0.0.1:8601", 403),
            ("X-AgentNanny-Token", "wrong", 403),
            ("Content-Type", "text/plain", 415),
        ):
            assert (
                client.post(
                    "/api/approvals/test", json={"approve": True}, headers={**token, header: value}
                ).status_code
                == status
            )
        assert (
            client.post("/api/approvals/test", json={"approve": "false"}, headers=token).status_code
            == 400
        )
        assert client.post("/api/tools/reallow", content=b"{", headers=token).status_code == 400
        for query in ("limit=0", "limit=501", "offset=-1", "offset=9223372036854775808"):
            assert client.get(f"/api/events?{query}").status_code == 400
        assert client.get("/api/summary?window=now").status_code == 400
        assert client.get("/api/events?evidence=").status_code == 400


def test_resolve_database_order(workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(workspace_tmp)
    monkeypatch.delenv("AGENTNANNY_DB", raising=False)
    assert resolve_db_path() == Path(".agentnanny/agentnanny.db")
    Path("agentnanny.yaml").write_text("db_path: config.db\n")
    assert resolve_db_path() == Path("config.db")
    monkeypatch.setenv("AGENTNANNY_DB", "env.db")
    assert resolve_db_path() == Path("env.db")
    assert resolve_db_path(Path("cli.db")) == Path("cli.db")


def try_client(path: Path, dist: Path) -> TestClient:
    policy = path.with_name("policy.yaml")
    policy.write_text("mode: enforce\n", encoding="utf-8")
    config = path.with_name("agentnanny.yaml")
    config.write_text(f"policy_path: {policy.as_posix()}\n", encoding="utf-8")
    return TestClient(create_app(path, dist=dist, config_path=config), base_url=ORIGIN)


def test_try_api_validates_requests_and_writes_only_try_history(
    workspace_tmp: Path, build: Path
) -> None:
    path = workspace_tmp / "audit.db"
    original = b"live audit sentinel"
    path.write_bytes(original)
    with try_client(path, build) as client:
        token = headers(client)
        assert client.get("/api/try").json() == {"tries": []}
        body = {"text": "FAKE-CANARY-tryout-example", "placement": "description"}
        assert client.post("/api/try", json=body).status_code == 403
        assert (
            client.post(
                "/api/try", json=body, headers={**token, "Origin": "http://outside.invalid"}
            ).status_code
            == 403
        )
        assert (
            client.post("/api/try", json={**body, "placement": "other"}, headers=token).status_code
            == 400
        )
        assert (
            client.post("/api/try", json={**body, "text": "a" * 8193}, headers=token).status_code
            == 400
        )
        response = client.post("/api/try", json=body, headers=token)
        assert response.status_code == 200
        assert response.json()["findings"]
        assert "[REDACTED:" in response.json()["text"] and "FAKE-CANARY-" not in response.text
        assert client.get("/api/try").json() == {"tries": [response.json()]}
    assert path.read_bytes() == original


def test_try_api_rejects_overlapping_inspections(
    workspace_tmp: Path,
    build: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entered = threading.Event()
    release = threading.Event()
    original = api.try_payload

    async def wait_for_release(*args, **kwargs):
        entered.set()
        assert await asyncio.to_thread(release.wait, 5)
        return await original(*args, **kwargs)

    monkeypatch.setattr(api, "try_payload", wait_for_release)
    body = {"text": "Read a note", "placement": "description"}
    with (
        try_client(workspace_tmp / "audit.db", build) as client,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        token = headers(client)
        running = pool.submit(client.post, "/api/try", json=body, headers=token)
        try:
            assert entered.wait(5)
            assert client.post("/api/try", json=body, headers=token).status_code == 409
        finally:
            release.set()
        assert running.result(timeout=5).status_code == 200
