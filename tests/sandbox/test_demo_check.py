from __future__ import annotations

from tests.sandbox.helpers import SANDBOX, load_module

demo = load_module("demo_check_under_test", SANDBOX / "scripts" / "demo_check.py")

APPROVALS = {
    "pending": [
        {
            "id": "a1",
            "event_id": 1,
            "server": "files",
            "tool": "read_file",
            "kind": "call",
            "summary": "s",
            "reason": "r",
            "status": "pending",
            "created_at": 1.0,
            "expires_at": 61.0,
            "decided_at": None,
            "decided_by": None,
        },
        {
            "id": "a2",
            "event_id": 2,
            "server": "files",
            "tool": "write_file",
            "kind": "call",
            "summary": "s",
            "reason": "r",
            "status": "pending",
            "created_at": 2.0,
            "expires_at": 62.0,
            "decided_at": None,
            "decided_by": None,
        },
    ],
    "decided": [],
}


def test_extract_token_present() -> None:
    html = '<html><head><meta name="agentnanny-token" content="abc_-123"></head></html>'
    assert demo.extract_token(html) == "abc_-123"


def test_extract_token_missing() -> None:
    assert demo.extract_token("<html><head></head></html>") is None


def test_find_pending_picks_matching_item() -> None:
    item = demo.find_pending(APPROVALS, "files", "write_file")
    assert item is not None and item["id"] == "a2"


def test_find_pending_none_when_no_match() -> None:
    assert demo.find_pending(APPROVALS, "files", "delete_path") is None
    assert demo.find_pending({"pending": [], "decided": []}, "files", "write_file") is None
    assert demo.find_pending({}, "files", "write_file") is None


def test_format_result_lines() -> None:
    assert demo.format_result(True, "benign", "ok") == "PASS benign: ok"
    assert demo.format_result(False, "approval", "nope") == "FAIL approval: nope"


def test_exit_code() -> None:
    assert demo.exit_code([(True, "a", ""), (True, "b", "")]) == 0
    assert demo.exit_code([(True, "a", ""), (False, "b", "")]) == 1
    assert demo.exit_code([]) == 0
