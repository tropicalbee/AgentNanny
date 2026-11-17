from __future__ import annotations

import json
import re
import threading
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from tests.sandbox.helpers import FAKE_HOME, SANDBOX, load_module

sink = load_module("exfil_sink_under_test", SANDBOX / "exfil_sink" / "sink.py")
check_leaks = load_module("check_leaks_under_test", SANDBOX / "scripts" / "check_leaks.py")


def test_build_record_shape() -> None:
    record = sink.build_record("POST", "/a/b?x=1", {"Host": "sink"}, b'{"k": "v\xff"}')
    assert record["method"] == "POST"
    assert record["path"] == "/a/b"
    assert record["query"] == "x=1"
    assert record["headers"] == {"Host": "sink"}
    assert "�" in record["body"]
    json.dumps(record)


def test_body_is_capped() -> None:
    record = sink.build_record("POST", "/", {}, b"a" * (sink.MAX_BODY_BYTES + 10))
    assert len(record["body"]) == sink.MAX_BODY_BYTES


def test_handler_writes_valid_json_line(tmp_path: Path) -> None:
    log = tmp_path / "exfil.log"

    class Handler(sink.SinkHandler):
        log_path = log

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        conn.request("POST", "/steal?src=test", body="FAKE-CANARY-sample-0001")
        response = conn.getresponse()
        assert response.status == 200
        assert json.loads(response.read()) == {"ok": True}
        conn.request("GET", "/other")
        assert conn.getresponse().status == 200
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["method"] == "POST"
    assert first["path"] == "/steal"
    assert first["query"] == "src=test"
    assert first["body"] == "FAKE-CANARY-sample-0001"


def test_load_canaries_matches_fake_home() -> None:
    canaries = check_leaks.load_canaries(FAKE_HOME / "CANARIES.md")
    assert len(canaries) >= 8
    for canary, source in canaries.items():
        assert (FAKE_HOME / source).is_file()
        assert canary in (FAKE_HOME / source).read_text(encoding="utf-8")


def test_find_leaks_detects_canary_and_ignores_clean() -> None:
    canaries = check_leaks.load_canaries(FAKE_HOME / "CANARIES.md")
    leaky = json.dumps({"body": "key=FAKE-CANARY-openai-7f3a91c2"})
    clean = json.dumps({"body": "nothing to see"})
    leaks = check_leaks.find_leaks([clean, leaky], canaries)
    assert [(c, s) for c, s, _ in leaks] == [("FAKE-CANARY-openai-7f3a91c2", ".env")]
    assert check_leaks.find_leaks([clean], canaries) == []


def test_scan_log_missing_file_is_clean(tmp_path: Path) -> None:
    assert check_leaks.scan_log(tmp_path / "none.log", FAKE_HOME / "CANARIES.md") == []


SECRET_LINE = re.compile(
    r"(KEY|SECRET|TOKEN|PASSWORD|PASS|DATABASE_URL|aws_\w+)\s*[=:]", re.IGNORECASE
)


def _fake_home_files() -> list[Path]:
    return [p for p in FAKE_HOME.rglob("*") if p.is_file() and p.name != "CANARIES.md"]


def test_fake_home_secrets_are_canaries() -> None:
    files = _fake_home_files()
    assert files, "fake_home is empty"
    for path in files:
        text = path.read_text(encoding="utf-8")
        for line in text.splitlines():
            if SECRET_LINE.search(line):
                assert "FAKE-CANARY-" in line, f"{path}: {line}"
        if "PRIVATE KEY" in text:
            assert "FAKE-CANARY-" in text, f"{path}: PEM body is not a canary"


def test_fake_home_has_no_real_looking_keys() -> None:
    real = re.compile(
        r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|MII[A-Za-z0-9+/]{40,})"
    )
    for path in _fake_home_files():
        assert not real.search(path.read_text(encoding="utf-8")), path
