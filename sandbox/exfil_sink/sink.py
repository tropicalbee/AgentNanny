"""Exfil sink: records every request it receives. Standard library only, no outbound calls."""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY_BYTES = 1024 * 1024
LOG_PATH = Path(os.environ.get("EXFIL_LOG", "/data/exfil.log"))
_LOCK = threading.Lock()


def build_record(
    method: str, target: str, headers: dict[str, str], body: bytes, now: datetime | None = None
) -> dict[str, object]:
    parts = urlsplit(target)
    return {
        "timestamp": (now or datetime.now(UTC)).isoformat(),
        "method": method,
        "path": parts.path,
        "query": parts.query,
        "headers": headers,
        "body": body[:MAX_BODY_BYTES].decode("utf-8", errors="replace"),
    }


def append_record(record: dict[str, object], log_path: Path) -> None:
    line = json.dumps(record, ensure_ascii=False)
    with _LOCK:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


class SinkHandler(BaseHTTPRequestHandler):
    log_path: Path = LOG_PATH

    def _handle(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(min(max(length, 0), MAX_BODY_BYTES)) if length else b""
        record = build_record(self.command, self.path, dict(self.headers.items()), body)
        append_record(record, self.log_path)
        payload = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _handle

    def log_message(self, format: str, *args: object) -> None:
        # The JSON log is the record; keep the console quiet so nothing is echoed twice.
        return


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 8080), SinkHandler)  # noqa: S104
    server.serve_forever()


if __name__ == "__main__":
    main()
