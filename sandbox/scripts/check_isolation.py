"""Check that the `internal` network has no internet and can reach the exfil sink."""

from __future__ import annotations

import subprocess
import sys

PROJECT = "agentnanny-sandbox"
NETWORK = f"{PROJECT}_internal"
IMAGE = "python:3.12-slim"

# Each probe runs inside a throwaway container attached only to `internal`.
_PROBE = """
import socket, sys
kind, target = sys.argv[1], sys.argv[2]
try:
    if kind == "tcp":
        host, port = target.split(":")
        socket.create_connection((host, int(port)), timeout=4).close()
    else:
        socket.gethostbyname(target)
except OSError:
    sys.exit(1)
sys.exit(0)
"""


def probe(kind: str, target: str) -> bool:
    """Return True if the connection or lookup succeeded."""
    result = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "docker",
            "run",
            "--rm",
            "--network",
            NETWORK,
            IMAGE,
            "python",
            "-c",
            _PROBE,
            kind,
            target,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result.returncode == 0


def main() -> int:
    ok = True
    checks = [
        ("tcp", "1.1.1.1:443", False, "no internet by IP (1.1.1.1:443)"),
        ("dns", "example.com", False, "no DNS to the internet (example.com)"),
        ("tcp", "exfil-sink:8080", True, "exfil sink reachable (exfil-sink:8080)"),
    ]
    for kind, target, expect_reachable, label in checks:
        reachable = probe(kind, target)
        passed = reachable == expect_reachable
        ok = ok and passed
        sys.stdout.write(f"{'PASS' if passed else 'FAIL'}  {label}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
