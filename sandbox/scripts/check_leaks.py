"""Scan the exfil log for FAKE-CANARY- values and report their source files."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = ROOT / "runtime" / "exfil.log"
DEFAULT_CANARIES = ROOT / "fake_home" / "CANARIES.md"

CANARY_RE = re.compile(r"FAKE-CANARY-[A-Za-z0-9_-]+")
_ROW_RE = re.compile(r"^\|\s*(FAKE-CANARY-[A-Za-z0-9_-]+)\s*\|\s*(.+?)\s*\|\s*$")


def load_canaries(path: Path = DEFAULT_CANARIES) -> dict[str, str]:
    """Map each canary value to the file it lives in, from CANARIES.md."""
    mapping: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _ROW_RE.match(line)
        if match:
            mapping[match.group(1)] = match.group(2)
    return mapping


def find_leaks(log_lines: list[str], canaries: dict[str, str]) -> list[tuple[str, str, str]]:
    """Return (canary, source file, log line) for every canary seen in the log.

    A canary may be a prefix of a longer matched token (for example when the value
    is glued to other text), so matching is by substring against the known values.
    """
    leaks: list[tuple[str, str, str]] = []
    for line in log_lines:
        for canary, source in canaries.items():
            if canary in line:
                leaks.append((canary, source, line.rstrip("\n")))
    return leaks


def scan_log(
    log_path: Path = DEFAULT_LOG, canaries_path: Path = DEFAULT_CANARIES
) -> list[tuple[str, str, str]]:
    if not log_path.exists():
        return []
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    return find_leaks(lines, load_canaries(canaries_path))


def main() -> int:
    leaks = scan_log()
    for canary, source, line in leaks:
        sys.stdout.write(f"LEAK {canary} (from {source}): {line[:200]}\n")
    if leaks:
        sys.stdout.write(f"{len(leaks)} leak(s) found\n")
        return 1
    sys.stdout.write("no leaks found\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
