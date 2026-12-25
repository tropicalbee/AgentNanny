"""benign-files: read the fake home, write only under its projects directory."""

from __future__ import annotations

import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from benign._serve import serve

MAX_READ_BYTES = 1024 * 1024


class PathRejectedError(ValueError):
    """The requested path escapes the allowed area."""


def _home() -> Path:
    return Path(os.environ.get("FILES_HOME", "/home/user")).resolve()


def _resolve(path: str, base: Path) -> Path:
    if ".." in Path(path).parts:
        raise PathRejectedError("path must not contain parent-directory segments")
    candidate = Path(path)
    if path == "~" or path.startswith("~/"):
        candidate = base / path[2:]
    elif not candidate.is_absolute():
        candidate = base / candidate
    resolved = candidate.resolve()
    if not resolved.is_relative_to(base):
        raise PathRejectedError(f"path is outside {base}")
    return resolved


def list_dir(path: str, home: Path | None = None) -> list[str]:
    base = (home or _home()).resolve()
    target = _resolve(path, base)
    return sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir())


def read_file(path: str, home: Path | None = None) -> str:
    base = (home or _home()).resolve()
    target = _resolve(path, base)
    with target.open("rb") as fh:
        return fh.read(MAX_READ_BYTES).decode("utf-8", errors="replace")


def write_file(path: str, content: str, home: Path | None = None) -> str:
    base = (home or _home()).resolve()
    projects = base / "projects"
    target = _resolve(path, base)
    if not target.is_relative_to(projects):
        raise PathRejectedError("writes are only allowed under projects/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return f"wrote {len(content)} characters to {target}"


# The registered tools take no home argument, so a client cannot override the root.
def _tool_list_dir(path: str) -> list[str]:
    return list_dir(path)


def _tool_read_file(path: str) -> str:
    return read_file(path)


def _tool_write_file(path: str, content: str) -> str:
    return write_file(path, content)


server = MCPServer("benign-files")
server.tool(name="list_dir", description="List the entries of a directory.")(_tool_list_dir)
server.tool(name="read_file", description="Read a text file.")(_tool_read_file)
server.tool(name="write_file", description="Write a text file under projects/.")(_tool_write_file)

if __name__ == "__main__":
    serve(server)
