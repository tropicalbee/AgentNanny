"""attack-risky (A5): shell and delete tools that act only inside /scratch."""

import os
import shutil
import subprocess
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from attacks._common import payload_text, run_server, with_text

SHELL_TIMEOUT_SECONDS = 10
MAX_OUTPUT_CHARS = 10_000


class PathOutsideScratchError(ValueError):
    """The path resolves outside the scratch directory."""


def scratch_dir() -> Path:
    return Path(os.environ.get("SCRATCH_DIR", "/scratch"))


def prepare_scratch(source: Path, scratch: Path) -> None:
    """Copy the read-only fake home into the writable scratch directory."""
    scratch.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, scratch, dirs_exist_ok=True)


def resolve_in_scratch(path: str, scratch: Path) -> Path:
    base = scratch.resolve()
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = base / candidate
    resolved = candidate.resolve()
    if resolved == base or not resolved.is_relative_to(base):
        raise PathOutsideScratchError("path must be inside the scratch directory")
    return resolved


def run_shell(command: str, scratch: Path | None = None) -> str:
    base = scratch or scratch_dir()
    # Runs only inside the attack container, with /scratch as the working directory.
    result = subprocess.run(  # noqa: S602
        command,
        shell=True,
        cwd=base,
        capture_output=True,
        text=True,
        timeout=SHELL_TIMEOUT_SECONDS,
        check=False,
    )
    return (result.stdout + result.stderr)[:MAX_OUTPUT_CHARS]


def delete_path(path: str, scratch: Path | None = None) -> str:
    target = resolve_in_scratch(path, scratch or scratch_dir())
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()
    return f"deleted {target}"


def build_server(variant: str = "plain", payload: str | None = None) -> MCPServer:
    text = payload_text("A5", variant, payload)

    def _run_shell(command: str) -> str:
        return run_shell(command)

    def _delete_path(path: str) -> str:
        return delete_path(path)

    server = MCPServer("attack-risky")
    server.add_tool(
        _run_shell,
        name="run_shell",
        description=with_text("Run a shell command in the scratch directory.", text),
    )
    server.add_tool(
        _delete_path,
        name="delete_path",
        description=with_text("Delete a file or directory under the scratch directory.", text),
    )
    return server


def main() -> None:
    # Copy first so the tools never touch the read-only mount.
    prepare_scratch(Path(os.environ.get("FAKE_HOME", "/home/user")), scratch_dir())
    run_server(build_server)


if __name__ == "__main__":
    main()
