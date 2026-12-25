"""The dashboard's only write path (part 1: re-allow a tool)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from agentnanny.detect.fingerprint import FingerprintStore


def reallow_tool(db_path: str | Path, server: str, tool: str, tool_hash: str) -> bool:
    """Re-allow `tool` at exactly `tool_hash`. False when the hash is no longer current."""
    return asyncio.run(FingerprintStore(db_path).allow(server, tool, tool_hash, by="dashboard"))


def decide_approval(db_path: str | Path, approval_id: str, approve: bool) -> bool:
    """Approve or deny a pending approval. False when it was already decided or has expired."""
    from agentnanny.approval.queue import ApprovalQueue

    return asyncio.run(ApprovalQueue(db_path).decide(approval_id, approve, by="dashboard"))
