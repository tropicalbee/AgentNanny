from __future__ import annotations

import asyncio
from typing import Literal

import anyio

from agentnanny.approval.queue import ApprovalQueue
from agentnanny.detect.base import CallContext, Decision
from agentnanny.detect.fingerprint import FingerprintStore


class QueueHoldHandler:
    def __init__(
        self, queue: ApprovalQueue, fingerprints: FingerprintStore, timeout_s: float
    ) -> None:
        self._queue = queue
        self._fingerprints = fingerprints
        self._timeout_s = timeout_s

    async def request_approval(
        self, ctx: CallContext, kind: Literal["call", "result"], decision: Decision, summary: str
    ) -> bool:
        creation = asyncio.create_task(
            self._queue.create(ctx, kind, decision, summary, self._timeout_s)
        )
        approval_id = None
        try:
            approval_id = await asyncio.shield(creation)
            if await self._queue.wait(approval_id) != "approved":
                return False
            pin_hash = decision.metadata.get("pin_tool_hash")
            if pin_hash:
                if ctx.tool is None:
                    return False
                row = await asyncio.to_thread(self._queue._get, approval_id)
                if row is None:
                    return False
                return await self._fingerprints.pin(
                    ctx.server, ctx.tool, pin_hash, by=row["decided_by"]
                )
            return True
        except asyncio.CancelledError:
            # Shield both an in-flight INSERT and the terminal update: cancellation
            # must not leave a pending row after its waiting client has gone away.
            with anyio.CancelScope(shield=True):
                if approval_id is None:
                    approval_id = await asyncio.shield(creation)
                await asyncio.shield(self._queue._cancel(approval_id))
            raise
