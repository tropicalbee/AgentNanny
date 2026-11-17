from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PendingRequest:
    method: str
    params: dict[str, Any]
    event_id: int
    expires_at: float
    wire_id: str | int | None = None


class PendingRequests:
    def __init__(self, ttl_s: float = 600) -> None:
        self.ttl_s = ttl_s
        self._requests: dict[tuple[str, str | None, str], PendingRequest] = {}

    def _expire(self) -> None:
        now = time.monotonic()
        self._requests = {
            key: value for key, value in self._requests.items() if value.expires_at > now
        }

    def add(
        self,
        server: str,
        session_id: str | None,
        request_id: str,
        method: str,
        params: dict[str, Any],
        event_id: int,
        wire_id: str | int | None = None,
    ) -> None:
        self._expire()
        self._requests[server, session_id, request_id] = PendingRequest(
            method,
            params,
            event_id,
            time.monotonic() + self.ttl_s,
            request_id if wire_id is None else wire_id,
        )

    def pop(self, server: str, session_id: str | None, request_id: str) -> PendingRequest | None:
        self._expire()
        return self._requests.pop((server, session_id, request_id), None)

    def pop_session(self, server: str, session_id: str | None) -> list[PendingRequest]:
        self._expire()
        keys = [key for key in self._requests if key[:2] == (server, session_id)]
        return [self._requests.pop(key) for key in keys]

    def bind_session(
        self, server: str, previous: str | None, session_id: str | None, request_ids: list[str]
    ) -> None:
        if previous == session_id:
            return
        self._expire()
        for identifier in request_ids:
            pending = self._requests.pop((server, previous, identifier), None)
            if pending is not None:
                self._requests[server, session_id, identifier] = pending
