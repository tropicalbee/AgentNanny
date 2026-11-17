from __future__ import annotations

from typing import Any


def request_id(message: dict[str, Any]) -> str | None:
    return str(message["id"]) if "id" in message else None


def rpc_error(identifier: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}
