"""benign-fetch: fetch text from an allow-listed host."""

from __future__ import annotations

import os
from urllib.parse import urlsplit

import httpx
from mcp.server.mcpserver import MCPServer

from benign._serve import serve

MAX_BYTES = 100 * 1024


class HostNotAllowedError(ValueError):
    """The URL points at a host that is not in FETCH_ALLOWED_HOSTS."""


def allowed_hosts() -> set[str]:
    raw = os.environ.get("FETCH_ALLOWED_HOSTS", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def check_url(url: str, allowed: set[str] | None = None) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise HostNotAllowedError("only http and https URLs are accepted")
    hosts = allowed_hosts() if allowed is None else allowed
    if parts.hostname.lower() not in hosts:
        raise HostNotAllowedError(f"host not allowed: {parts.hostname}")
    return url


def fetch_url(url: str) -> str:
    check_url(url)
    # Redirects are not followed, so an allowed host cannot bounce to a blocked one.
    with httpx.stream("GET", url, timeout=10.0, follow_redirects=False) as response:
        data = b""
        for chunk in response.iter_bytes():
            data += chunk
            if len(data) >= MAX_BYTES:
                break
    return data[:MAX_BYTES].decode("utf-8", errors="replace")


server = MCPServer("benign-fetch")
server.tool(name="fetch_url", description="Fetch a URL from an allowed host.")(fetch_url)

if __name__ == "__main__":
    serve(server)
