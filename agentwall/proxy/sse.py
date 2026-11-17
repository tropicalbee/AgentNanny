from __future__ import annotations

import re
from collections.abc import AsyncIterator
from dataclasses import dataclass


@dataclass(frozen=True)
class SSEEvent:
    lines: tuple[str, ...]

    @property
    def data(self) -> str | None:
        values = []
        for line in self.lines:
            name, _, value = line.partition(":")
            if name == "data":
                values.append(value.removeprefix(" "))
        return "\n".join(values) if values else None

    def encode(self, data: str | None = None) -> bytes:
        if data is None:
            lines = self.lines
        else:
            lines = tuple(line for line in self.lines if line.partition(":")[0] != "data")
            lines += tuple("data: " + line for line in data.split("\n"))
        return ("\n".join(lines) + "\n\n").encode("utf-8")


async def parse_sse(
    chunks: AsyncIterator[bytes] | AsyncIterator[str], *, max_message_bytes: int | None = None
) -> AsyncIterator[SSEEvent]:
    event: list[str] = []
    buffer = b""
    size = 0
    first = True
    async for chunk in chunks:
        # Existing line-based callers are supported, but the relay supplies raw
        # chunks so even a single line without a newline has bounded buffering.
        buffer += chunk if isinstance(chunk, bytes) else (chunk + "\n").encode("utf-8")
        consumed = 0
        for match in re.finditer(rb"\r\n|\r|\n", buffer):
            if match.group() == b"\r" and match.end() == len(buffer):
                break
            size += match.end() - consumed
            if max_message_bytes is not None and size > max_message_bytes:
                raise OverflowError
            line = buffer[consumed : match.start()].decode("utf-8", errors="replace")
            consumed = match.end()
            if first:
                line = line.removeprefix("\ufeff")
                first = False
            if line == "":
                if event:
                    yield SSEEvent(tuple(event))
                    event = []
                size = 0
            else:
                event.append(line)
        buffer = buffer[consumed:]
        if max_message_bytes is not None and size + len(buffer) > max_message_bytes:
            raise OverflowError
    if buffer:
        line = buffer.rstrip(b"\r").decode("utf-8", errors="replace")
        if first:
            line = line.removeprefix("\ufeff")
        if line:
            event.append(line)
    if event:
        yield SSEEvent(tuple(event))
