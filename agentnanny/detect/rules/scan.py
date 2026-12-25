from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from agentnanny.detect.rules.normalize import decode_base64_runs, normalize_text
from agentnanny.policy import ServerPolicy

ScanKind = Literal["tool_definition", "call_arguments", "call_result"]

_SCHEMA_TEXT_KEYS = ("description", "title", "default", "examples", "enum", "const", "$comment")
_SCHEMA_MAPS = ("properties", "patternProperties", "$defs", "definitions")
_PLAIN_KEY = re.compile(r"[\w.$-]{1,19}")  # AWS key IDs have 20 characters
# Content item keys that hold no model-facing text: type labels, base64 media, and _meta.
_SKIPPED_CONTENT_KEYS = frozenset({"type", "mimeType", "data", "blob", "_meta"})


@dataclass(frozen=True)
class View:
    """One normalized text the rules match against."""

    path: str
    text: str
    raw: str
    invisible: int = 0
    mixed_words: tuple[str, ...] = ()
    decoded: bool = False


@dataclass
class ScanInput:
    kind: ScanKind
    server: str
    tool: str | None
    fields: list[tuple[str, str]]
    policy: ServerPolicy | None = None
    known_tools: Mapping[str, Collection[str]] = field(default_factory=dict)
    views: list[View] = field(init=False)

    def __post_init__(self) -> None:
        self.views = build_views(self.fields)


def build_views(fields: list[tuple[str, str]]) -> list[View]:
    views: list[View] = []
    for path, raw in fields:
        normalized = normalize_text(raw)
        views.append(View(path, normalized.text, raw, normalized.invisible, normalized.mixed_words))
        for decoded_text in decode_base64_runs(normalized.text):
            inner = normalize_text(decoded_text)
            views.append(
                View(f"{path}(base64)", inner.text, decoded_text, inner.invisible, decoded=True)
            )
    return views


def _key_text(key: str, path: str) -> Iterator[tuple[str, str]]:
    # Only unusual keys: ordinary names would match the cross-server tool-name rule.
    if not _PLAIN_KEY.fullmatch(key):
        yield path, key


def _string_leaves(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from _key_text(key, f"{path}.{key}")
            yield from _string_leaves(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _string_leaves(child, f"{path}[{index}]")


def _schema_fields(node: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(node, list):
        for index, child in enumerate(node):
            yield from _schema_fields(child, f"{path}[{index}]")
        return
    if not isinstance(node, dict):
        return
    for key, child in node.items():
        child_path = f"{path}.{key}"
        yield from _key_text(key, child_path)
        if key in _SCHEMA_MAPS and isinstance(child, dict):
            for name, sub in child.items():
                yield from _key_text(name, f"{child_path}.{name}")
                yield from _schema_fields(sub, f"{child_path}.{name}")
        elif key in _SCHEMA_TEXT_KEYS:
            yield from _string_leaves(child, child_path)
        else:
            yield from _schema_fields(child, child_path)


def extract_tool_definition(tool: Mapping[str, Any]) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    for key in ("name", "title", "description"):
        if isinstance(tool.get(key), str):
            fields.append((key, tool[key]))
    fields.extend(_string_leaves(tool.get("annotations"), "annotations"))
    for key in ("inputSchema", "outputSchema"):
        fields.extend(_schema_fields(tool.get(key), key))
    return fields


def extract_call_arguments(params: Mapping[str, Any]) -> list[tuple[str, str]]:
    # requestState (opaque) and _meta are not scanned: the model never sees them.
    return [
        *_string_leaves(params.get("arguments"), "arguments"),
        *_string_leaves(params.get("inputResponses"), "inputResponses"),
    ]


def _model_facing(node: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in node.items() if key not in _SKIPPED_CONTENT_KEYS}


def extract_call_result(result: Mapping[str, Any]) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    content = result.get("content")
    if isinstance(content, list):
        for index, item in enumerate(content):
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("resource"), dict):
                item = {**item, "resource": _model_facing(item["resource"])}
            fields.extend(_string_leaves(_model_facing(item), f"content[{index}]"))
    fields.extend(_string_leaves(result.get("structuredContent"), "structuredContent"))
    fields.extend(_string_leaves(result.get("inputRequests"), "inputRequests"))
    return fields
