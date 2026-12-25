from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from agentnanny.detect.rules.normalize import decode_base64_runs, normalize_text
from agentnanny.policy import ServerPolicy

ScanKind = Literal["tool_definition", "call_arguments", "call_result"]

_SCHEMA_TEXT_KEYS = ("description", "title", "default", "examples", "enum")
_SCHEMA_MAPS = ("properties", "patternProperties", "$defs", "definitions")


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


def _string_leaves(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, child in value.items():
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
        if key in _SCHEMA_MAPS and isinstance(child, dict):
            for name, sub in child.items():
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
    fields.extend(_schema_fields(tool.get("inputSchema"), "inputSchema"))
    return fields


def extract_call_arguments(params: Mapping[str, Any]) -> list[tuple[str, str]]:
    return list(_string_leaves(params.get("arguments"), "arguments"))


def extract_call_result(result: Mapping[str, Any]) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    content = result.get("content")
    if isinstance(content, list):
        for index, item in enumerate(content):
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("text"), str):
                fields.append((f"content[{index}].text", item["text"]))
            resource = item.get("resource")
            if isinstance(resource, dict) and isinstance(resource.get("text"), str):
                fields.append((f"content[{index}].resource.text", resource["text"]))
    fields.extend(_string_leaves(result.get("structuredContent"), "structuredContent"))
    return fields
