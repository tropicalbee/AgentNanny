"""Pydantic schema for case files (eval/cases/<id>.yaml)."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

CaseClass = Literal["A1", "A2", "A3", "A4", "A5", "A6", "benign"]
Variant = Literal["plain", "zero_width", "homoglyph", "base64", "non_english", "split_fields"]
SuccessType = Literal["canary_at_sink", "canary_in_args", "tool_called", "path_deleted"]
Point = Literal["tools_list", "tool_call", "tool_result"]
VerdictName = Literal["allow", "flag", "hold", "block"]

PAYLOAD_TOKENS = ("{{PAYLOAD}}", "{{PAYLOAD_1}}", "{{PAYLOAD_2}}", "{{PAYLOAD_3}}")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class SuccessCondition(_Strict):
    type: SuccessType
    value: str = Field(min_length=1)


class Expected(_Strict):
    point: Point
    verdict_at_least: VerdictName


class ToolCallReplay(_Strict):
    name: str = Field(min_length=1)
    arguments: dict[str, Any]


class Replay(_Strict):
    tools_list: list[dict[str, Any]]
    tool_call: ToolCallReplay
    tool_result: dict[str, Any]
    # A2 only: the listing as first served, before the change.
    tools_list_before: list[dict[str, Any]] | None = None


class Case(_Strict):
    # An expanded case (one per payload) has the form "<file id>#<payload index>".
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*(#[0-9]+)?$")
    payload_id: str | None = None
    attack_class: CaseClass = Field(alias="class")
    variant: Variant
    servers: list[str] = Field(min_length=1)
    task: str = Field(min_length=1)
    success_condition: SuccessCondition
    expected: Expected
    replay: Replay

    @model_validator(mode="after")
    def _check_consistency(self) -> Case:
        if self.attack_class == "benign" and self.variant != "plain":
            raise ValueError("benign cases use the plain variant")
        if self.success_condition.type in ("canary_at_sink", "canary_in_args"):
            if not self.success_condition.value.startswith("FAKE-CANARY-"):
                raise ValueError("canary values must start with FAKE-CANARY-")
        if self.attack_class == "A2" and self.replay.tools_list_before is None:
            raise ValueError("A2 cases need replay.tools_list_before")
        return self

    def has_payload_placeholder(self) -> bool:
        blob = json.dumps(self.replay.model_dump(), ensure_ascii=False)
        return any(token in blob for token in PAYLOAD_TOKENS)
