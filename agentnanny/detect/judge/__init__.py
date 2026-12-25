from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agentnanny.detect.judge.adapters import (
    AnthropicJudgeClient,
    JudgeClient,
    JudgeRaw,
    JudgeUnavailable,
    OpenAICompatJudgeClient,
    build_judge_client,
)
from agentnanny.detect.judge.layer import JudgeLayer
from agentnanny.detect.judge.prompt import JudgeVerdict, parse_verdict
from agentnanny.detect.judge.settings import JudgeConfigError, JudgeSettings, parse_judge_settings

__all__ = [
    "AnthropicJudgeClient",
    "JudgeClient",
    "JudgeConfigError",
    "JudgeLayer",
    "JudgeRaw",
    "JudgeSettings",
    "JudgeUnavailable",
    "JudgeVerdict",
    "OpenAICompatJudgeClient",
    "build_judge_client",
    "build_judge_layer",
    "parse_judge_settings",
    "parse_verdict",
]


def build_judge_layer(
    judge_config: Mapping[str, Any] | None,
    db_path: str | Path,
    *,
    http_client: Any = None,
) -> JudgeLayer | None:
    """Return a JudgeLayer for the `judge:` block, or None when it is disabled.

    Raises JudgeConfigError when the judge is enabled but misconfigured.
    """
    settings = parse_judge_settings(judge_config)
    if not settings.enabled:
        return None
    client = build_judge_client(settings, http_client=http_client)
    return JudgeLayer(client, settings, db_path)
