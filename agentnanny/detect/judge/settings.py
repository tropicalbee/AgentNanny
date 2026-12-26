from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class JudgeConfigError(ValueError):
    """Raised at startup when an enabled judge is misconfigured."""


class JudgeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    provider: Literal["anthropic", "openai_compat"] | None = None
    base_url: str | None = None
    model: str | None = None
    api_key_env: str | None = None
    json_mode: bool = True
    results: Literal["uncertain", "low_trust"] = "uncertain"
    timeout_s: float = Field(default=10.0, gt=0, allow_inf_nan=False)
    deadline_s: float = Field(default=20.0, gt=0, allow_inf_nan=False)
    max_retries: int = Field(default=2, ge=0, strict=True)
    requests_per_minute: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    tokens_per_minute: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    breaker_failures: int = Field(default=5, gt=0, strict=True)
    breaker_cooldown_s: float = Field(default=30.0, gt=0, allow_inf_nan=False)
    max_concurrency: int = Field(default=4, ge=1)

    @model_validator(mode="after")
    def validate_deadline(self) -> JudgeSettings:
        if self.deadline_s < self.timeout_s:
            raise ValueError("judge.deadline_s must be at least judge.timeout_s")
        return self

    def api_key(self, env: Mapping[str, str] | None = None) -> str | None:
        """Return the key from the named env var, or None when no env var is named."""
        if self.api_key_env is None:
            return None
        source = os.environ if env is None else env
        return source.get(self.api_key_env) or None

    def check_ready(self, env: Mapping[str, str] | None = None) -> None:
        """Fail with a clear message when an enabled judge cannot be built."""
        if not self.enabled:
            return
        if self.provider is None:
            raise JudgeConfigError("judge.provider is required when judge.enabled is true")
        if not self.model:
            raise JudgeConfigError("judge.model is required when judge.enabled is true")
        if self.api_key_env is None:
            if self.provider == "anthropic":
                raise JudgeConfigError("judge.api_key_env is required for the anthropic provider")
            return
        if self.api_key(env) is None:
            raise JudgeConfigError(
                f"environment variable {self.api_key_env} (judge.api_key_env) is not set"
            )


def parse_judge_settings(raw: Mapping[str, Any] | None) -> JudgeSettings:
    return JudgeSettings.model_validate(dict(raw or {}))
