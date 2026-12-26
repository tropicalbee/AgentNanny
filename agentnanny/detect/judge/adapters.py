from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC
from email.utils import parsedate_to_datetime
from typing import Any, Protocol

import anthropic
import openai

from agentnanny.audit.redact import redact_text
from agentnanny.detect.judge.settings import JudgeSettings

# Reasoning models spend part of this before they answer; at 400 some replies were cut off.
_MAX_OUTPUT_TOKENS = 1500
_NO_KEY_PLACEHOLDER = "not-needed"


@dataclass(frozen=True)
class JudgeRaw:
    text: str
    input_tokens: int
    output_tokens: int
    model: str


class JudgeUnavailable(Exception):
    """The judge could not be reached or answered with an API error."""

    def __init__(
        self,
        message: str,
        *,
        timeout: bool = False,
        connection: bool = False,
        status_code: int | None = None,
        error_code: str | None = None,
        error_class: str = "JudgeUnavailable",
        retry_after_s: float = 0.0,
        retry_at: float | None = None,
    ) -> None:
        super().__init__(message)
        self.timeout = timeout
        self.status_code = status_code
        self.error_code = _safe_code(error_code)
        self.retry_after_s = retry_after_s
        self.retry_at = retry_at
        self.retryable = (
            timeout
            or connection
            or status_code in (408, 409, 429)
            or (status_code is not None and 500 <= status_code <= 599)
        )
        self.error_detail = (
            f"{status_code}" + (f" {self.error_code}" if self.error_code else "")
            if status_code is not None
            else _safe_code(error_class) or "JudgeUnavailable"
        )[:100]


def _safe_code(value: str | None) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value):
        return ""
    return value if redact_text(value) == value else ""


def _duration(value: str) -> float | None:
    try:
        seconds = float(value)
    except ValueError:
        parts = re.findall(r"(\d+(?:\.\d+)?)(ms|s|m|h)", value.lower())
        if not parts or "".join(number + unit for number, unit in parts) != value.lower():
            return None
        seconds = sum(
            float(number) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit]
            for number, unit in parts
        )
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


def _retry_hints(headers: Mapping[str, str]) -> tuple[float, float | None]:
    waits = [0.0]
    retry_at = None
    value = headers.get("retry-after", "").strip()
    if value:
        seconds = _duration(value)
        if seconds is not None:
            waits.append(seconds)
        else:
            try:
                date = parsedate_to_datetime(value)
                retry_at = (date if date.tzinfo else date.replace(tzinfo=UTC)).timestamp()
            except (ValueError, TypeError, OverflowError):
                pass
    for name in ("x-ratelimit-reset-requests", "x-ratelimit-reset-tokens"):
        seconds = _duration(headers.get(name, "").strip())
        if seconds is not None:
            waits.append(seconds)
    return max(waits), retry_at


def _status_error(exc: Any) -> JudgeUnavailable:
    body = exc.body
    code = getattr(exc, "code", None)
    if isinstance(body, dict):
        error = body.get("error", body)
        if isinstance(error, dict):
            code = code or error.get("code") or error.get("type")
    delay, retry_at = _retry_hints(exc.response.headers)
    return JudgeUnavailable(
        "judge API request failed",
        status_code=exc.status_code,
        error_code=code,
        retry_after_s=delay,
        retry_at=retry_at,
    )


class JudgeClient(Protocol):
    async def complete(self, system: str, user: str) -> JudgeRaw: ...


class AnthropicJudgeClient:
    output_token_cap = _MAX_OUTPUT_TOKENS

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        timeout_s: float,
        base_url: str | None = None,
        http_client: Any = None,
    ) -> None:
        self._model = model
        self._client = anthropic.AsyncAnthropic(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout_s,
            max_retries=0,
            http_client=http_client,
        )

    async def complete(self, system: str, user: str) -> JudgeRaw:
        try:
            response = await self._client.messages.create(
                model=self._model,
                max_tokens=_MAX_OUTPUT_TOKENS,
                system=system,
                messages=[{"role": "user", "content": user}],
                # anthropic 2.x dropped the typed temperature argument; the API field
                # still exists, so send it in the body to keep the judge deterministic.
                extra_body={"temperature": 0},
            )
        except anthropic.APITimeoutError as exc:
            raise JudgeUnavailable(
                "anthropic request timed out", timeout=True, error_class=type(exc).__name__
            ) from exc
        except anthropic.APIConnectionError as exc:
            raise JudgeUnavailable(
                "anthropic connection failed", connection=True, error_class=type(exc).__name__
            ) from exc
        except anthropic.APIStatusError as exc:
            raise _status_error(exc) from exc
        except anthropic.AnthropicError as exc:
            raise JudgeUnavailable(
                "anthropic request failed", error_class=type(exc).__name__
            ) from exc
        text = "".join(block.text for block in response.content if block.type == "text")
        return JudgeRaw(
            text=text,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            model=response.model,
        )


class OpenAICompatJudgeClient:
    output_token_cap = _MAX_OUTPUT_TOKENS

    def __init__(
        self,
        *,
        model: str,
        api_key: str | None,
        timeout_s: float,
        base_url: str | None = None,
        json_mode: bool = True,
        http_client: Any = None,
    ) -> None:
        self._model = model
        self._json_mode = json_mode
        self._client = openai.AsyncOpenAI(
            api_key=api_key or _NO_KEY_PLACEHOLDER,
            base_url=base_url,
            timeout=timeout_s,
            max_retries=0,
            http_client=http_client,
        )

    async def complete(self, system: str, user: str) -> JudgeRaw:
        kwargs: dict[str, Any] = {}
        if self._json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        try:
            response = await self._client.chat.completions.create(
                model=self._model,
                temperature=0,
                max_tokens=_MAX_OUTPUT_TOKENS,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                **kwargs,
            )
        except openai.APITimeoutError as exc:
            raise JudgeUnavailable(
                "openai-compatible request timed out", timeout=True, error_class=type(exc).__name__
            ) from exc
        except openai.APIConnectionError as exc:
            raise JudgeUnavailable(
                "openai-compatible connection failed",
                connection=True,
                error_class=type(exc).__name__,
            ) from exc
        except openai.APIStatusError as exc:
            raise _status_error(exc) from exc
        except openai.OpenAIError as exc:
            raise JudgeUnavailable(
                "openai-compatible request failed", error_class=type(exc).__name__
            ) from exc
        text = (response.choices[0].message.content or "") if response.choices else ""
        usage = response.usage
        return JudgeRaw(
            text=text,
            input_tokens=usage.prompt_tokens if usage else 0,
            output_tokens=usage.completion_tokens if usage else 0,
            model=response.model or self._model,
        )


def build_judge_client(settings: JudgeSettings, *, http_client: Any = None) -> JudgeClient:
    settings.check_ready()
    assert settings.model is not None
    api_key = settings.api_key()
    if settings.provider == "anthropic":
        assert api_key is not None
        return AnthropicJudgeClient(
            model=settings.model,
            api_key=api_key,
            timeout_s=settings.timeout_s,
            base_url=settings.base_url,
            http_client=http_client,
        )
    return OpenAICompatJudgeClient(
        model=settings.model,
        api_key=api_key,
        timeout_s=settings.timeout_s,
        base_url=settings.base_url,
        json_mode=settings.json_mode,
        http_client=http_client,
    )
