from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

import anthropic
import openai

from agentwall.detect.judge.settings import JudgeSettings

_MAX_OUTPUT_TOKENS = 400
_NO_KEY_PLACEHOLDER = "not-needed"


@dataclass(frozen=True)
class JudgeRaw:
    text: str
    input_tokens: int
    output_tokens: int
    model: str


class JudgeUnavailable(Exception):
    """The judge could not be reached or answered with an API error."""

    def __init__(self, message: str, *, timeout: bool = False) -> None:
        super().__init__(message)
        self.timeout = timeout


class JudgeClient(Protocol):
    async def complete(self, system: str, user: str) -> JudgeRaw: ...


class AnthropicJudgeClient:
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
            max_retries=1,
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
            raise JudgeUnavailable("anthropic request timed out", timeout=True) from exc
        except anthropic.AnthropicError as exc:
            raise JudgeUnavailable(f"anthropic request failed: {type(exc).__name__}") from exc
        text = "".join(block.text for block in response.content if block.type == "text")
        return JudgeRaw(
            text=text,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            model=response.model,
        )


class OpenAICompatJudgeClient:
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
            max_retries=1,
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
            raise JudgeUnavailable("openai-compatible request timed out", timeout=True) from exc
        except openai.OpenAIError as exc:
            raise JudgeUnavailable(
                f"openai-compatible request failed: {type(exc).__name__}"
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
