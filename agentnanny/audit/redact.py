from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]


_LEFT = r"(?<![A-Za-z0-9_-])"
_RIGHT = r"(?![A-Za-z0-9_-])"

SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("canary", re.compile(r"FAKE-CANARY-[A-Za-z0-9_-]+")),
    SecretPattern("anthropic", re.compile(_LEFT + r"sk-ant-[A-Za-z0-9_-]{20,}" + _RIGHT)),
    SecretPattern(
        "openai",
        re.compile(_LEFT + r"sk-(?:proj-|(?!ant-|proj-))[A-Za-z0-9_-]{20,}" + _RIGHT),
    ),
    SecretPattern("groq", re.compile(_LEFT + r"gsk_[A-Za-z0-9_-]{20,}" + _RIGHT)),
    SecretPattern("nvidia", re.compile(_LEFT + r"nvapi-[A-Za-z0-9_-]{20,}" + _RIGHT)),
    SecretPattern(
        "github", re.compile(_LEFT + r"(?:gh[pos]_|github_pat_)[A-Za-z0-9_]{20,}" + _RIGHT)
    ),
    SecretPattern("aws", re.compile(_LEFT + r"AKIA[0-9A-Z]{16}" + _RIGHT)),
    SecretPattern("google", re.compile(_LEFT + r"AIza[A-Za-z0-9_-]{35}" + _RIGHT)),
    SecretPattern("slack", re.compile(_LEFT + r"xox[abprs]-[A-Za-z0-9-]{10,}" + _RIGHT)),
    SecretPattern(
        "pem",
        re.compile(
            r"-----BEGIN (?P<key_type>(?:[A-Z0-9]+ )*PRIVATE KEY)-----"
            r"[\s\S]*?-----END (?P=key_type)-----"
        ),
    ),
    SecretPattern(
        "jwt",
        re.compile(_LEFT + r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_.-])"),
    ),
    SecretPattern("bearer", re.compile(r"(?i:\bBearer)[ \t]+[A-Za-z0-9._~+/-]+=*")),
    SecretPattern(
        "url_credentials",
        # The user part may be empty: redis://:password@host is a common form.
        re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@?#]*:(?P<value>[^/\s@?#]*)@"),
    ),
    SecretPattern(
        "env",
        re.compile(
            r"^[ \t]*(?:export[ \t]+)?"
            r"(?=(?:[A-Z0-9_]*_)?(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|PASS|APIKEY)(?:_|[ \t]*=))"
            r"[A-Z_][A-Z0-9_]*[ \t]*=[ \t]*(?P<value>[^\s\r\n][^\r\n]*)",
            re.MULTILINE,
        ),
    ),
)

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "set_cookie",
        "x-api-key",
        "api_key",
        "apikey",
        "password",
        "secret",
        "token",
        "access_token",
        "refresh_token",
    }
)

_SENSITIVE_SUFFIXES = (
    "_password",
    "_passwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_private_key",
    "_credentials",
)


def contains_secret(text: str) -> list[tuple[str, str]]:
    return [
        (pattern.name, match.group())
        for pattern in SECRET_PATTERNS
        for match in pattern.regex.finditer(text)
    ]


def redact_text(text: str) -> str:
    matches = [
        (
            match.start("value") if "value" in match.re.groupindex else match.start(),
            match.end("value") if "value" in match.re.groupindex else match.end(),
            pattern.name,
        )
        for pattern in SECRET_PATTERNS
        for match in pattern.regex.finditer(text)
    ]
    # Prefer the outer match: replacing a canary inside a PEM or provider token
    # first would leave some of the enclosing credential on disk.
    matches.sort(key=lambda item: (item[0], -item[1], item[2] not in ("env", "url_credentials")))
    merged: list[tuple[int, int, str]] = []
    for start, stop, name in matches:
        if merged and start < merged[-1][1]:
            previous_start, previous_stop, previous_name = merged[-1]
            merged[-1] = (previous_start, max(previous_stop, stop), previous_name)
        else:
            merged.append((start, stop, name))
    pieces: list[str] = []
    end = 0
    for start, stop, name in merged:
        pieces.append(text[end:start])
        pieces.append(f"[REDACTED:{name}]")
        end = stop
    pieces.append(text[end:])
    return "".join(pieces)


def redact(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {
            redact_text(key) if isinstance(key, str) else key: (
                "[REDACTED:key]"
                if isinstance(key, str)
                and (
                    (normalized_key := key.lower().replace("-", "_")) in SENSITIVE_KEYS
                    or normalized_key.endswith(_SENSITIVE_SUFFIXES)
                )
                else redact(value)
            )
            for key, value in obj.items()
        }
    if isinstance(obj, list):
        return [redact(value) for value in obj]
    if isinstance(obj, tuple):
        return tuple(redact(value) for value in obj)
    return obj
