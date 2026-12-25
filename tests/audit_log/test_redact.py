from __future__ import annotations

from typing import Any

import pytest

from agentnanny.audit.redact import (
    SECRET_PATTERNS,
    SENSITIVE_KEYS,
    contains_secret,
    redact,
    redact_text,
)

_FILLER = "FAKE-CANARY-" * 3
_GITHUB_FILLER = "FAKE_CANARY_" * 4
_PATTERN_CASES = [
    ("canary", "FAKE-CANARY-a_123-x", "FAKE-CANARY-"),
    ("anthropic", "sk-ant-" + _FILLER, "sk-ant-" + "a" * 19),
    ("openai", "sk-" + _FILLER, "sk-" + "a" * 19),
    ("openai", "sk-proj-" + _FILLER, "sk-proj-" + "a" * 19),
    ("groq", "gsk_" + _FILLER, "gsk_" + "a" * 19),
    ("nvidia", "nvapi-" + _FILLER, "nvapi-" + "a" * 19),
    ("github", "ghp_" + _GITHUB_FILLER, "ghp_" + "a" * 19),
    ("github", "gho_" + _GITHUB_FILLER, "gho_" + "a" * 19),
    ("github", "ghs_" + _GITHUB_FILLER, "ghs_" + "a" * 19),
    ("github", "github_pat_" + _GITHUB_FILLER, "github_pat_" + "a" * 19),
    ("aws", "AKIAFAKECANARY000000", "AKIAFAKECANARY00000"),
    ("google", "AIza" + "FAKE-CANARY-" * 2 + "FAKECANARY0", "AIza" + "a" * 34),
    ("slack", "xoxa-" + _FILLER, "xoxa-" + "a" * 9),
    ("slack", "xoxb-" + _FILLER, "xoxb-" + "a" * 9),
    ("slack", "xoxp-" + _FILLER, "xoxp-" + "a" * 9),
    ("slack", "xoxr-" + _FILLER, "xoxr-" + "a" * 9),
    ("slack", "xoxs-" + _FILLER, "xoxs-" + "a" * 9),
    (
        "pem",
        "-----BEGIN PRIVATE KEY-----\nFAKE-CANARY-pem\n-----END PRIVATE KEY-----",
        "-----BEGIN PUBLIC KEY-----\nobviously-fake\n-----END PUBLIC KEY-----",
    ),
    (
        "jwt",
        "eyJFAKE-CANARY-header.FAKE-CANARY-payload.FAKE-CANARY-signature",
        "eyJobviously_fake.only_two_segments",
    ),
    ("bearer", "Bearer FAKE-CANARY-auth", "Bearer: obvious-example"),
    ("env", "API_KEY=FAKE-CANARY-env", "API_NAME=example"),
    ("url_credentials", "https://u:FAKE-CANARY-x@host", "https://user@host"),
]


@pytest.mark.parametrize(("name", "positive", "negative"), _PATTERN_CASES)
def test_each_pattern_positive_and_near_miss(name: str, positive: str, negative: str) -> None:
    matched_text = positive.split("@")[0] + "@" if name == "url_credentials" else positive
    assert (name, matched_text) in contains_secret(positive)
    expected = f"[REDACTED:{name}]"
    if name == "env":
        expected = "API_KEY=" + expected
    elif name == "url_credentials":
        expected = "https://u:" + expected + "@host"
    assert redact_text(positive) == expected
    assert contains_secret(negative) == []
    assert redact_text(negative) == negative


def test_every_registered_pattern_has_test_cases() -> None:
    assert {pattern.name for pattern in SECRET_PATTERNS} == {case[0] for case in _PATTERN_CASES}


@pytest.mark.parametrize("kind", ["RSA", "EC", "DSA", "OPENSSH", "ENCRYPTED"])
def test_private_key_variants(kind: str) -> None:
    text = f"-----BEGIN {kind} PRIVATE KEY-----\nFAKE-CANARY-pem\n-----END {kind} PRIVATE KEY-----"
    assert redact_text(text) == "[REDACTED:pem]"
    assert contains_secret(text)[0][0] == "canary"


def test_pem_requires_matching_footer() -> None:
    text = "-----BEGIN RSA PRIVATE KEY-----\nobviously-fake\n-----END EC PRIVATE KEY-----"
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "key",
    [
        "SECRET",
        "TOKEN",
        "KEY",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "APIKEY",
        "CLIENT_SECRET",
        "API_KEY",
        "DB_PASS",
        "GITHUB_TOKEN",
        "SECRET_KEY",
        "_SECRET",
        "SERVICE_SECRET_VALUE",
    ],
)
def test_env_keeps_assignment_and_other_lines(key: str) -> None:
    text = f"NAME=sample\r\n  export {key} = FAKE-CANARY-env\r\nPORT=8765\r\n"
    assert redact_text(text) == f"NAME=sample\r\n  export {key} = [REDACTED:env]\r\nPORT=8765\r\n"


@pytest.mark.parametrize(
    "text",
    [
        "SECRET=",
        "TOKEN=   ",
        "# KEY=example",
        "text KEY=example",
        "monkey = banana",
        "BYPASS_MODE=1",
        "MONKEY=banana",
        "PASSPORT_ID=example",
        "KEYBOARD_LAYOUT=us",
        "client_secret=example",
        "api_KEY=example",
    ],
)
def test_env_assignment_near_misses(text: str) -> None:
    assert contains_secret(text) == []
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "scheme",
    ["http", "https", "postgres", "postgresql", "mysql", "redis", "mongodb", "amqp", "custom+v1"],
)
def test_url_credentials_redact_only_password(scheme: str) -> None:
    url = f"{scheme}://admin:FAKE-CANARY-db@db:5432/app?ssl=true#section"
    assert ("url_credentials", f"{scheme}://admin:FAKE-CANARY-db@") in contains_secret(url)
    assert redact_text("DATABASE_URL=" + url) == (
        f"DATABASE_URL={scheme}://admin:[REDACTED:url_credentials]@db:5432/app?ssl=true#section"
    )


def test_url_credentials_with_empty_user() -> None:
    assert redact_text("redis://:FAKE-CANARY-redis@cache:6379/0") == (
        "redis://:[REDACTED:url_credentials]@cache:6379/0"
    )


@pytest.mark.parametrize("text", ["https://user@host", "https://host/path"])
def test_urls_without_password_are_untouched(text: str) -> None:
    assert contains_secret(text) == []
    assert redact_text(text) == text


def test_redaction_handles_multiple_matches_and_is_idempotent() -> None:
    text = "before FAKE-CANARY-one, Bearer FAKE-CANARY-two; sk-ant-" + _FILLER
    result = "before [REDACTED:canary], [REDACTED:bearer]; [REDACTED:anthropic]"
    assert redact_text(text) == result
    assert redact_text(result) == result
    assert contains_secret("safe text, task-list and sk- example") == []


@pytest.mark.parametrize("prefix", ["", "quoted: "])
def test_env_and_pem_overlaps_redact_the_entire_key(prefix: str) -> None:
    text = (
        f"PRIVATE_KEY={prefix}-----BEGIN PRIVATE KEY-----\n"
        "obviously-fake-key-body\n-----END PRIVATE KEY-----"
    )
    result = redact_text(text)
    assert result.startswith("PRIVATE_KEY=[REDACTED:")
    assert "obviously-fake-key-body" not in result
    assert "PRIVATE KEY" not in result


@pytest.mark.parametrize("prefix", ["sk-", "sk-ant-", "sk-proj-", "gsk_", "nvapi-"])
def test_provider_prefix_inside_word_is_untouched(prefix: str) -> None:
    text = "ordinary" + prefix + "example" * 5
    assert redact_text(text) == text


def test_aws_and_google_reject_overlong_ids() -> None:
    assert contains_secret("AKIAFAKECANARY0000000") == []
    assert contains_secret("AIza" + "a" * 36) == []


@pytest.mark.parametrize("key", sorted(SENSITIVE_KEYS))
def test_sensitive_keys_replace_entire_values_case_insensitively(key: str) -> None:
    original = {key.upper(): {"nested": [1, None, "FAKE-CANARY-sensitive"]}}
    assert redact(original) == {key.upper(): "[REDACTED:key]"}
    assert isinstance(original[key.upper()], dict)


@pytest.mark.parametrize(
    "key",
    [
        "db_password",
        "OPENAI_API_KEY",
        "x_auth_token",
        "aws_secret",
        "github-token",
        "db_passwd",
        "service_apikey",
        "ssh_private_key",
        "cloud_credentials",
        "SET-COOKIE",
        "X-API-KEY",
    ],
)
def test_sensitive_key_suffixes_replace_entire_values(key: str) -> None:
    original = {key: {"nested": ["FAKE-CANARY-sensitive", None]}}
    assert redact(original) == {key: "[REDACTED:key]"}
    assert original == {key: {"nested": ["FAKE-CANARY-sensitive", None]}}


@pytest.mark.parametrize("key", ["max_tokens", "token_count", "keyboard", "monkey"])
def test_nonsensitive_key_names_preserve_values(key: str) -> None:
    original = {key: "ordinary"}
    assert redact(original) == original


def test_recursive_redaction_preserves_types_and_input() -> None:
    marker = object()
    original: dict[Any, Any] = {
        "items": ["FAKE-CANARY-list", ("FAKE-CANARY-tuple", True, None, 3.5)],
        2: marker,
        "safe": {"name": "ordinary"},
        "FAKE-CANARY-key": "value",
    }
    result = redact(original)
    assert result == {
        "items": ["[REDACTED:canary]", ("[REDACTED:canary]", True, None, 3.5)],
        2: marker,
        "safe": {"name": "ordinary"},
        "[REDACTED:canary]": "value",
    }
    assert original["items"][0] == "FAKE-CANARY-list"
    assert result is not original
    assert result["safe"] is not original["safe"]


def test_sensitive_keys_required_by_contract() -> None:
    assert isinstance(SENSITIVE_KEYS, frozenset)
    assert {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api_key",
        "apikey",
        "password",
        "secret",
        "token",
        "access_token",
        "refresh_token",
    } <= SENSITIVE_KEYS
