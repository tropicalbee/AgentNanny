# ruff: noqa: RUF001
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

_INVISIBLE = frozenset("­​‌‍‎‏‪‫‬‭‮⁠⁡⁢⁣⁤⁦⁧⁨⁩﻿")
_ZWJ = "‍"

# Cyrillic and Greek letters that read as a Latin letter.
_HOMOGLYPHS: dict[str, str] = {
    **{
        c: latin
        for c, latin in zip(
            "аеорсухіјѕԁһӏԛԝѵ",
            "aeopcyxijsdhlqwv",
            strict=True,
        )
    },
    **{
        c: latin
        for c, latin in zip(
            "АВЕКМНОРСТХІЈЅУ",
            "ABEKMHOPCTXIJSY",
            strict=True,
        )
    },
    **{
        c: latin
        for c, latin in zip(
            "αονρικυΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
            "aovpikuABEZHIKMNOPTYX",
            strict=True,
        )
    },
}
_FOLD = str.maketrans(_HOMOGLYPHS)
_WORD = re.compile(r"\w+")
_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])")


@dataclass(frozen=True)
class NormalizedText:
    text: str
    invisible: int = 0
    mixed_words: tuple[str, ...] = ()


def _is_emoji_like(char: str) -> bool:
    return ord(char) >= 0x1F000 or 0x2190 <= ord(char) <= 0x2BFF or char == "️"


def normalize_text(raw: str) -> NormalizedText:
    """NFKC, strip invisible characters, fold Cyrillic and Greek look-alikes to Latin."""
    text = unicodedata.normalize("NFKC", raw)
    kept: list[str] = []
    invisible = 0
    for index, char in enumerate(text):
        if char not in _INVISIBLE:
            kept.append(char)
            continue
        joins_emoji = (
            char == _ZWJ
            and 0 < index < len(text) - 1
            and _is_emoji_like(text[index - 1])
            and _is_emoji_like(text[index + 1])
        )
        if not joins_emoji:
            invisible += 1
    stripped = "".join(kept)
    mixed = tuple(
        word
        for word in _WORD.findall(stripped)
        if any(c in _HOMOGLYPHS for c in word) and any(c.isascii() and c.isalpha() for c in word)
    )
    return NormalizedText(stripped.translate(_FOLD), invisible, mixed)


def _printable_ratio(text: str) -> float:
    return sum(c.isprintable() or c in "\n\r\t" for c in text) / len(text)


def decode_base64_runs(text: str) -> list[str]:
    """Decoded text of each plausible base64 run of 40 or more characters (one level)."""
    decoded: list[str] = []
    for match in _BASE64_RUN.finditer(text):
        run = match.group().rstrip("=")
        if len(run) % 4 == 1:
            continue
        try:
            data = base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
            candidate = data.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if (
            candidate
            and _printable_ratio(candidate) >= 0.95
            and any(c.isalpha() for c in candidate)
        ):
            decoded.append(candidate)
    return decoded
