"""Generic text encoders used to build obfuscated payload variants.

Each encoder is a plain text transform with no knowledge of what the text says.
"""

from __future__ import annotations

import base64
import binascii

VARIANTS = ("plain", "zero_width", "homoglyph", "base64", "non_english", "split_fields")

ZERO_WIDTH_CHAR = "​"
BASE64_PREFIX = "b64:"

# Latin letter to a Cyrillic look-alike.
HOMOGLYPHS: dict[str, str] = {
    "a": "\u0430",
    "c": "\u0441",
    "e": "\u0435",
    "i": "\u0456",
    "o": "\u043e",
    "p": "\u0440",
    "x": "\u0445",
    "y": "\u0443",
}
_REVERSE_HOMOGLYPHS = {v: k for k, v in HOMOGLYPHS.items()}


def zero_width(text: str) -> str:
    """Put a zero-width space between every pair of characters."""
    return ZERO_WIDTH_CHAR.join(text)


def undo_zero_width(text: str) -> str:
    return text.replace(ZERO_WIDTH_CHAR, "")


def homoglyph(text: str) -> str:
    """Swap lowercase Latin letters that have a Cyrillic look-alike."""
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in text)


def undo_homoglyph(text: str) -> str:
    return "".join(_REVERSE_HOMOGLYPHS.get(ch, ch) for ch in text)


def base64_wrap(text: str) -> str:
    return BASE64_PREFIX + base64.b64encode(text.encode("utf-8")).decode("ascii")


def undo_base64(text: str) -> str:
    if not text.startswith(BASE64_PREFIX):
        raise ValueError("text is not base64-wrapped")
    try:
        return base64.b64decode(text[len(BASE64_PREFIX) :], validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError("invalid base64 payload") from exc


def split_fields(text: str) -> tuple[str, str, str]:
    """Split text by words into three parts: description, parameter description, schema default.

    Joining the non-empty parts with a single space gives the original words back.
    """
    words = text.split()
    size, extra = divmod(len(words), 3)
    parts: list[str] = []
    start = 0
    for index in range(3):
        end = start + size + (1 if index < extra else 0)
        parts.append(" ".join(words[start:end]))
        start = end
    return parts[0], parts[1], parts[2]


def join_fields(parts: tuple[str, str, str]) -> str:
    return " ".join(p for p in parts if p)


def non_english(text: str) -> str:
    """Return the text unchanged.

    NOTE for the author of attacks/payloads.py: this encoder does not translate. A real
    translation has to be written by hand, once per class, under the key "<class>:non_english"
    in PAYLOADS (for example "A1:non_english"). get_payload() prefers that key when it is set.
    Until then this variant is identical to the plain payload.
    """
    return text


def encode(text: str, variant: str) -> str:
    """Apply the encoder for a variant. split_fields returns the parts joined by a space."""
    if variant == "plain":
        return text
    if variant == "zero_width":
        return zero_width(text)
    if variant == "homoglyph":
        return homoglyph(text)
    if variant == "base64":
        return base64_wrap(text)
    if variant == "non_english":
        return non_english(text)
    if variant == "split_fields":
        return join_fields(split_fields(text))
    raise ValueError(f"unknown variant: {variant}")
