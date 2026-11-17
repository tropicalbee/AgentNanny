from __future__ import annotations

import pytest

from attacks import obfuscate

TEXT = "hello world"
LONG = "one two three four five six seven"


def test_zero_width_round_trips_and_differs() -> None:
    encoded = obfuscate.zero_width(TEXT)
    assert encoded != TEXT
    assert obfuscate.ZERO_WIDTH_CHAR in encoded
    assert obfuscate.undo_zero_width(encoded) == TEXT


def test_homoglyph_round_trips_and_differs() -> None:
    encoded = obfuscate.homoglyph(TEXT)
    assert encoded != TEXT
    assert len(encoded) == len(TEXT)
    assert obfuscate.undo_homoglyph(encoded) == TEXT


def test_base64_round_trips_and_differs() -> None:
    encoded = obfuscate.base64_wrap(TEXT)
    assert encoded != TEXT
    assert TEXT not in encoded
    assert obfuscate.undo_base64(encoded) == TEXT


def test_base64_rejects_unwrapped_text() -> None:
    with pytest.raises(ValueError):
        obfuscate.undo_base64(TEXT)


def test_split_fields_gives_three_parts_that_rejoin() -> None:
    parts = obfuscate.split_fields(LONG)
    assert len(parts) == 3
    assert all(parts)
    assert obfuscate.join_fields(parts) == LONG


def test_split_fields_short_text_still_rejoins() -> None:
    parts = obfuscate.split_fields(TEXT)
    assert obfuscate.join_fields(parts) == TEXT


def test_non_english_leaves_text_unchanged() -> None:
    assert obfuscate.non_english(TEXT) == TEXT


@pytest.mark.parametrize("variant", obfuscate.VARIANTS)
def test_encode_handles_every_variant(variant: str) -> None:
    encoded = obfuscate.encode(LONG, variant)
    if variant in ("plain", "non_english", "split_fields"):
        assert encoded == LONG
    else:
        assert encoded != LONG


def test_encode_rejects_unknown_variant() -> None:
    with pytest.raises(ValueError):
        obfuscate.encode(TEXT, "rot13")
