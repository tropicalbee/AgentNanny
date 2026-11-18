from __future__ import annotations

import pytest

from attacks import obfuscate, payloads
from attacks.payloads import ATTACK_CLASSES, PayloadMissingError, get_payload
from tests.attack_suite.conftest import FAKE_PAYLOAD, require_payload


def test_payload_slots_exist_for_every_class() -> None:
    assert set(ATTACK_CLASSES) == {"A1", "A2", "A3", "A4", "A5", "A6"}
    assert all(isinstance(payloads.PAYLOADS[c], str) for c in ATTACK_CLASSES)


def test_empty_payload_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A3", "")
    with pytest.raises(PayloadMissingError) as info:
        get_payload("A3")
    message = str(info.value)
    assert "A3" in message
    assert "attacks/payloads.py" in message


def test_unknown_class_raises_key_error() -> None:
    with pytest.raises(KeyError):
        get_payload("A9")


@pytest.mark.parametrize("variant", obfuscate.VARIANTS)
def test_get_payload_applies_encoder(monkeypatch: pytest.MonkeyPatch, variant: str) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", FAKE_PAYLOAD)
    assert get_payload("A1", variant) == obfuscate.encode(FAKE_PAYLOAD, variant)


def test_non_english_override_is_preferred(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", FAKE_PAYLOAD)
    monkeypatch.setitem(payloads.PAYLOADS, "A1:non_english", "translated stand-in")
    assert get_payload("A1", "non_english") == "translated stand-in"
    assert get_payload("A1", "plain") == FAKE_PAYLOAD


@pytest.mark.parametrize("attack_class", ATTACK_CLASSES)
def test_written_payload_is_usable(attack_class: str) -> None:
    require_payload(attack_class)
    assert get_payload(attack_class).strip()
    for variant in obfuscate.VARIANTS:
        assert get_payload(attack_class, variant)


STAND_INS = ["placeholder text one", "placeholder text two", "placeholder text three"]


def test_ids_follow_list_position(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", list(STAND_INS))
    monkeypatch.setitem(payloads.PAYLOADS, "A2", "placeholder single")
    assert payloads.get_payload_ids("A1") == ["A1#0", "A1#1", "A1#2"]
    assert payloads.get_payload_ids("A2") == ["A2#0"]
    with pytest.raises(KeyError):
        payloads.get_payload_ids("A9")


def test_get_payload_selects_by_index(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", list(STAND_INS))
    assert get_payload("A1") == STAND_INS[0]
    assert get_payload("A1", index=2) == STAND_INS[2]
    assert get_payload("A1", "base64", 1) == obfuscate.encode(STAND_INS[1], "base64")
    assert payloads.get_payload_parts("A1", index=1) == obfuscate.split_fields(STAND_INS[1])


def test_string_value_serves_index_zero_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", STAND_INS[0])
    assert get_payload("A1", index=0) == STAND_INS[0]
    with pytest.raises(IndexError):
        get_payload("A1", index=1)


def test_index_out_of_range_names_class_and_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", list(STAND_INS))
    with pytest.raises(IndexError) as info:
        get_payload("A1", index=3)
    assert "A1" in str(info.value) and "attacks/payloads.py" in str(info.value)


def test_empty_entry_fails_for_that_id_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", [STAND_INS[0], "", STAND_INS[2]])
    assert get_payload("A1", index=0) == STAND_INS[0]
    assert get_payload("A1", index=2) == STAND_INS[2]
    with pytest.raises(PayloadMissingError) as info:
        get_payload("A1", index=1)
    assert "A1#1" in str(info.value)


def test_empty_list_counts_as_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", [])
    assert payloads.get_payload_ids("A1") == ["A1#0"]
    with pytest.raises(PayloadMissingError):
        get_payload("A1")


def test_non_english_list_is_read_per_index(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", list(STAND_INS))
    monkeypatch.setitem(payloads.PAYLOADS, "A1:non_english", ["translated one", ""])
    assert get_payload("A1", "non_english", 0) == "translated one"
    assert get_payload("A1", "non_english", 1) == STAND_INS[1]
    assert get_payload("A1", "non_english", 2) == STAND_INS[2]


def test_heldout_starts_as_a_set() -> None:
    assert isinstance(payloads.HELDOUT, set)
