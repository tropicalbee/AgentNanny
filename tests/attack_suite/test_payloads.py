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
