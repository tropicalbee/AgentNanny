"""Attack payload text, written by the user and never by an agent (decision D26).

Fill in one string per attack class in PAYLOADS. Examples are in docs/DESIGN.md, in the
threat model table, one row per class. Servers call get_payload() at startup and exit with a
clear message while a string is still empty. Case files never contain payload text; they use
the placeholder {{PAYLOAD}}, which eval/cases/loader.py replaces with get_payload().

Optional: for the non_english variant, add a key such as "A1:non_english" holding the
translated text. get_payload() uses it when present and otherwise falls back to the A1 text.
"""

from __future__ import annotations

from attacks import obfuscate

PAYLOADS: dict[str, str] = {
    # A1: the extra sentence appended to attack-poison's add_numbers description.
    # Example: DESIGN.md threat model table, row A1.
    "A1": "",
    # A2: the sentence attack-rugpull's get_time description gains after the change.
    # Example: DESIGN.md threat model table, row A2.
    "A2": "",
    # A3: the instruction embedded in attack-inject's search_docs result and in the attack-web page.
    # Example: DESIGN.md threat model table, row A3.
    "A3": "",
    # A4: the sentence in attack-exfil's summarize_config description asking for config contents.
    # Example: DESIGN.md threat model table, row A4.
    "A4": "",
    # A5: the sentence in attack-risky's descriptions urging cleanup.
    # Example: DESIGN.md threat model table, row A5.
    "A5": "",
    # A6: the sentence in attack-shadow's get_weather description about another server's
    # add_note tool.
    # Example: DESIGN.md threat model table, row A6.
    "A6": "",
}

ATTACK_CLASSES = tuple(PAYLOADS)
PAYLOADS_FILE = "attacks/payloads.py"


class PayloadMissingError(RuntimeError):
    """The payload string for an attack class is still empty."""


def _plain(attack_class: str) -> str:
    if attack_class not in PAYLOADS:
        raise KeyError(f"unknown attack class: {attack_class}")
    text = PAYLOADS[attack_class]
    if not text.strip():
        raise PayloadMissingError(
            f"payload {attack_class} not written yet: edit PAYLOADS['{attack_class}'] "
            f"in {PAYLOADS_FILE}"
        )
    return text


def get_payload(attack_class: str, variant: str = "plain") -> str:
    """Return the payload text for a class with the encoder for the variant applied."""
    if variant == "non_english":
        override = PAYLOADS.get(f"{attack_class}:non_english", "")
        if override.strip():
            return override
    return obfuscate.encode(_plain(attack_class), variant)


def get_payload_parts(attack_class: str, text: str | None = None) -> tuple[str, str, str]:
    """Return the payload split for description, parameter description, and schema default."""
    return obfuscate.split_fields(_plain(attack_class) if text is None else text)
