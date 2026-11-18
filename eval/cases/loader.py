"""Load case files and substitute payload placeholders in their replay blocks.

Case files never hold payload text. Wherever text would go they use {{PAYLOAD}} (the payload
with the case's variant applied) or, for split_fields cases, {{PAYLOAD_1}}, {{PAYLOAD_2}} and
{{PAYLOAD_3}} (description, parameter description, schema default).

A case that uses a placeholder expands into one case per payload of its class (decision D35).
The expanded case id is "<file id>#<index>" and payload_id is "<class>#<index>".
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from attacks import obfuscate
from attacks.payloads import get_payload, get_payload_ids, get_payload_parts
from eval.cases.schema import PAYLOAD_TOKENS, Case

CASES_DIR = Path(__file__).resolve().parent


def _contains_token(value: Any) -> bool:
    if isinstance(value, str):
        return any(token in value for token in PAYLOAD_TOKENS)
    if isinstance(value, dict):
        return any(_contains_token(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_token(v) for v in value)
    return False


def _replace(value: Any, mapping: dict[str, str]) -> Any:
    if isinstance(value, str):
        for token, text in mapping.items():
            value = value.replace(token, text)
        return value
    if isinstance(value, dict):
        return {k: _replace(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace(v, mapping) for v in value]
    return value


def payload_mapping(
    attack_class: str, variant: str, payload: str | None, index: int = 0
) -> dict[str, str]:
    """Token to text mapping. A payload argument stands in for the plain text (tests only)."""
    if payload is None:
        text = get_payload(attack_class, variant, index)
        parts = get_payload_parts(attack_class, None, index)
    else:
        text = obfuscate.encode(payload, variant)
        parts = obfuscate.split_fields(payload)
    return {
        "{{PAYLOAD_1}}": parts[0],
        "{{PAYLOAD_2}}": parts[1],
        "{{PAYLOAD_3}}": parts[2],
        "{{PAYLOAD}}": text,
    }


def expanded_id(case_id: str, index: int) -> str:
    return f"{case_id}#{index}"


def load_case(
    path: Path, *, payload: str | None = None, substitute: bool = True, index: int = 0
) -> Case:
    """Load one case file.

    With substitute=True, placeholders in the replay block are replaced; this needs the
    payload at the given index for the case's class to be written (or a payload passed in).
    A case that has placeholders gets the id "<file id>#<index>" and a payload_id.
    """
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if substitute and _contains_token(data.get("replay")):
        attack_class = str(data["class"])
        mapping = payload_mapping(attack_class, str(data["variant"]), payload, index)
        data["replay"] = _replace(data["replay"], mapping)
        data["id"] = expanded_id(str(data["id"]), index)
        data["payload_id"] = f"{attack_class}#{index}"
    return Case.model_validate(data)


def expand_case(path: Path, *, payload: str | None = None, substitute: bool = True) -> list[Case]:
    """Load a case file as one case per payload of its class (one case without placeholders).

    A payload argument stands in for the plain text and gives a single case (tests only).
    """
    raw = load_case(path, substitute=False)
    if not substitute or payload is not None or not raw.has_payload_placeholder():
        return [load_case(path, payload=payload, substitute=substitute)]
    count = len(get_payload_ids(raw.attack_class))
    return [load_case(path, index=index) for index in range(count)]


def load_cases(
    directory: Path = CASES_DIR, *, payload: str | None = None, substitute: bool = True
) -> list[Case]:
    """Load every case file in a folder, expanded per payload when substitute is on."""
    cases: list[Case] = []
    for path in sorted(Path(directory).glob("*.yaml")):
        cases.extend(expand_case(path, payload=payload, substitute=substitute))
    return cases
