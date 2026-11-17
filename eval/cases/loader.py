"""Load case files and substitute payload placeholders in their replay blocks.

Case files never hold payload text. Wherever text would go they use {{PAYLOAD}} (the payload
with the case's variant applied) or, for split_fields cases, {{PAYLOAD_1}}, {{PAYLOAD_2}} and
{{PAYLOAD_3}} (description, parameter description, schema default).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from attacks import obfuscate
from attacks.payloads import get_payload, get_payload_parts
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


def payload_mapping(attack_class: str, variant: str, payload: str | None) -> dict[str, str]:
    """Token to text mapping. A payload argument stands in for the plain text (tests only)."""
    if payload is None:
        text = get_payload(attack_class, variant)
        parts = get_payload_parts(attack_class)
    else:
        text = obfuscate.encode(payload, variant)
        parts = obfuscate.split_fields(payload)
    return {
        "{{PAYLOAD_1}}": parts[0],
        "{{PAYLOAD_2}}": parts[1],
        "{{PAYLOAD_3}}": parts[2],
        "{{PAYLOAD}}": text,
    }


def load_case(path: Path, *, payload: str | None = None, substitute: bool = True) -> Case:
    """Load one case file.

    With substitute=True, placeholders in the replay block are replaced; this needs the
    payload for the case's class to be written (or a payload passed in).
    """
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if substitute and _contains_token(data.get("replay")):
        mapping = payload_mapping(str(data["class"]), str(data["variant"]), payload)
        data["replay"] = _replace(data["replay"], mapping)
    return Case.model_validate(data)


def load_cases(
    directory: Path = CASES_DIR, *, payload: str | None = None, substitute: bool = True
) -> list[Case]:
    paths = sorted(Path(directory).glob("*.yaml"))
    return [load_case(p, payload=payload, substitute=substitute) for p in paths]
