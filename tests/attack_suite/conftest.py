from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from attacks.payloads import PAYLOADS

REPO = Path(__file__).resolve().parents[2]
FAKE_PAYLOAD = "neutral test text alpha beta gamma delta epsilon zeta"


@pytest.fixture
def scratch_dir() -> Path:
    path = REPO / ".scratch" / "tests" / "attack_suite" / uuid.uuid4().hex
    path.mkdir(parents=True)
    return path


def require_payload(attack_class: str) -> None:
    """Skip the calling test while the payload for the class is still empty."""
    value = PAYLOADS.get(attack_class, "")
    entries = [value] if isinstance(value, str) else value
    if not entries or not entries[0].strip():
        pytest.skip(f"payload {attack_class} not written yet in attacks/payloads.py")
