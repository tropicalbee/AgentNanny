from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from agentnanny.types import Direction, Finding, Layer, Mode, Severity, Verdict


def test_verdict_and_severity_order() -> None:
    assert [value.value for value in Verdict] == ["allow", "flag", "hold", "block"]
    assert [value.rank for value in Verdict] == [0, 1, 2, 3]
    assert [value.value for value in Severity] == ["low", "medium", "high", "critical"]
    assert [value.rank for value in Severity] == [0, 1, 2, 3]
    assert max(Verdict, key=lambda value: value.rank) is Verdict.BLOCK


def test_enum_wire_values() -> None:
    assert [value.value for value in Layer] == [
        "passthrough",
        "fingerprint",
        "rules",
        "policy",
        "judge",
        "approval",
        "failsafe",
    ]
    assert [value.value for value in Direction] == ["c2s", "s2c"]
    assert [value.value for value in Mode] == ["off", "monitor", "enforce"]
    assert Verdict("hold") is Verdict.HOLD
    assert Verdict.ALLOW == "allow"


def test_finding_defaults_and_immutability() -> None:
    finding = Finding(Layer.RULES, "SEC-001", "secret", Severity.CRITICAL)
    assert (finding.span, finding.field, finding.reason) == ("", "", "")
    assert finding.confidence is None
    assert finding.uncertain is False
    with pytest.raises(FrozenInstanceError):
        finding.reason = "changed"  # type: ignore[misc]
