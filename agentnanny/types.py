from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Verdict(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"
    HOLD = "hold"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return (Verdict.ALLOW, Verdict.FLAG, Verdict.HOLD, Verdict.BLOCK).index(self)


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL).index(self)


class Layer(StrEnum):
    PASSTHROUGH = "passthrough"
    FINGERPRINT = "fingerprint"
    RULES = "rules"
    POLICY = "policy"
    JUDGE = "judge"
    APPROVAL = "approval"
    FAILSAFE = "failsafe"


class Direction(StrEnum):
    CLIENT_TO_SERVER = "c2s"
    SERVER_TO_CLIENT = "s2c"


class Mode(StrEnum):
    OFF = "off"
    MONITOR = "monitor"
    ENFORCE = "enforce"


@dataclass(frozen=True)
class Finding:
    layer: Layer
    rule_id: str
    category: str
    severity: Severity
    span: str = ""
    field: str = ""
    reason: str = ""
    confidence: float | None = None
    uncertain: bool = False
