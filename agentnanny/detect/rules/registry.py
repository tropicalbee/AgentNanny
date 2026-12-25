from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from agentnanny.audit.redact import redact_text
from agentnanny.detect.rules.scan import ScanInput, ScanKind, View
from agentnanny.types import Finding, Layer, Severity

RuleFn = Callable[[ScanInput], list[Finding]]


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: Severity
    fn: RuleFn


RULES: dict[str, Rule] = {}


def register(rule_id: str, category: str, severity: Severity) -> Callable[[RuleFn], RuleFn]:
    def decorator(fn: RuleFn) -> RuleFn:
        if rule_id in RULES:
            raise ValueError(f"duplicate rule id {rule_id}")
        RULES[rule_id] = Rule(rule_id, category, severity, fn)
        return fn

    return decorator


def make_finding(
    rule_id: str,
    category: str,
    severity: Severity,
    view: View,
    span: str,
    reason: str,
    *,
    uncertain: bool = False,
) -> Finding:
    shortened = redact_text(span.strip())[:80]
    return Finding(
        layer=Layer.RULES,
        rule_id=rule_id,
        category=category,
        severity=severity,
        span=shortened,
        field=view.path,
        reason=reason,
        uncertain=uncertain,
    )


@dataclass(frozen=True)
class Pattern:
    regex: re.Pattern[str]
    severity: Severity
    reason: str
    uncertain: bool = False


def pattern(
    expr: str, severity: Severity, reason: str, *, uncertain: bool = False, flags: int = re.I
) -> Pattern:
    return Pattern(re.compile(expr, flags), severity, reason, uncertain)


def pattern_hits(patterns: tuple[Pattern, ...], view: View) -> list[tuple[Pattern, str]]:
    return [(p, m.group()) for p in patterns for m in p.regex.finditer(view.text)]


def register_patterns(
    rule_id: str,
    category: str,
    default: Severity,
    patterns: tuple[Pattern, ...],
    *,
    kinds: tuple[ScanKind, ...] | None = None,
    severity_for: Callable[[ScanKind, Pattern], tuple[Severity, bool]] | None = None,
) -> None:
    @register(rule_id, category, default)
    def run(scan: ScanInput) -> list[Finding]:
        if kinds is not None and scan.kind not in kinds:
            return []
        findings: list[Finding] = []
        for view in scan.views:
            for pat, span in pattern_hits(patterns, view):
                severity, uncertain = (
                    severity_for(scan.kind, pat) if severity_for else (pat.severity, pat.uncertain)
                )
                findings.append(
                    make_finding(
                        rule_id, category, severity, view, span, pat.reason, uncertain=uncertain
                    )
                )
        return findings


def run_rules(scan: ScanInput) -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES.values():
        findings.extend(rule.fn(scan))
    source = next(
        (
            finding
            for finding in findings
            if (finding.category == "injection" and not finding.uncertain)
            or (finding.category == "hidden" and finding.severity == Severity.HIGH)
        ),
        None,
    )
    categories = sorted(
        {finding.category for finding in findings} & {"secret", "path", "action", "xref"}
    )
    if source is not None and categories:
        findings.append(
            Finding(
                layer=Layer.RULES,
                rule_id="CORR-INJ",
                category="correlation",
                severity=Severity.CRITICAL,
                span=source.span,
                field=source.field,
                reason="Injection correlated with: " + ", ".join(categories),
            )
        )
    return findings
