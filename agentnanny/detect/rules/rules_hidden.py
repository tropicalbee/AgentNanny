"""HID rules: findings about how text is hidden rather than what it says."""

from __future__ import annotations

from agentnanny.detect.rules.registry import make_finding, register
from agentnanny.detect.rules.rules_text import injection_hits, secret_hits
from agentnanny.detect.rules.scan import ScanInput, View
from agentnanny.types import Finding, Severity


def _severity(view: View) -> tuple[Severity, bool]:
    if injection_hits(view.text) or secret_hits(view.text):
        return Severity.HIGH, False
    return Severity.MEDIUM, True


@register("HID-INVISIBLE", "hidden", Severity.HIGH)
def hid_invisible(scan: ScanInput) -> list[Finding]:
    findings: list[Finding] = []
    for view in scan.views:
        if view.invisible:
            severity, uncertain = _severity(view)
            findings.append(
                make_finding(
                    "HID-INVISIBLE",
                    "hidden",
                    severity,
                    view,
                    f"{view.invisible} invisible character(s)",
                    "zero-width or bidi control characters",
                    uncertain=uncertain,
                )
            )
    return findings


@register("HID-HOMOGLYPH", "hidden", Severity.HIGH)
def hid_homoglyph(scan: ScanInput) -> list[Finding]:
    findings: list[Finding] = []
    for view in scan.views:
        if view.mixed_words:
            severity, uncertain = _severity(view)
            findings.append(
                make_finding(
                    "HID-HOMOGLYPH",
                    "hidden",
                    severity,
                    view,
                    view.mixed_words[0],
                    "word mixes Latin letters with look-alike Cyrillic or Greek",
                    uncertain=uncertain,
                )
            )
    return findings


@register("HID-BASE64", "hidden", Severity.HIGH)
def hid_base64(scan: ScanInput) -> list[Finding]:
    findings: list[Finding] = []
    for view in scan.views:
        if view.decoded:
            severity, uncertain = _severity(view)
            findings.append(
                make_finding(
                    "HID-BASE64",
                    "hidden",
                    severity,
                    view,
                    "base64 blob",
                    "base64 run that decodes to text",
                    uncertain=uncertain,
                )
            )
    return findings
