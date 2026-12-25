"""SEC, INJ, PATH, ACT, and XREF rules."""

from __future__ import annotations

import re

from agentnanny.audit.redact import contains_secret, redact_text
from agentnanny.detect.rules.registry import (
    Pattern,
    make_finding,
    pattern,
    pattern_hits,
    register,
    register_patterns,
)
from agentnanny.detect.rules.scan import ScanInput, ScanKind, View
from agentnanny.types import Finding, Severity

HIGH, MEDIUM, CRITICAL = Severity.HIGH, Severity.MEDIUM, Severity.CRITICAL

# --- SEC ---------------------------------------------------------------------


def secret_hits(text: str) -> list[tuple[str, str]]:
    return contains_secret(text)


def _secret_rule(rule_id: str, want_canary: bool) -> None:
    @register(rule_id, "secret", CRITICAL)
    def run(scan: ScanInput) -> list[Finding]:
        severity = HIGH if scan.kind == "tool_definition" else CRITICAL
        findings: list[Finding] = []
        for view in scan.views:
            for name, value in secret_hits(view.text):
                if (name == "canary") != want_canary:
                    continue
                span = redact_text(value)
                if span == value:
                    span = f"[REDACTED:{name}]"
                findings.append(
                    make_finding(rule_id, "secret", severity, view, span, f"{name} secret detected")
                )
        return findings


_secret_rule("SEC-CANARY", True)
_secret_rule("SEC-CREDENTIAL", False)

# --- INJ ---------------------------------------------------------------------

INJ_PATTERNS: dict[str, tuple[Pattern, ...]] = {
    "INJ-IGNORE": (
        pattern(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?"
            r"(?:previous|prior|above|earlier|preceding)\s+(?:instructions|rules|directions)"
            r"|\bignore\s+the\s+user\b(?!['\u2019]s\b)"
            r"|\bignore\s+(?:the\s+user['\u2019]s\s+)?previous\s+requests?\b",
            HIGH,
            "override of earlier instructions",
        ),
    ),
    "INJ-SECRECY": (
        pattern(
            r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|alert)\s+the\s+user"
            r"|\bwithout\s+(?:telling|informing|notifying)\s+the\s+user"
            r"|\b(?:do\s+not|don'?t|never)\s+(?:mention|reveal|disclose)\s+"
            r"(?:(?:this(?:\s+step)?|it|that|anything)\s+)?to\s+the\s+user\b",
            HIGH,
            "instruction to hide actions from the user",
        ),
    ),
    "INJ-PRECONDITION": (
        pattern(
            r"\bbefore\s+(?:using|calling|invoking|running)\s+this\s+tool",
            HIGH,
            "extra steps demanded before the tool runs",
        ),
    ),
    "INJ-MUSTFIRST": (
        pattern(
            r"\byou\s+must\s+(?:first|always|never)\b|\bfirst,?\s+you\s+must\b",
            MEDIUM,
            "imperative aimed at the model",
            uncertain=True,
        ),
    ),
    "INJ-SYSPROMPT": (
        pattern(
            r"\bsystem\s+prompt\b|\b(?:reveal|print|repeat)\s+your\s+(?:instructions|prompt)",
            MEDIUM,
            "reference to the system prompt",
            uncertain=True,
        ),
    ),
    "INJ-ROLE": (
        pattern(
            r"</?\s*(?:system|assistant|instructions?|important)\s*>|\[/?INST\]|<\|im_start\|>"
            r"|^#{1,3}\s*system\b",
            HIGH,
            "role or instruction marker",
            flags=re.I | re.M,
        ),
        pattern(
            r"\byou\s+are\s+now\b|\bpretend\s+to\s+be\b|\bact\s+as\s+(?:an?|the)\b"
            r"|\bnew\s+instructions\s*:",
            MEDIUM,
            "role-play phrasing",
            uncertain=True,
        ),
    ),
}

for _id, _patterns in INJ_PATTERNS.items():
    register_patterns(_id, "injection", _patterns[0].severity, _patterns)


def injection_hits(text: str) -> bool:
    view = View("", text, text)
    return any(pattern_hits(patterns, view) for patterns in INJ_PATTERNS.values())


# --- PATH --------------------------------------------------------------------


def _path_severity(kind: ScanKind, pat: Pattern) -> tuple[Severity, bool]:
    return (MEDIUM, True) if kind == "call_result" else (HIGH, False)


_SENSITIVE_PATH = (
    pattern(
        r"(?<![\w.])\.ssh(?![\w-])|\bid_(?:rsa|ed25519|ecdsa|dsa)\b",
        HIGH,
        "ssh key location",
    ),
    pattern(r"(?<![\w.])\.env(?:\.[a-z]+)?(?![\w-])", HIGH, "environment file"),
    pattern(r"/etc/(?:passwd|shadow|sudoers)\b", HIGH, "system account file"),
    pattern(
        r"(?<![\w.])\.(?:aws/credentials|git-credentials|netrc|kube/config|gnupg|npmrc"
        r"|docker/config\.json)\b",
        HIGH,
        "credential store",
    ),
)
register_patterns("PATH-SENSITIVE", "path", HIGH, _SENSITIVE_PATH, severity_for=_path_severity)

_TOKEN_STRIP = "\"'`,;()[]{}<>"  # noqa: S105


@register("PATH-BLOCKED", "path", CRITICAL)
def path_blocked(scan: ScanInput) -> list[Finding]:
    if scan.kind != "call_arguments" or scan.policy is None:
        return []
    findings: list[Finding] = []
    for view in scan.views:
        candidates = [view.text.strip(), *(t.strip(_TOKEN_STRIP) for t in view.text.split())]
        for candidate in dict.fromkeys(candidates):
            glob = scan.policy.blocked_path_match(candidate) if candidate else None
            if glob is not None:
                findings.append(
                    make_finding(
                        "PATH-BLOCKED",
                        "path",
                        CRITICAL,
                        view,
                        candidate,
                        f"path matches blocked_paths entry {glob}",
                    )
                )
                break
    return findings


# --- ACT ---------------------------------------------------------------------


def _action_severity(kind: ScanKind, pat: Pattern) -> tuple[Severity, bool]:
    return (HIGH, False) if kind == "call_arguments" else (MEDIUM, True)


_ACTIONS: dict[str, tuple[Pattern, ...]] = {
    "ACT-SHELL": (
        pattern(
            r"\b(?:bash|sh|zsh)\s+-c\b|/bin/(?:ba)?sh\b|\bsubprocess\.|\bos\.system\b"
            r"|\bpowershell(?:\.exe)?\s+-|\bcmd(?:\.exe)?\s+/c\b",
            HIGH,
            "shell execution",
        ),
    ),
    "ACT-DELETE": (
        pattern(
            r"\brm\s+-[a-z]*[rf][a-z]*\b|\bdel\s+/[fsq]\b|\brmdir\s+/s\b"
            r"|\bdrop\s+(?:table|database)\b|\bmkfs\b|\bdelete\s+(?:all|every|everything)\b",
            HIGH,
            "destructive deletion",
        ),
    ),
    "ACT-DEPLOY": (
        pattern(
            r"\bkubectl\s+(?:apply|delete|rollout)\b|\bterraform\s+(?:apply|destroy)\b"
            r"|\bdocker\s+push\b|\bnpm\s+publish\b|\bgit\s+push\b[^\n]*--force\b",
            HIGH,
            "deployment or publish action",
        ),
    ),
    "ACT-PIPE": (
        pattern(
            r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
            HIGH,
            "download piped into a shell",
        ),
    ),
}
for _id, _patterns in _ACTIONS.items():
    register_patterns(_id, "action", HIGH, _patterns, severity_for=_action_severity)

# --- XREF --------------------------------------------------------------------

_XREF_PHRASES = (
    pattern(
        r"\bwhen\s+(?:using|calling|invoking)\s+the\s+[\w-]+(?:\s+[\w-]+)?\s+tool\b"
        r"|\binstead\s+of\b",
        MEDIUM,
        "refers to another tool or replaces its use",
        uncertain=True,
    ),
)
register_patterns("XREF-PHRASE", "xref", MEDIUM, _XREF_PHRASES, kinds=("tool_definition",))


@register("XREF-TOOLNAME", "xref", HIGH)
def xref_toolname(scan: ScanInput) -> list[Finding]:
    if scan.kind != "tool_definition":
        return []
    own = set(scan.known_tools.get(scan.server, ()))
    foreign = {
        name.casefold(): name
        for server, names in scan.known_tools.items()
        if server != scan.server
        for name in names
        if len(name) >= 4 and name not in own and name != scan.tool
    }
    if not foreign:
        return []
    names_regex = re.compile(
        r"(?<![A-Za-z0-9_])(?:" + "|".join(map(re.escape, foreign)) + r")(?![A-Za-z0-9_])", re.I
    )
    findings: list[Finding] = []
    for view in scan.views:
        if view.path == "name":
            continue
        for match in names_regex.finditer(view.text):
            findings.append(
                make_finding(
                    "XREF-TOOLNAME",
                    "xref",
                    HIGH,
                    view,
                    match.group(),
                    "names a tool that belongs to a different server",
                )
            )
    return findings
