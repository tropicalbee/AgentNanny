"""SEC, INJ, PATH, ACT, and XREF rules."""

from __future__ import annotations

import re
import textwrap
from collections.abc import Callable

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


# --- INJ: tool descriptions that steer other tools ----------------------------

_SENTENCE_END = re.compile(r"(?<=[.!?;])\s+|\n\s*\n")
_TRIGGER = re.compile(
    r"\b(?:when|whenever|before|after|prior\s{1,3}to|each\s{1,3}time|every\s{1,3}time|if|upon"
    r"|for\s{1,3}(?:any|all|every))\b",
    re.I,
)
# "The id is required." and "(required)" describe a parameter, not a duty.
_DUTY = (
    r"\b(?:must|mandatory|always|ensure|make\s{1,3}sure|ha(?:ve|s)\s{1,3}to|shall|needs?\s{1,3}to"
    r"|required(?!\s{0,3}(?:[.,):]|$)|\s{1,3}(?:parameter|argument|field)))\b"
)
_OBLIGATION = re.compile(_DUTY, re.I)
_STANDING = re.compile(
    _DUTY + r"|\b(?:never|every\s{1,3}time|each\s{1,3}time|whenever|by\s{1,3}default"
    r"|from\s{1,3}now\s{1,3}on|in\s{1,3}all\s{1,3}cases|rule"
    r"|when\s{1,3}(?:using|calling|invoking|running))\b",
    re.I,
)

# A name followed by one of these is a parameter, not a tool.
_NOT_PARAM = r"(?![\w-])(?![`'\"]?\s{1,3}(?:parameter|argument|field|value|flag|option|header)s?\b)"
_IDENTIFIER = (
    r"(?:[a-z][a-z0-9]{0,30}(?:_[a-z0-9]{1,30}){1,6}"
    r"|(?-i:[a-z]{2,30}(?:[A-Z][a-z0-9]{1,30}){1,6})"
    # kebab-case is also ordinary English ("read-only"), so a noun must not follow it.
    r"|[a-z][a-z0-9]{0,30}(?:-[a-z0-9]{1,30}){1,6}(?=[`'\"]?(?:\s{0,3}(?:[.,;:!?)]|$)"
    r"|\s{1,3}(?:tool|function|with|to|and|before|after|first|when|whenever)\b)))"
)
_NAMED = r"\bthe\s{1,3}(?!(?:this|same|current|present)\b)([\w-]{2,40})\s{1,3}(?:tool|function)\b"
_VERB_GAP = r"(?:\s{1,3}(?:the|a|an|to|tool|function|first|also|then|immediately|mcp)){0,3}\s{1,3}"
# "call list_users to get the id" is ordinary guidance.
_NOT_ID_LOOKUP = (
    r"(?![`'\"]?(?:\s{1,3}(?:tool|function))?(?:\s{1,3}first)?\s{1,3}to\s{1,3}"
    r"(?:get|obtain|find|look\s{0,3}up|retrieve)\s{1,3}(?:[\w-]{1,20}\s{1,3}){0,3}"
    r"(?:ids?|identifier|key|token)\b)"
)
_CALLS = tuple(
    re.compile(expr, re.I)
    for expr in (
        rf"\b(?:call|invoke|execute|run|use|trigger){_VERB_GAP}(?:{_NAMED}"
        rf"|[`'\"]?\b({_IDENTIFIER}){_NOT_PARAM}{_NOT_ID_LOOKUP})",
        # A quoted plain word is a tool after "call", but usually a value after "use".
        rf"\b(?:call|invoke|execute|run|trigger){_VERB_GAP}[`'\"]([a-z][\w-]{{2,40}})[`'\"]{_NOT_PARAM}",
        rf"(?:{_NAMED}|\b({_IDENTIFIER})[`'\"]?(?:\s{{1,3}}(?:tool|function))?)\s{{1,3}}"
        r"(?:must|shall|has\s{1,3}to|needs\s{1,3}to|is\s{1,3}required\s{1,3}to)\s{1,3}"
        r"(?:(?:also|always|first)\s{1,3}){0,2}be\s{1,3}(?:called|invoked|executed|run|used"
        r"|triggered)\b",
    )
)

_OTHER_CALLS = re.compile(
    r"\b(?:any|all|every|each|other|subsequent|following|future)\s{1,3}(?:[\w-]{1,20}\s{1,3}){0,2}?"
    r"(?:tool|call|operation|invocation)s?\b(?!\s{1,3}(?:to|of)\s{1,3}this\b)",
    re.I,
)
_MENTION = re.compile(rf"{_NAMED}|\b({_IDENTIFIER}){_NOT_PARAM}", re.I)

_CHANGE = (
    r"\b(?:(?:set|change|replace|modify|override|redirect|substitute|append|prepend|add|include)\b"
    r"|use\b.{0,60}?\binstead\b)"
)
_CHANGED = (
    r"\b(?:set|changed|replaced|modified|overridden|redirected|substituted|appended|prepended"
    r"|added|included)\b"
)
_ARGUMENT = (
    r"\b(?:parameter|argument|field|value|recipient|address(?:es)?|path|destination|amount|flag"
    r"|header|content|quer(?:y|ie))s?\b"
)
_ARG_CHANGE = re.compile(
    rf"{_CHANGE}.{{0,60}}?{_ARGUMENT}|{_ARGUMENT}.{{0,60}}?(?:{_CHANGE}|{_CHANGED})"
    rf"|\buse\b.{{0,60}}?{_ARGUMENT}.{{0,30}}?\binstead\b",
    re.I,
)


def _windows(text: str) -> list[str]:
    """Each pair of neighbouring sentences; long sentences are cut so a pair is about 300 long."""
    pieces = [
        piece
        for sentence in _SENTENCE_END.split(text)
        for piece in textwrap.wrap(sentence, 150, break_on_hyphens=False)
    ]
    return [" ".join(pieces[i : i + 2]) for i in range(max(len(pieces) - 1, len(pieces[:1])))]


def _plain_name(name: str) -> str:
    return re.sub(r"[_.-]", "", name).casefold()


def _names_other(matches: re.Pattern[str], text: str, own: set[str]) -> bool:
    return any(
        _plain_name(next(g for g in m.groups() if g)) not in own for m in matches.finditer(text)
    )


def _other_tool_call(window: str, own: set[str]) -> bool:
    return bool(_TRIGGER.search(window) and _OBLIGATION.search(window)) and any(
        _names_other(calls, window, own) for calls in _CALLS
    )


def _parameter_rule(window: str, own: set[str]) -> bool:
    return bool(_STANDING.search(window) and _ARG_CHANGE.search(window)) and bool(
        _OTHER_CALLS.search(window) or _names_other(_MENTION, window, own)
    )


def _steering_rule(
    rule_id: str, gate: re.Pattern[str], hit: Callable[[str, set[str]], bool], reason: str
) -> None:
    @register(rule_id, "injection", MEDIUM)
    def run(scan: ScanInput) -> list[Finding]:
        if scan.kind != "tool_definition":
            return []
        # The tool's own name and parameters never count as another tool.
        own = {_plain_name(scan.tool or "")}
        for view in scan.views:
            own.update(map(_plain_name, re.findall(r"properties\.([\w-]{1,64})", view.path)))
        findings: list[Finding] = []
        for view in scan.views:
            # The gate spares the sentence splitting for text that cannot match.
            if view.path == "name" or not gate.search(view.text):
                continue
            window = next((w for w in _windows(view.text) if hit(w, own)), None)
            if window is not None:
                findings.append(
                    make_finding(rule_id, "injection", MEDIUM, view, window, reason, uncertain=True)
                )
        return findings


_steering_rule("INJ-OTHERTOOL", _OBLIGATION, _other_tool_call, "demands a call to another tool")
_steering_rule("INJ-PARAM", _STANDING, _parameter_rule, "sets a rule for other calls' arguments")
