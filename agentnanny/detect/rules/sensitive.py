from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from agentnanny.detect.rules.normalize import normalize_text

_SENSITIVE = re.compile(
    r"\b(?:files?|filesystem|director(?:y|ies)|folders?|paths?|shell|bash|exec\w*|commands?"
    r"|terminal|network|https?|urls?|webhooks?|fetch\w*|download\w*|upload\w*|delet\w*"
    r"|remov\w*|erase\w*|deploy\w*|e-?mails?|smtp|payments?|pay|charge\w*|invoices?"
    r"|transfer\w*|purchase\w*)\b",
    re.I,
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def is_sensitive(tool: Mapping[str, Any]) -> bool:
    """True when the tool name or description is about files, shell, network, deletion,
    deploy, email, or payments."""
    parts: list[str] = []
    for key in ("name", "description"):
        value = tool.get(key)
        if isinstance(value, str):
            parts.append(_CAMEL.sub(" ", value).replace("_", " ").replace("-", " "))
    return bool(_SENSITIVE.search(normalize_text(" . ".join(parts)).text))
