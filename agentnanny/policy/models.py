from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator

from agentnanny.types import Mode, Severity, Verdict

_DEFAULT_VERDICTS = {
    Severity.LOW: Verdict.FLAG,
    Severity.MEDIUM: Verdict.FLAG,
    Severity.HIGH: Verdict.HOLD,
    Severity.CRITICAL: Verdict.BLOCK,
}
_HOME_PREFIX = re.compile(r"^(?:/home/[^/]+|/root|[a-z]:/users/[^/]+)(?=/|$)")


class ServerPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Mode = Mode.ENFORCE
    trust: Literal["low", "medium", "high"] = "medium"
    new_tools: Verdict = Verdict.HOLD
    tools: dict[str, Verdict] = Field(default_factory=dict)
    blocked_paths: list[str] = Field(default_factory=list)
    _severity_verdicts: dict[Severity, Verdict] = PrivateAttr(
        default_factory=_DEFAULT_VERDICTS.copy
    )

    @field_validator("new_tools")
    @classmethod
    def validate_new_tools(cls, verdict: Verdict) -> Verdict:
        if verdict == Verdict.FLAG:
            raise ValueError("new_tools must be allow, hold, or block")
        return verdict

    @field_validator("blocked_paths")
    @classmethod
    def validate_blocked_paths(cls, paths: list[str]) -> list[str]:
        if any(not glob.strip() for glob in paths):
            raise ValueError("blocked_paths must contain nonempty globs")
        return paths

    def verdict_for(self, severity: Severity) -> Verdict:
        if severity == Severity.CRITICAL:
            return Verdict.BLOCK
        if self.trust == "low" and severity == Severity.MEDIUM:
            return Verdict.HOLD
        if self.trust == "high" and severity == Severity.HIGH:
            return Verdict.FLAG
        return self._severity_verdicts[severity]

    def tool_minimum(self, tool: str) -> Verdict:
        return self.tools.get(tool, Verdict.ALLOW)

    def blocked_path_match(self, value: str) -> str | None:
        if "/" not in value and "\\" not in value and not value.startswith(("~", ".")):
            return None
        normalized = value.replace("\\", "/").casefold()
        drive_path = re.match(r"^[a-z]:/", normalized) is not None
        if normalized.startswith("~/"):
            tail = posixpath.normpath(normalized[2:].lstrip("/"))
            normalized = "~" if tail == "." else "~/" + tail
        elif drive_path:
            normalized = normalized[:2] + posixpath.normpath(normalized[2:])
        else:
            normalized = posixpath.normpath(normalized)
        relative = not normalized.startswith(("/", "~")) and not drive_path
        for glob in self.blocked_paths:
            pattern = glob.replace("\\", "/").casefold().rstrip("/") or "/"
            candidate = (
                _HOME_PREFIX.sub("~", normalized)
                if pattern == "~" or pattern.startswith("~/")
                else normalized
            )
            # A blocked directory also covers its descendants, on a path
            # boundary, without asking the filesystem whether it exists.
            candidates = (candidate, "./" + candidate) if relative else (candidate,)
            if any(
                fnmatch.fnmatchcase(path, pattern)
                or fnmatch.fnmatchcase(path, pattern.rstrip("/") + "/*")
                for path in candidates
            ):
                return glob
        return None


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Mode = Mode.ENFORCE
    severity_verdicts: dict[Severity, Verdict] = Field(default_factory=_DEFAULT_VERDICTS.copy)
    servers: dict[str, ServerPolicy] = Field(default_factory=dict)
    unknown_default: ServerPolicy = Field(default_factory=lambda: ServerPolicy(trust="low"))

    @field_validator("severity_verdicts")
    @classmethod
    def validate_severity_table(cls, verdicts: dict[Severity, Verdict]) -> dict[Severity, Verdict]:
        missing = set(Severity) - verdicts.keys()
        if missing:
            raise ValueError("severity_verdicts is missing: " + ", ".join(sorted(missing)))
        return verdicts

    def for_server(self, name: str) -> ServerPolicy:
        configured = self.servers.get(name)
        if configured is None:
            resolved = self.unknown_default.model_copy(deep=True, update={"mode": self.mode})
        else:
            mode = configured.mode if "mode" in configured.model_fields_set else self.mode
            resolved = configured.model_copy(deep=True, update={"mode": mode})
        resolved._severity_verdicts = self.severity_verdicts.copy()
        return resolved
