from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator, model_validator


class ListenConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)


class TLSConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cert: str | None = None
    key: str | None = None

    @model_validator(mode="after")
    def validate_pair(self) -> TLSConfig:
        if bool(self.cert) != bool(self.key):
            raise ValueError("tls.cert and tls.key must both be set")
        return self


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: HttpUrl
    headers: dict[str, str] = Field(default_factory=dict, repr=False)

    @field_validator("headers")
    @classmethod
    def resolve_headers(cls, headers: dict[str, str]) -> dict[str, str]:
        resolved = {}
        for key, value in headers.items():
            if value.startswith("env:"):
                name = value[4:]
                if name not in os.environ:
                    raise ValueError("a configured header environment variable is missing")
                value = os.environ[name]
            if not key or any(ch in key + value for ch in "\r\n"):
                raise ValueError("invalid configured header")
            resolved[key] = value
        return resolved


class RuntimeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    listen: ListenConfig = Field(default_factory=ListenConfig)
    tls: TLSConfig = Field(default_factory=TLSConfig)
    db_path: Path = Path(".agentnanny/agentnanny.db")
    policy_path: Path = Path("policy.yaml")
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost", "http://127.0.0.1"]
    )
    upstream_timeout_s: float = Field(default=30, gt=0, allow_inf_nan=False)
    inspect_timeout_s: float = Field(default=30, gt=0, allow_inf_nan=False)
    approval_timeout_s: float = Field(default=60, gt=0, allow_inf_nan=False)
    servers: dict[str, ServerConfig] = Field(default_factory=dict)
    judge: dict[str, Any] = Field(default_factory=dict)

    @field_validator("servers")
    @classmethod
    def validate_server_names(cls, servers: dict[str, ServerConfig]) -> dict[str, ServerConfig]:
        if any(re.fullmatch(r"[a-z0-9_-]{1,64}", name) is None for name in servers):
            raise ValueError("server names must match [a-z0-9_-]{1,64}")
        return servers


def load_runtime_config(path: str | Path) -> RuntimeConfig:
    with Path(path).open(encoding="utf-8") as handle:
        return RuntimeConfig.model_validate(yaml.safe_load(handle))
