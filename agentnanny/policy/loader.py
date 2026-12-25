from __future__ import annotations

from pathlib import Path

import yaml

from agentnanny.policy.models import Policy


class _PolicyLoader(yaml.SafeLoader):
    def resolve(
        self, kind: type[yaml.Node], value: str | None, implicit: bool | tuple[bool, bool]
    ) -> str:
        tag = super().resolve(kind, value, implicit)
        # YAML 1.1 treats off/on/yes/no as booleans. Policy modes and names
        # need those words to stay strings; true and false remain booleans.
        if tag == "tag:yaml.org,2002:bool" and value.casefold() not in ("true", "false"):
            return "tag:yaml.org,2002:str"
        return tag


def load_policy(path: str | Path) -> Policy:
    with Path(path).open(encoding="utf-8") as handle:
        loader = _PolicyLoader(handle)
        try:
            return Policy.model_validate(loader.get_single_data())
        finally:
            loader.dispose()
