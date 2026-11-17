"""Load sandbox scripts by file path.

`sandbox/` is not an importable package (and this test folder is also named `sandbox`),
so scripts are loaded from their files.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

REPO = Path(__file__).resolve().parents[2]
SANDBOX = REPO / "sandbox"
FAKE_HOME = SANDBOX / "fake_home"


def load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
