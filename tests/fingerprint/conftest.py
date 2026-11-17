from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest


@pytest.fixture
def workspace_tmp() -> Path:
    # Retain artifacts under the repository scratch directory: the user owns
    # all deletions, including temporary files.
    root = Path(__file__).resolve().parents[2]
    path = root / ".scratch" / "tests" / "fingerprint" / uuid4().hex
    path.mkdir(parents=True)
    return path
