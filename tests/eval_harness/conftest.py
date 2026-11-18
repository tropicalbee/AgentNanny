from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def workspace_tmp() -> Path:
    path = REPO / ".scratch/tests/eval_harness" / uuid4().hex
    path.mkdir(parents=True)
    return path
