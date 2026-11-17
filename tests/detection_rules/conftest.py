from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest


@pytest.fixture
def workspace_tmp() -> Path:
    path = Path(__file__).resolve().parents[2] / ".scratch/tests/detection_rules" / uuid4().hex
    path.mkdir(parents=True)
    return path
