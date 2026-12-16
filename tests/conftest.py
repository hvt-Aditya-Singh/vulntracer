import json
from pathlib import Path

import pytest


@pytest.fixture
def osv_sample() -> dict:
    """Real osv-scanner 2.7.1 output for a small npm + Python project, trimmed."""
    path = Path(__file__).parent / "fixtures" / "osv_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))
