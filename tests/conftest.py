"""Shared pytest helpers."""
from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "wazuh"


@pytest.fixture
def wazuh_fixtures_dir() -> Path:
    return FIXTURES
