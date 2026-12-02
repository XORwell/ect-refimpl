import json
from pathlib import Path
from typing import Any

import pytest

RUST_DIR = Path(__file__).resolve().parents[2] / "rust"
VECTORS = RUST_DIR / "vectors" / "ect-vectors.json"


@pytest.fixture(scope="session")
def vectors() -> dict[str, Any]:
    return json.loads(VECTORS.read_text())
