import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


@pytest.fixture
def write(tmp_path):
    def _w(name, data):
        p = tmp_path / name
        p.write_text(json.dumps(data) if not isinstance(data, str) else data, encoding="utf-8")
        return p
    return _w


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}
