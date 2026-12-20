from __future__ import annotations

import json
from pathlib import Path

from triage_bridge.models import Finding


def test_finding_json_schema_is_in_sync() -> None:
    schema_path = Path(__file__).resolve().parents[1] / "docs" / "schema" / "finding.schema.json"
    assert schema_path.exists()
    on_disk = json.loads(schema_path.read_text(encoding="utf-8"))
    assert on_disk == Finding.model_json_schema()
