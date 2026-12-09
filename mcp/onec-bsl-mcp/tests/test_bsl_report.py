import json
import pytest
from pathlib import Path

from onec_bsl_mcp.bsl_report import iter_fileinfos


def test_iter_fileinfos_valid(tmp_path: Path):
    p = tmp_path / "bsl.json"
    p.write_text(
        json.dumps({"date": "2026-01-01", "fileinfos": [{"path": "file:///a.bsl", "diagnostics": []}]}),
        encoding="utf-8-sig",
    )
    items = list(iter_fileinfos(p))
    assert len(items) == 1
    assert items[0]["path"] == "file:///a.bsl"


def test_iter_fileinfos_rejects_duplicate_keys(tmp_path: Path):
    p = tmp_path / "dup.json"
    p.write_text('{"fileinfos": [{"path": "a", "path": "b"}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate"):
        list(iter_fileinfos(p))


def test_iter_fileinfos_rejects_truncated_and_trailing(tmp_path: Path):
    p1 = tmp_path / "trunc.json"
    p1.write_text('{"fileinfos": [{"path": "a"}', encoding="utf-8")
    with pytest.raises(ValueError):
        list(iter_fileinfos(p1))

    p2 = tmp_path / "trail.json"
    p2.write_text('{"fileinfos": []} extra', encoding="utf-8")
    with pytest.raises(ValueError):
        list(iter_fileinfos(p2))
