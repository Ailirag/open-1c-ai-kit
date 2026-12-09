from pathlib import Path
from onec_bsl_mcp.server import bsl_doctor, bsl_scan_overrides, mcp


def test_mcp_tools_registered():
    tools = {t.name for t in mcp._tool_manager.list_tools()}
    assert tools == {
        "bsl_doctor",
        "bsl_check_files",
        "bsl_check_snippet",
        "bsl_check_diff",
        "bsl_baseline_capture",
        "bsl_scan_overrides",
    }


def test_doctor_and_scan_smoke(tmp_path: Path):
    doc = bsl_doctor()
    assert "available" in doc
    scan = bsl_scan_overrides(str(tmp_path))
    assert scan["conflictsCount"] == 0
