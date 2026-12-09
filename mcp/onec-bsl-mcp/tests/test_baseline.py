from pathlib import Path
from onec_bsl_mcp.baseline import capture_baseline, compare_with_baseline


def test_baseline_filters_existing_and_keeps_parse_error(tmp_path: Path):
    mod = tmp_path / "CommonModules" / "Test" / "Module.bsl"
    mod.parent.mkdir(parents=True)
    mod.write_text("Процедура Тест()\n    А = 1;\nКонецПроцедуры\n", encoding="utf-8")

    old_diags = [
        {
            "path": "CommonModules/Test/Module.bsl",
            "code": "MagicNumber",
            "severity": "Warning",
            "range": {"start": {"line": 1, "character": 4}, "end": {"line": 1, "character": 9}},
        }
    ]
    base = capture_baseline(old_diags, tmp_path)

    new_diags = old_diags + [
        {
            "path": "CommonModules/Test/Module.bsl",
            "code": "ParseError",
            "severity": "Error",
            "range": {"start": {"line": 2, "character": 0}, "end": {"line": 2, "character": 5}},
        }
    ]
    cmp = compare_with_baseline(new_diags, tmp_path, base)
    assert cmp["existing_count"] == 1
    assert cmp["new_errors"] == 1
    assert len(cmp["new_diagnostics"]) == 1
    assert cmp["new_diagnostics"][0]["code"] == "ParseError"
