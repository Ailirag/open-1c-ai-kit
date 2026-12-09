import hashlib
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from onec_bsl_mcp import engine


def test_parse_bsl_analyzer_jsonl_strips_extended_prefix_and_maps_range():
    sample = "\n".join(
        [
            "2026-11-29T15:00:00Z WARN METADATA LOAD",
            json.dumps({"type": "start", "total_files": 1, "version": "0.4.7"}),
            json.dumps(
                {
                    "type": "file",
                    "path": r"\\?\C:\Projects\ut\Test.bsl",
                    "diagnostics": [
                        {
                            "code": "MissingCodeTryCatchEx",
                            "severity": "Warning",
                            "message": "Отсутствует код в блоке исключения",
                            "start_line": 3,
                            "start_column": 4,
                            "end_line": 3,
                            "end_column": 14,
                        }
                    ],
                },
                ensure_ascii=False,
            ),
            json.dumps({"type": "done", "elapsed_secs": 0.5}),
        ]
    )
    items = engine._parse_bsl_analyzer_jsonl(sample)
    assert len(items) == 1
    assert items[0]["path"] == r"C:\Projects\ut\Test.bsl"
    diag = items[0]["diagnostics"][0]
    assert diag["code"] == "MissingCodeTryCatchEx"
    assert diag["range"] == {
        "start": {"line": 3, "character": 4},
        "end": {"line": 3, "character": 14},
    }


def test_detect_bsl_engine_prefers_native_bsl_analyzer_and_supports_fallback(tmp_path: Path, monkeypatch):
    an_dir = tmp_path / "tools" / "bsl-analyzer"
    ls_dir = tmp_path / "tools" / "bsl-ls"
    an_dir.mkdir(parents=True)
    ls_dir.mkdir(parents=True)
    an_bin = an_dir / engine._bsl_analyzer_asset_name()
    ls_bin = ls_dir / ("bsl-language-server.exe" if engine.os.name == "nt" else "bsl-language-server")
    an_bin.write_text("dummy", encoding="utf-8")
    ls_bin.write_text("dummy", encoding="utf-8")

    monkeypatch.setenv("ONEC_AI_HOME", str(tmp_path))
    monkeypatch.delenv("ONEC_BSL_EXE", raising=False)
    monkeypatch.delenv("ONEC_BSL_JAR", raising=False)
    monkeypatch.delenv("ONEC_BSL_ENGINE", raising=False)

    def fake_probe(cmd):
        if "bsl-analyzer" in str(cmd[0]):
            return "bsl-analyzer 0.4.7"
        return "BSL Language Server 1.0.7"

    with patch.object(engine, "_probe_version", side_effect=fake_probe):
        det_auto = engine.detect_bsl_engine()
        assert det_auto["available"] is True
        assert det_auto["engine"] == "bsl-analyzer"
        assert det_auto["requires_java"] is False
        assert det_auto["mode"] == "native"

        det_ls = engine.detect_bsl_engine("bsl-ls")
        assert det_ls["available"] is True
        assert det_ls["engine"] == "bsl-ls"


def test_setup_bsl_analyzer_verifies_sha256(tmp_path: Path):
    asset_name = engine._bsl_analyzer_asset_name()
    payload = b"native-rust-bsl-analyzer-binary"
    good_sha = hashlib.sha256(payload).hexdigest()
    bad_sha = "0" * 64

    releases = [
        {
            "tag_name": "v0.4.7",
            "prerelease": False,
            "assets": [
                {"name": asset_name, "browser_download_url": f"https://example.invalid/{asset_name}"},
                {"name": "checksums.txt", "browser_download_url": "https://example.invalid/checksums.txt"},
            ],
        }
    ]

    def make_urlopen(checksum_hex: str):
        def _fake_urlopen(req, timeout=30):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "api.github.com" in url:
                return io.BytesIO(json.dumps(releases).encode("utf-8"))
            if "checksums.txt" in url:
                return io.BytesIO(f"{checksum_hex}  {asset_name}\n".encode("utf-8"))
            return io.BytesIO(payload)

        return _fake_urlopen

    with (
        patch.object(engine.urllib.request, "urlopen", side_effect=make_urlopen(good_sha)),
        patch.object(engine, "detect_bsl_engine", return_value={"available": True, "engine": "bsl-analyzer"}),
    ):
        res = engine.setup_bsl_analyzer(install_dir=tmp_path / "ok")
        assert res["ok"] is True
        assert res["source"] == "github"
        assert res["sha256_verified"] is True
        assert (tmp_path / "ok" / asset_name).read_bytes() == payload
        meta_path = tmp_path / "ok" / "bsl-analyzer-meta.json"
        assert meta_path.is_file()
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        assert meta["version"] == "v0.4.7"
        assert meta["sha256"] == good_sha
        assert meta["source"] == "github"
        assert meta["installedAt"]

    with patch.object(engine.urllib.request, "urlopen", side_effect=make_urlopen(bad_sha)):
        with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
            engine.setup_bsl_analyzer(install_dir=tmp_path / "bad")
        assert not (tmp_path / "bad" / asset_name).exists()


def test_setup_bsl_analyzer_supports_optional_mirror(tmp_path: Path, monkeypatch):
    asset_name = engine._bsl_analyzer_asset_name()
    payload = b"mirror-bsl-analyzer-payload"
    good_sha = hashlib.sha256(payload).hexdigest()
    plat_key = engine._platform_key()

    manifest = {
        "version": "v0.5.0",
        "files": {
            plat_key: {
                "fileName": asset_name,
                "sha256": good_sha,
            }
        },
    }

    def fake_urlopen(req, timeout=30):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        assert url.startswith("https://mirror.example.org/bsl/")
        if url.endswith("/manifest.json"):
            return io.BytesIO(json.dumps(manifest).encode("utf-8"))
        return io.BytesIO(payload)

    monkeypatch.setenv("ONEC_BSL_MIRROR_URL", "https://mirror.example.org/bsl")
    with (
        patch.object(engine.urllib.request, "urlopen", side_effect=fake_urlopen),
        patch.object(engine, "detect_bsl_engine", return_value={"available": True, "engine": "bsl-analyzer"}),
    ):
        res = engine.setup_bsl_analyzer(install_dir=tmp_path / "mirror_ok")
        assert res["ok"] is True
        assert res["source"] == "mirror"
        assert res["version"] == "v0.5.0"
        meta = json.loads((tmp_path / "mirror_ok" / "bsl-analyzer-meta.json").read_text(encoding="utf-8"))
        assert meta["source"] == "mirror"
        assert meta["sha256"] == good_sha
        assert meta["mirrorUrl"] == "https://mirror.example.org/bsl"


def test_detect_bsl_engine_supports_analyzer_exe_alias(tmp_path: Path, monkeypatch):
    custom_bin = tmp_path / "custom-analyzer.exe"
    custom_bin.write_text("dummy", encoding="utf-8")
    monkeypatch.setenv("ONEC_BSL_ANALYZER_EXE", str(custom_bin))
    monkeypatch.delenv("ONEC_BSL_EXE", raising=False)
    monkeypatch.delenv("ONEC_BSL_JAR", raising=False)
    monkeypatch.delenv("ONEC_BSL_ENGINE", raising=False)

    with patch.object(engine, "_probe_version", return_value="bsl-analyzer 0.5.1"):
        det = engine.detect_bsl_engine()
        assert det["available"] is True
        assert det["engine"] == "bsl-analyzer"
        assert det["source"] == "env_analyzer_exe"
        assert Path(det["path"]) == custom_bin


def test_full_config_scan_guard_blocks_main_config_and_allows_cfe(tmp_path: Path):
    # Main configuration with 205 .bsl files -> blocked without launching binary
    main_cfg = tmp_path / "main_cfg"
    (main_cfg / "CommonModules").mkdir(parents=True)
    (main_cfg / "Configuration.xml").write_text(
        "<MetaDataObject><Configuration><Properties><Name>MainCfg</Name></Properties></Configuration></MetaDataObject>",
        encoding="utf-8",
    )
    for i in range(205):
        (main_cfg / "CommonModules" / f"Mod{i:03d}.bsl").write_text("Процедура Т() КонецПроцедуры\n", encoding="utf-8")

    with patch.object(engine, "detect_bsl_engine", side_effect=AssertionError("binary must not be invoked")):
        res = engine.run_bsl_check([str(main_cfg)], main_cfg)
        assert res["ok"] is False
        assert res["blocked"] is True
        assert res["check_level"] == "blocked_full_config"
        assert res["bsl_check_degraded"] is False
        assert res["error"]
        assert res["hint"]

    # Extension (CFE) with ConfigurationExtensionPurpose and 205 files -> allowed
    cfe_cfg = tmp_path / "cfe_cfg"
    (cfe_cfg / "CommonModules").mkdir(parents=True)
    (cfe_cfg / "Configuration.xml").write_text(
        "<MetaDataObject><Configuration><Properties>"
        "<ConfigurationExtensionPurpose>Customization</ConfigurationExtensionPurpose>"
        "</Properties></Configuration></MetaDataObject>",
        encoding="utf-8",
    )
    for i in range(205):
        (cfe_cfg / "CommonModules" / f"Ext{i:03d}.bsl").write_text("Процедура Т() КонецПроцедуры\n", encoding="utf-8")

    fake_engine = {
        "available": True,
        "engine": "bsl-analyzer",
        "version": "0.5.0",
        "path": "bsl-analyzer",
        "supports_exclude_paths": True,
        "supports_changed_files": True,
    }
    with (
        patch.object(engine, "detect_bsl_engine", return_value=fake_engine),
        patch.object(engine, "_run_bsl_analyzer_process", return_value=([], "0.5.0")),
    ):
        res_cfe = engine.run_bsl_check([str(cfe_cfg)], cfe_cfg)
        assert res_cfe["ok"] is True
        assert res_cfe.get("blocked") is not True
        assert len(res_cfe["checked_files"]) == 205

    # Explicit allow_full_config=True bypasses guard
    with (
        patch.object(engine, "detect_bsl_engine", return_value=fake_engine),
        patch.object(engine, "_run_bsl_analyzer_process", return_value=([], "0.5.0")),
    ):
        res_allow = engine.run_bsl_check([str(main_cfg)], main_cfg, allow_full_config=True)
        assert res_allow["ok"] is True
        assert len(res_allow["checked_files"]) == 205


def test_changed_files_present_at_zero_diagnostics_and_binary_missing_status(tmp_path: Path):
    f1 = tmp_path / "A.bsl"
    f2 = tmp_path / "B.bsl"
    f1.write_text("Процедура А() КонецПроцедуры\n", encoding="utf-8")
    f2.write_text("Процедура Б() КонецПроцедуры\n", encoding="utf-8")

    fake_engine = {
        "available": True,
        "engine": "bsl-analyzer",
        "version": "0.5.0",
        "path": "bsl-analyzer",
        "supports_exclude_paths": True,
        "supports_changed_files": True,
    }
    with (
        patch.object(engine, "detect_bsl_engine", return_value=fake_engine),
        patch.object(engine, "_run_bsl_analyzer_process", return_value=([], "0.5.0")),
    ):
        res = engine.run_bsl_check(["A.bsl", "B.bsl"], tmp_path)
        assert res["ok"] is True
        assert res["check_level"] == "full"
        assert res["bsl_check_degraded"] is False
        assert res["fallback_reason"] is None
        assert res["checked_files"] == ["A.bsl", "B.bsl"]

    with patch.object(engine, "detect_bsl_engine", return_value={"available": False, "hint": "missing"}):
        res_missing = engine.run_bsl_check(["A.bsl"], tmp_path)
        assert res_missing["ok"] is False
        assert res_missing["status"] == "unavailable"
        assert res_missing["bsl_check_degraded"] is True
        assert res_missing["fallback_reason"] == "binary_missing"
        assert res_missing["checked_files"] == ["A.bsl"]


def test_unc_staging_maps_paths_cleans_temp_and_handles_limits(tmp_path: Path):
    cfg = tmp_path / "unc_sim"
    (cfg / "CommonModules").mkdir(parents=True)
    (cfg / "Configuration.xml").write_text("<MetaDataObject><Configuration/></MetaDataObject>", encoding="utf-8")
    bsl_file = cfg / "CommonModules" / "TestMod.bsl"
    bsl_file.write_text("Процедура Тест()\nКонецПроцедуры\n", encoding="utf-8")

    fake_engine = {
        "available": True,
        "engine": "bsl-analyzer",
        "version": "0.5.0",
        "path": "bsl-analyzer",
        "supports_exclude_paths": True,
        "supports_changed_files": True,
    }
    captured_stage_dirs: list[Path] = []

    def fake_run_analyzer(eng, source_root, changed_rel, timeout_sec, **kwargs):
        captured_stage_dirs.append(source_root)
        staged_file = source_root / "CommonModules" / "TestMod.bsl"
        return (
            [
                {
                    "path": str(staged_file),
                    "diagnostics": [
                        {
                            "code": "EmptyCodeBlock",
                            "severity": "Warning",
                            "message": "Пустой блок",
                            "range": {
                                "start": {"line": 0, "character": 0},
                                "end": {"line": 1, "character": 0},
                            },
                        }
                    ],
                }
            ],
            "0.5.0",
        )

    # Simulate UNC path trigger via monkeypatching _is_unc_path for cfg paths only
    real_is_unc = engine._is_unc_path

    def fake_is_unc(p):
        if str(cfg) in str(p):
            return True
        return real_is_unc(p)

    with (
        patch.object(engine, "_is_unc_path", side_effect=fake_is_unc),
        patch.object(engine, "detect_bsl_engine", return_value=fake_engine),
        patch.object(engine, "_run_bsl_analyzer_process", side_effect=fake_run_analyzer),
    ):
        res = engine.run_bsl_check([str(bsl_file)], cfg)
        assert res["ok"] is True
        assert res["check_level"] == "full"
        assert res["bsl_check_degraded"] is False
        assert res["diagnostics"][0]["path"] == "CommonModules/TestMod.bsl"
        assert len(captured_stage_dirs) == 1
        assert captured_stage_dirs[0] != cfg
        # Temp staging directory MUST be cleaned up in finally
        assert not captured_stage_dirs[0].exists()

    # Limit exceeded -> honest syntax_only degradation
    with (
        patch.object(engine, "_is_unc_path", side_effect=fake_is_unc),
        patch.object(engine, "detect_bsl_engine", return_value=fake_engine),
        patch.object(engine, "_copy_dir_with_limits", return_value=(False, 501, 1024)),
    ):
        res_lim = engine.run_bsl_check([str(bsl_file)], cfg)
        assert res_lim["check_level"] == "syntax_only"
        assert res_lim["bsl_check_degraded"] is True
        assert res_lim["fallback_reason"] == "unc_limit_exceeded"


def test_bsl_check_snippet_query_wrapping_line_offset_and_noise_filter():
    query = "ВЫБРАТЬ\n\tСсылка\nИЗ\n\tСправочник.Товары"
    prepared = engine._wrap_query_for_bsl_analyzer(query)
    assert prepared["wrapped"] is True
    assert prepared["line_offset"] > 0
    assert 'Запрос.Текст =' in prepared["source"]

    fake_engine = {
        "available": True,
        "engine": "bsl-analyzer",
        "version": "0.5.0",
        "path": "bsl-analyzer",
    }
    # Analyzer emits: 1 structural noise diagnostic, 1 QueryToMissingMetadata (ignored w/o cfg),
    # and 1 real syntax error on line 2 of the query (0-based line = line_offset + 1)
    fake_items = [
        {
            "path": "Snippet.bsl",
            "diagnostics": [
                {
                    "code": "PublicMethodsDescription",
                    "severity": "Warning",
                    "message": "noise",
                    "range": {"start": {"line": prepared["line_offset"], "character": 0}},
                },
                {
                    "code": "QueryToMissingMetadata",
                    "severity": "Error",
                    "message": "missing meta",
                    "range": {"start": {"line": prepared["line_offset"] + 3, "character": 0}},
                },
                {
                    "code": "QueryParseError",
                    "severity": "Error",
                    "message": "Неизвестная функция",
                    "range": {"start": {"line": prepared["line_offset"] + 1, "character": 2}},
                },
            ],
        }
    ]
    with (
        patch.object(engine, "detect_bsl_engine", return_value=fake_engine),
        patch.object(engine, "_run_bsl_analyzer_process", return_value=(fake_items, "0.5.0")),
    ):
        res = engine.check_bsl_snippet(query, mode="auto")
        assert res["mode"] == "query"
        assert res["wrapped"] is True
        assert res["ok"] is False
        assert res["skipped_metadata_checks"] == 1
        assert res["error_count"] == 1
        assert res["errors"][0]["code"] == "QueryParseError"
        assert res["errors"][0]["line"] == 2
        assert res["warnings"] == []

    # Fallback when binary is missing
    with patch.object(engine, "detect_bsl_engine", return_value={"available": False}):
        res_fb = engine.check_bsl_snippet("Если Истина Тогда\n\tА = 1;", mode="bsl")
        assert res_fb["ok"] is False
        assert res_fb["bsl_check_degraded"] is True
        assert res_fb["fallback_reason"] == "binary_missing"
        assert res_fb["check_level"] == "syntax_only"
        assert any(e["code"] == "BSL_UNCLOSED_BLOCK" for e in res_fb["errors"])
