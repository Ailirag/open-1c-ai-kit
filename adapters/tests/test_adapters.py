import json
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "adapters"))
import render_client_config as rcc  # noqa: E402


def test_codex_preserves_existing_sections_and_is_idempotent(tmp_path: Path):
    codex_cfg = tmp_path / "config.toml"
    codex_cfg.write_text(
        'model = "gpt-6.2-sol"\n\n[mcp_servers.custom]\ncommand = "echo"\nargs = []\n',
        encoding="utf-8",
    )
    specs = rcc._build_mcp_specs(
        onec_lite_cmd="onec-lite",
        onec_bsl_cmd="onec-bsl-mcp",
        onec_stand_cmd="onec-stand-mcp",
        stand_url="http://localhost:8200/dev",
    )
    rcc.render_codex_toml(codex_cfg, specs)
    rcc.render_codex_toml(codex_cfg, specs)

    txt = codex_cfg.read_text(encoding="utf-8")
    parsed = tomllib.loads(txt)
    assert parsed["model"] == "gpt-6.2-sol"
    assert "custom" in parsed["mcp_servers"]
    assert "onec_lite" in parsed["mcp_servers"]
    assert "onec_bsl" in parsed["mcp_servers"]
    assert "onec_stand" in parsed["mcp_servers"]
    assert txt.count(rcc.TOML_BEGIN) == 1


def test_antigravity_preserves_servers_and_creates_rules_and_skills(tmp_path: Path):
    proj = tmp_path / "proj"
    proj.mkdir()
    agy_cfg = tmp_path / "mcp_config.json"
    agy_cfg.write_text(json.dumps({"mcpServers": {"existing": {"command": "foo", "args": []}}}), encoding="utf-8")

    rcc.install_project_kit(proj)
    specs = rcc._build_mcp_specs(
        onec_lite_cmd="onec-lite",
        onec_bsl_cmd="onec-bsl-mcp",
        onec_stand_cmd="onec-stand-mcp",
    )
    res = rcc.render_antigravity(agy_cfg, proj, specs)
    data = json.loads(agy_cfg.read_text(encoding="utf-8"))
    assert "existing" in data["mcpServers"]
    assert "onec_lite" in data["mcpServers"]
    assert "onec_bsl" in data["mcpServers"]
    assert "onec_stand" not in data["mcpServers"]
    assert (proj / ".agents" / "rules" / "1c-queries.md").is_file()
    assert "trigger: model_decision" in (proj / ".agents" / "rules" / "1c-queries.md").read_text(encoding="utf-8")
    assert (proj / ".agents" / "skills" / "1c-bsl-check-and-fix" / "SKILL.md").is_file()
    assert len(res["rules"]) >= 9


def test_dsh_bundle_and_update_preservation(tmp_path: Path):
    proj = tmp_path / "proj"
    (proj / "rules" / "project").mkdir(parents=True)
    (proj / "AGENTS.md").write_text("# My custom header\nKeep me.\n", encoding="utf-8")
    (proj / "rules" / "project" / "team.md").write_text("Team rule", encoding="utf-8")

    rcc.install_project_kit(proj, update_only=True)
    agents_txt = (proj / "AGENTS.md").read_text(encoding="utf-8")
    assert "Keep me." in agents_txt
    assert rcc.AGENTS_BEGIN in agents_txt
    assert (proj / "rules" / "project" / "team.md").read_text(encoding="utf-8") == "Team rule"

    bundle = tmp_path / "dsh-bundle"
    specs = rcc._build_mcp_specs(
        onec_lite_cmd="onec-lite",
        onec_bsl_cmd="onec-bsl-mcp",
        onec_stand_cmd="onec-stand-mcp",
    )
    rcc.render_dsh_bundle(bundle, specs)
    assert (bundle / "package.json").is_file()
    patch_txt = (bundle / "cordis.patch.yml").read_text(encoding="utf-8")
    assert "serverName: onec_lite" in patch_txt
    assert "serverName: onec_bsl" in patch_txt


def test_init_onec_lite_preserves_existing_workspaces_and_extras(tmp_path: Path):
    state_file = tmp_path / "config.json"
    state_file.write_text(
        json.dumps(
            {
                "version": 2,
                "fts_dir": "D:\\FTS_CACHE",
                "workspaces": {"other": {"root": "D:\\Other", "ext_roots": []}},
                "active": "other",
                "platform_help": [],
                "rg_path": "rg.exe",
            }
        ),
        encoding="utf-8",
    )
    cfg_root = tmp_path / "MyCfg"
    cfg_root.mkdir()
    (cfg_root / "Configuration.xml").write_text("<MetaDataObject/>", encoding="utf-8")

    res = rcc.init_onec_lite_state(state_file, cfg_root)
    assert res["workspace"] == "MyCfg"
    saved = json.loads(state_file.read_text(encoding="utf-8"))
    assert saved["fts_dir"] == "D:\\FTS_CACHE"
    assert "other" in saved["workspaces"]
    assert "MyCfg" in saved["workspaces"]
    assert saved["rg_path"] == "rg.exe"


def test_role_filtering_and_auto_detect_and_dsh_cordis_patch(tmp_path: Path):
    # 1. Role filtering: business-analyst includes base analyst skills and cc1cSkills=False
    ba = rcc.resolve_roles_selection("business-analyst")
    assert {"1c-business-analysis", "1c-grill-requirements"}.issubset(ba["skills"])
    assert "1c-implement-feature" not in ba["skills"]
    assert ba["cc1cSkills"] is False

    dev = rcc.resolve_roles_selection("developer")
    assert "1c-implement-feature" in dev["skills"]
    assert dev["cc1cSkills"] is True

    # 2. Auto-detect Configuration.xml inside project_root/src
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "Configuration.xml").write_text("<MetaDataObject><Configuration/></MetaDataObject>", encoding="utf-8")
    detected = rcc.detect_1c_config_root(proj)
    assert detected == (proj / "src").resolve()

    # 3. patch_dsh_cordis_file preserves existing entries, creates backup, and is idempotent
    cordis = tmp_path / "cordis.patch.yml"
    cordis.write_text("- id: existing\n  name: '@local/existing'\n", encoding="utf-8")
    specs = rcc._build_mcp_specs(
        onec_lite_cmd="onec-lite",
        onec_bsl_cmd="onec-bsl-mcp",
        onec_stand_cmd="onec-stand-mcp",
    )
    res1 = rcc.patch_dsh_cordis_file(cordis, specs)
    assert res1["changed"] is True
    assert Path(res1["backup"]).is_file()
    txt = cordis.read_text(encoding="utf-8")
    assert "@local/existing" in txt
    assert "serverName: onec_lite" in txt
    assert "serverName: onec_bsl" in txt

    res2 = rcc.patch_dsh_cordis_file(cordis, specs)
    assert res2["changed"] is False
    assert cordis.read_text(encoding="utf-8").count(rcc.YAML_BEGIN) == 1


def test_shared_http_rendering_for_all_clients_and_token_env_validation(tmp_path: Path):
    import pytest
    import tomllib

    with pytest.raises(ValueError, match="environment variable name"):
        rcc._build_mcp_specs(
            onec_lite_cmd="onec-lite",
            onec_bsl_cmd="onec-bsl-mcp",
            onec_stand_cmd="onec-stand-mcp",
            onec_lite_mode="shared_http",
            onec_lite_url="http://127.0.0.1:8765/mcp",
            onec_lite_token_env="bad-secret=123",
        )

    specs = rcc._build_mcp_specs(
        onec_lite_cmd="onec-lite",
        onec_bsl_cmd="onec-bsl-mcp",
        onec_stand_cmd="onec-stand-mcp",
        onec_lite_mode="shared_http",
        onec_lite_url="http://127.0.0.1:8765/mcp",
        onec_lite_token_env="ONEC_LITE_TOKEN",
        onec_lite_workspace="ut_team",
        bsl_heap_mb=4096,
        stand_url="http://localhost/dev/hs/stand_exec",
        stand_user="ci_bot",
    )
    assert specs["onec_lite"]["transport"] == "streamable-http"
    assert specs["onec_bsl"]["env"]["ONEC_BSL_HEAP_MB"] == "4096"
    assert specs["onec_stand"]["env"]["ONEC_STAND_USER"] == "ci_bot"

    codex_cfg = tmp_path / "config.toml"
    rcc.render_codex_toml(codex_cfg, specs)
    parsed_toml = tomllib.loads(codex_cfg.read_text(encoding="utf-8"))
    assert parsed_toml["mcp_servers"]["onec_lite"]["url"] == "http://127.0.0.1:8765/mcp"
    assert parsed_toml["mcp_servers"]["onec_lite"]["bearer_token_env_var"] == "ONEC_LITE_TOKEN"
    assert parsed_toml["mcp_servers"]["onec_lite"]["http_headers"]["X-Workspace"] == "ut_team"

    agy_cfg = tmp_path / "mcp_config.json"
    proj = tmp_path / "proj"
    proj.mkdir()
    rcc.render_antigravity(agy_cfg, proj, specs)
    parsed_agy = json.loads(agy_cfg.read_text(encoding="utf-8"))
    assert parsed_agy["mcpServers"]["onec_lite"]["url"] == "http://127.0.0.1:8765/mcp"
    assert parsed_agy["mcpServers"]["onec_lite"]["headers"]["Authorization"] == "Bearer ${ONEC_LITE_TOKEN}"

    cordis = tmp_path / "cordis.patch.yml"
    rcc.patch_dsh_cordis_file(cordis, specs)
    cordis_txt = cordis.read_text(encoding="utf-8")
    assert "transport: streamable-http" in cordis_txt
    assert "process.env.ONEC_LITE_TOKEN" in cordis_txt
    assert "X-Workspace: 'ut_team'" in cordis_txt


def test_dsh_profile_install_and_check_isolated(tmp_path: Path):
    import dsh_profile

    plugin_dir = Path(__file__).resolve().parents[1] / "dsh-plugin"
    profile_dir = tmp_path / "dsh" / "profiles" / "desktop"
    profile_dir.mkdir(parents=True)
    (profile_dir / "package.json").write_text(
        json.dumps({"name": "dsh-desktop", "dependencies": {"existing": "1.0.0"}, "dsh": {"profile": {"bundles": ["existing"]}}}),
        encoding="utf-8",
    )

    res = dsh_profile.install_dsh_plugin(plugin_dir, profile_dir, use_pnpm=False)
    assert res["ok"] is True
    assert res["method"] in {"junction", "symlink"}
    chk = dsh_profile.check_dsh_plugin(profile_dir)
    assert chk["installed"] is True
    assert chk["in_dependencies"] is True
    assert chk["in_bundles"] is True
    assert chk["linked_in_node_modules"] is True

    pkg = json.loads((profile_dir / "package.json").read_text(encoding="utf-8"))
    assert "existing" in pkg["dependencies"]
    assert "@open-1c-ai/dsh-kit-manager" in pkg["dependencies"]
    assert pkg["dsh"]["profile"]["bundles"] == ["existing", "@open-1c-ai/dsh-kit-manager"]


def test_dsh_modular_packs_and_hygiene(tmp_path: Path):
    import dsh_profile

    packs = dsh_profile.get_modular_packs()
    assert "base-1c" in packs["selected"]
    assert "pii-guard" not in packs["selected"]
    assert packs["packs"]["pii-guard"]["default_enabled"] is False

    custom = dsh_profile.get_modular_packs(["base-1c", "power-dev"])
    assert custom["selected"] == ["base-1c", "power-dev"]

    profile_dir = tmp_path / "dsh_hygiene"
    res = dsh_profile.apply_dsh_hygiene(profile_dir)
    assert res["ok"] is True
    data = json.loads((profile_dir / "dsh-hygiene.json").read_text(encoding="utf-8"))
    assert data["session-telemetry-otel"] == "DISABLED"
    assert data["tool-skill"]["catalogDescriptionMaxLength"] == 200
    assert data["web-runtime"]["openBrowser"] == "!!js ctx.webStartup.openBrowser"
    assert data["web-runtime"]["printUrl"] is True
    assert data["web-runtime"]["publicUrl"] == "!!js ctx.webStartup.publicUrl"
    assert data["web-runtime"]["surfaceContext"] is False


def test_init_onec_lite_populates_workspace_platform_help_and_version_pin(tmp_path: Path, monkeypatch):
    fake_pf = tmp_path / "ProgramFiles"
    for ver in ("8.3.25.1374", "8.3.27.1500"):
        bdir = fake_pf / "1cv8" / ver / "bin"
        bdir.mkdir(parents=True)
        (bdir / "shcntx_ru.hbk").write_bytes(b"hbk")
    monkeypatch.setenv("ProgramFiles", str(fake_pf))
    monkeypatch.setenv("ProgramFiles(x86)", "")

    cfg_root = tmp_path / "MyApp"
    cfg_root.mkdir()
    (cfg_root / "Configuration.xml").write_text("<MetaDataObject/>", encoding="utf-8")
    state_file = tmp_path / "config.json"

    res = rcc.init_onec_lite_state(state_file, cfg_root)
    assert res["help_entries"] == 2
    assert res["workspace_help_entries"] == 2
    saved = json.loads(state_file.read_text(encoding="utf-8"))
    assert len(saved["platform_help"]) == 2
    ws_help = saved["workspaces"]["MyApp"]["platform_help"]
    assert len(ws_help) == 2
    assert {e["version"] for e in ws_help} == {"8.3.25.1374", "8.3.27.1500"}

    # Pin specific version prefix on workspace
    res_pin = rcc.init_onec_lite_state(state_file, cfg_root, workspace_name="PinnedWs", platform_version="8.3.25")
    assert res_pin["workspace_help_entries"] == 1
    saved_pin = json.loads(state_file.read_text(encoding="utf-8"))
    pinned_ws = saved_pin["workspaces"]["PinnedWs"]
    assert pinned_ws["platform_version"] == "8.3.25"
    assert len(pinned_ws["platform_help"]) == 1
    assert pinned_ws["platform_help"][0]["version"] == "8.3.25.1374"


def test_onec_lite_profile_default_full_and_configurable():
    import pytest

    specs_default = rcc._build_mcp_specs(
        onec_lite_cmd="onec-lite",
        onec_bsl_cmd="onec-bsl-mcp",
        onec_stand_cmd="onec-stand-mcp",
    )
    assert specs_default["onec_lite"]["env"]["ONEC_LITE_PROFILE"] == "full"

    specs_review = rcc._build_mcp_specs(
        onec_lite_cmd="onec-lite",
        onec_bsl_cmd="onec-bsl-mcp",
        onec_stand_cmd="onec-stand-mcp",
        onec_lite_profile="review",
    )
    assert specs_review["onec_lite"]["env"]["ONEC_LITE_PROFILE"] == "review"

    with pytest.raises(ValueError, match="onec_lite_profile"):
        rcc._build_mcp_specs(
            onec_lite_cmd="onec-lite",
            onec_bsl_cmd="onec-bsl-mcp",
            onec_stand_cmd="onec-stand-mcp",
            onec_lite_profile="invalid_profile",
        )


def test_cordis_web_runtime_preserves_web_startup_fields(tmp_path: Path):
    import dsh_profile

    # 1. Check bundled plugin cordis.patch.yml directly (UTF-8 no BOM)
    plugin_cordis = Path(__file__).resolve().parents[1] / "dsh-plugin" / "cordis.patch.yml"
    raw_bytes = plugin_cordis.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf")
    plugin_txt = raw_bytes.decode("utf-8")
    assert "openBrowser: !!js ctx.webStartup.openBrowser" in plugin_txt
    assert "printUrl: true" in plugin_txt
    assert "publicUrl: !!js ctx.webStartup.publicUrl" in plugin_txt
    assert "surfaceContext: false" in plugin_txt

    # 2. Patching existing cordis.patch.yml with partial web-runtime preserves all required keys
    profile_dir = tmp_path / "dsh_prof"
    profile_dir.mkdir()
    cordis = profile_dir / "cordis.patch.yml"
    cordis.write_text(
        "- id: web-runtime\n  config:\n    surfaceContext: false\n    customFlag: true\n",
        encoding="utf-8",
    )
    dsh_profile.apply_dsh_hygiene(profile_dir)
    patched = cordis.read_text(encoding="utf-8")
    assert "openBrowser: !!js ctx.webStartup.openBrowser" in patched
    assert "printUrl: true" in patched
    assert "publicUrl: !!js ctx.webStartup.publicUrl" in patched
    assert "surfaceContext: false" in patched
    assert "customFlag: true" in patched


def test_oss_hygiene_gate_secrets_rfc1918_extra_denylist_and_reference_corpus(tmp_path: Path):
    import importlib.util

    hygiene_path = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "check-oss-hygiene.py"
    spec = importlib.util.spec_from_file_location("check_oss_hygiene", hygiene_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "clean.md").write_text("Loopback 127.0.0.1 and doc IP 192.0.2.10 are fine.\n", encoding="utf-8")
    checked, issues = mod.run_hygiene_check(repo)
    assert checked == 1
    assert issues == []

    # Private RFC1918 IP is flagged
    sample_private_ip = ".".join(["192", "168", "42", "10"])
    (repo / "bad_ip.md").write_text(f"Internal host {sample_private_ip} should fail.\n", encoding="utf-8")
    _, issues_ip = mod.run_hygiene_check(repo)
    assert any("private RFC1918 IP" in item for item in issues_ip)
    (repo / "bad_ip.md").unlink()

    # External denylist works without putting markers in repo
    deny_file = tmp_path / "extra.txt"
    deny_file.write_text("# comment\nforbidden_marker_xyz\n", encoding="utf-8")
    (repo / "note.md").write_text("Contains forbidden_marker_xyz inside.\n", encoding="utf-8")
    _, issues_deny = mod.run_hygiene_check(repo, extra_denylist_path=str(deny_file))
    assert any("extra denylist" in item for item in issues_deny)
    (repo / "note.md").unlink()

    # Optional 6-gram reference corpus overlap check
    ref_dir = tmp_path / "ref_corpus"
    ref_dir.mkdir()
    shared_text = (
        "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu "
        "nu xi omicron pi rho sigma tau upsilon phi chi psi omega\n"
    )
    (ref_dir / "ref.md").write_text(shared_text, encoding="utf-8")
    (repo / "copied.md").write_text(shared_text, encoding="utf-8")
    _, issues_ngram = mod.run_hygiene_check(repo, reference_corpus_dir=str(ref_dir), ngram_threshold_pct=2.0)
    assert any("6-gram overlap" in item for item in issues_ngram)


def test_install_project_kit_renders_roles_block_idempotently(tmp_path: Path):
    # 1. Synthetic kit with explicit systemPrompt + tools to test block structure & idempotency
    synth_kit = tmp_path / "synth_kit"
    (synth_kit / "rules").mkdir(parents=True)
    (synth_kit / "skills" / "demo-skill").mkdir(parents=True)
    (synth_kit / "AGENTS.md").write_text("# Base 1C Kit Instructions\n", encoding="utf-8")
    (synth_kit / "rules" / "README.md").write_text("# Rules\n", encoding="utf-8")
    (synth_kit / "skills" / "demo-skill" / "SKILL.md").write_text("# Demo\n", encoding="utf-8")
    (synth_kit / "roles.json").write_text(
        json.dumps(
            {
                "version": 1,
                "roles": {
                    "developer": {
                        "title": "Разработчик 1С",
                        "presetId": "open-1c-developer",
                        "order": 40,
                        "description": "Реализация и тестирование доработок",
                        "skills": ["demo-skill"],
                        "rules": "all",
                        "mcp": ["onec_lite", "onec_bsl", "onec_stand"],
                        "tools": ["onec_check_bsl", "onec_build_artifact", "bsl_check_snippet"],
                        "cc_1c_skill_groups": ["inspect", "author"],
                        "systemPrompt": "Работай по циклу: поиск через onec_lite, правка, проверка onec_check_bsl.",
                    },
                    "qa": {
                        "title": "QA / Тестировщик",
                        "presetId": "open-1c-qa",
                        "order": 60,
                        "description": "Тест-план и проверка стендов",
                        "skills": ["demo-skill"],
                        "rules": ["README.md"],
                        "mcp": ["onec_lite", "onec_stand"],
                        "tools": ["stand_query", "stand_exec_bsl"],
                        "cc_1c_skill_groups": ["inspect"],
                        "systemPrompt": "Проверяй сценарии на dev/test стенде через stand_query и stand_exec_bsl.",
                    },
                },
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "AGENTS.md").write_text("# Custom Team Header\nKeep custom section.\n", encoding="utf-8")

    res1 = rcc.install_project_kit(proj, selected_roles=["qa", "developer"], kit_dir=synth_kit)
    assert res1["roles_block"] is True
    txt1 = (proj / "AGENTS.md").read_text(encoding="utf-8")
    assert "Keep custom section." in txt1
    assert txt1.count(rcc.ROLES_BEGIN) == 1
    assert txt1.count(rcc.ROLES_END) == 1
    assert "open-1c-developer" in txt1
    assert "onec_check_bsl" in txt1
    assert "Работай по циклу: поиск через onec_lite" in txt1
    assert "open-1c-qa" in txt1
    assert "stand_exec_bsl" in txt1
    # Ordered by role.order (developer=40 before qa=60)
    assert txt1.index("open-1c-developer") < txt1.index("open-1c-qa")

    # Repeated call is idempotent (no duplicate markers or blocks)
    res2 = rcc.install_project_kit(proj, update_only=True, selected_roles=["qa", "developer"], kit_dir=synth_kit)
    assert res2["roles_block"] is True
    txt2 = (proj / "AGENTS.md").read_text(encoding="utf-8")
    assert txt2 == txt1
    assert txt2.count(rcc.ROLES_BEGIN) == 1
    assert txt2.count(rcc.ROLES_END) == 1

    # Changing selected roles replaces block cleanly without leaving stale roles
    res3 = rcc.install_project_kit(proj, update_only=True, selected_roles=["qa"], kit_dir=synth_kit)
    assert res3["roles_block"] is True
    txt3 = (proj / "AGENTS.md").read_text(encoding="utf-8")
    assert txt3.count(rcc.ROLES_BEGIN) == 1
    assert "open-1c-qa" in txt3
    assert "open-1c-developer" not in txt3

    # 2. Smoke check against real kit/roles.json
    real_proj = tmp_path / "real_proj"
    real_proj.mkdir()
    real_res = rcc.install_project_kit(real_proj, selected_roles=["developer", "architect"])
    assert real_res["roles_block"] is True
    real_txt = (real_proj / "AGENTS.md").read_text(encoding="utf-8")
    assert real_txt.count(rcc.ROLES_BEGIN) == 1
    assert real_txt.count(rcc.ROLES_END) == 1
    assert "`developer`" in real_txt
    assert "`architect`" in real_txt






