import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "adapters"))
import deps_manager as dm  # noqa: E402


def _git(args: list[str], cwd: Path | None = None) -> None:
    cmd = ["git"] + (["-C", str(cwd)] if cwd else []) + args
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def _create_bare_and_seed(tmp_path: Path, name: str, branch: str = "main") -> tuple[Path, Path]:
    bare = tmp_path / f"{name}.git"
    work = tmp_path / f"{name}_seed"
    _git(["init", "--bare", "-b", branch, str(bare)])
    _git(["clone", str(bare), str(work)])
    _git(["config", "user.email", "test@example.com"], cwd=work)
    _git(["config", "user.name", "Test"], cwd=work)
    (work / "README.md").write_text("v1\n", encoding="utf-8")
    _git(["add", "."], cwd=work)
    _git(["commit", "-m", "v1"], cwd=work)
    _git(["push", "-u", "origin", branch], cwd=work)
    return bare, work


def test_sync_git_repo_clone_update_dirty_and_behind(tmp_path: Path):
    bare, seed = _create_bare_and_seed(tmp_path, "demo", "main")
    local_dir = tmp_path / "local_clone"

    # 1. Initial clone
    r1 = dm.sync_git_repo(str(bare), "main", local_dir)
    assert r1["status"] == "cloned"
    assert r1["updated"] is True

    # 2. Up to date
    r2 = dm.sync_git_repo(str(bare), "main", local_dir)
    assert r2["status"] == "up_to_date"
    assert r2["updated"] is False

    # 3. Upstream advances -> check behind -> update
    (seed / "README.md").write_text("v2\n", encoding="utf-8")
    _git(["add", "."], cwd=seed)
    _git(["commit", "-m", "v2"], cwd=seed)
    _git(["push", "origin", "main"], cwd=seed)

    st = dm.check_repo_status(local_dir, "main", fetch=True)
    assert st["behind"] == 1

    r3 = dm.sync_git_repo(str(bare), "main", local_dir)
    assert r3["status"] == "updated"
    assert r3["old_sha"] != r3["new_sha"]

    # 4. Dirty tree is never overwritten
    (local_dir / "README.md").write_text("local edit\n", encoding="utf-8")
    r4 = dm.sync_git_repo(str(bare), "main", local_dir)
    assert r4["status"] == "dirty_skipped"
    assert (local_dir / "README.md").read_text(encoding="utf-8") == "local edit\n"


def test_sync_external_skills_prunes_stale_and_preserves_custom(tmp_path: Path):
    src = tmp_path / "cc_skills"
    (src / "cf-edit" / "scripts").mkdir(parents=True)
    (src / "cf-edit" / "SKILL.md").write_text("cf-edit v1", encoding="utf-8")
    (src / "old-skill").mkdir(parents=True)
    (src / "old-skill" / "SKILL.md").write_text("old", encoding="utf-8")

    proj_skills = tmp_path / "proj" / ".agents" / "skills"
    (proj_skills / "1c-bsl-check-and-fix").mkdir(parents=True)
    (proj_skills / "1c-bsl-check-and-fix" / "SKILL.md").write_text("kit skill", encoding="utf-8")
    (proj_skills / "my-custom-skill").mkdir(parents=True)
    (proj_skills / "my-custom-skill" / "SKILL.md").write_text("custom", encoding="utf-8")

    manifest = tmp_path / "proj" / ".onec-ai-kit.json"
    res1 = dm.sync_external_skills(src, proj_skills, manifest)
    assert set(res1["synced"]) == {"cf-edit", "old-skill"}
    assert (proj_skills / "cf-edit" / "SKILL.md").is_file()

    # Upstream removes old-skill and adds meta-compile
    import shutil
    shutil.rmtree(src / "old-skill")
    (src / "meta-compile").mkdir(parents=True)
    (src / "meta-compile" / "SKILL.md").write_text("meta", encoding="utf-8")

    res2 = dm.sync_external_skills(src, proj_skills, manifest)
    assert res2["removed"] == ["old-skill"]
    assert not (proj_skills / "old-skill").exists()
    assert (proj_skills / "meta-compile" / "SKILL.md").is_file()
    assert (proj_skills / "1c-bsl-check-and-fix" / "SKILL.md").read_text(encoding="utf-8") == "kit skill"
    assert (proj_skills / "my-custom-skill" / "SKILL.md").read_text(encoding="utf-8") == "custom"
    saved_manifest = json.loads(manifest.read_text(encoding="utf-8"))
    assert saved_manifest["managedSkills"]["cc_1c_skills"] == ["cf-edit", "meta-compile"]


def test_sync_external_skills_normalizes_ps_bypass_and_absolute_paths(tmp_path: Path):
    src = tmp_path / "cc_skills"
    (src / "cf-edit" / "scripts").mkdir(parents=True)
    (src / "cf-edit" / "SKILL.md").write_text(
        'powershell.exe -NoProfile -File ".agents/skills/cf-edit/scripts/cf-edit.ps1"\n',
        encoding="utf-8",
    )
    global_skills = tmp_path / "global_skills"
    manifest = global_skills / ".onec-ai-kit-global.json"
    dm.sync_external_skills(
        src,
        global_skills,
        manifest,
        normalize_ps_bypass=True,
        absolute_script_paths=True,
    )
    rendered = (global_skills / "cf-edit" / "SKILL.md").read_text(encoding="utf-8")
    assert "-NoProfile -ExecutionPolicy Bypass -File" in rendered
    assert ".agents/skills/cf-edit/" not in rendered
    assert (global_skills / "cf-edit").resolve().as_posix() + "/scripts/cf-edit.ps1" in rendered


def test_cc1c_four_groups_classification_filtering_and_dual_source_dirs(tmp_path: Path):
    assert dm.classify_cc1c_skill("cf-info") == "inspect"
    assert dm.classify_cc1c_skill("cf-edit") == "author"
    assert dm.classify_cc1c_skill("db-load-cf") == "db-ops"
    assert dm.classify_cc1c_skill("web-publish") == "web-ops"
    assert dm.classify_cc1c_skill("db-list") == "inspect"
    assert dm.classify_cc1c_skill("web-info") == "inspect"

    # Supports .claude/skills layout
    claude_repo = tmp_path / "cc_claude"
    for sk in ("cf-info", "epf-build", "db-load-cf", "web-publish"):
        sdir = claude_repo / ".claude" / "skills" / sk
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_text(f"---\nname: {sk}\n---\n# {sk}\n", encoding="utf-8")

    assert dm.resolve_cc1c_skills_source_dir(claude_repo) == (claude_repo / ".claude" / "skills").resolve()

    # Supports .agents/skills layout
    agents_repo = tmp_path / "cc_agents"
    (agents_repo / ".agents" / "skills" / "cf-info").mkdir(parents=True)
    (agents_repo / ".agents" / "skills" / "cf-info" / "SKILL.md").write_text("# cf-info\n", encoding="utf-8")
    assert dm.resolve_cc1c_skills_source_dir(agents_repo) == (agents_repo / ".agents" / "skills").resolve()

    # Group filtering for analyst role (inspect only)
    dst_skills = tmp_path / "proj" / ".agents" / "skills"
    manifest = tmp_path / "proj" / ".onec-ai-kit.json"
    res_inspect = dm.sync_external_skills(claude_repo, dst_skills, manifest, groups=["inspect"])
    assert res_inspect["synced"] == ["cf-info"]
    assert res_inspect["countsByGroup"]["inspect"] == 1
    assert not (dst_skills / "epf-build").exists()
    assert not (dst_skills / "db-load-cf").exists()

    # Expanding groups to inspect + author + db-ops syncs and injects clean-room guards
    res_dev = dm.sync_external_skills(claude_repo, dst_skills, manifest, groups=["inspect", "author", "db-ops"])
    assert set(res_dev["synced"]) == {"cf-info", "epf-build", "db-load-cf"}
    assert not (dst_skills / "web-publish").exists()

    db_md = (dst_skills / "db-load-cf" / "SKILL.md").read_text(encoding="utf-8")
    assert dm.CC1C_DB_OPS_GUARD_MARKER in db_md
    assert "dev/test" in db_md
    assert "10." not in db_md

    epf_md = (dst_skills / "epf-build" / "SKILL.md").read_text(encoding="utf-8")
    assert dm.CC1C_BSL_GUARD_MARKER in epf_md
    assert "open-1c-bsl-check-guard" in epf_md
    assert "onec_bsl" in epf_md
    assert "bsl-analyzer" in epf_md


def test_cc1c_claude_skill_dir_normalization_py_dedup_and_inspect(tmp_path: Path, monkeypatch):
    src_repo = tmp_path / "cc_src"
    sk_dir = src_repo / ".claude" / "skills" / "epf-build"
    (sk_dir / "scripts").mkdir(parents=True)
    (sk_dir / "scripts" / "build.ps1").write_text("Write-Host 'ok'\n", encoding="utf-8")
    (sk_dir / "scripts" / "build.py").write_text("print('dup')\n", encoding="utf-8")
    (sk_dir / "scripts" / "helper.py").write_text("print('keep')\n", encoding="utf-8")
    (sk_dir / "SKILL.md").write_text(
        "---\nname: epf-build\n---\n"
        "Run:\n"
        "powershell -File ${CLAUDE_SKILL_DIR}/scripts/build.ps1\n"
        "Validate:\n"
        "powershell.exe -NoProfile -File ${CLAUDE_SKILL_DIR}/../epf-validate/scripts/val.ps1\n"
        "Also see .claude/skills/cf-info/SKILL.md\n",
        encoding="utf-8",
    )

    dst_skills = tmp_path / "global with spaces" / "skills"
    manifest = dst_skills / ".manifest.json"
    dm.sync_external_skills(
        src_repo,
        dst_skills,
        manifest,
        normalize_ps_bypass=True,
        absolute_script_paths=True,
        dedup_py=True,
    )

    # .py duplicate with sibling .ps1 was removed, standalone helper.py kept
    assert (dst_skills / "epf-build" / "scripts" / "build.ps1").is_file()
    assert not (dst_skills / "epf-build" / "scripts" / "build.py").exists()
    assert (dst_skills / "epf-build" / "scripts" / "helper.py").is_file()

    rendered = (dst_skills / "epf-build" / "SKILL.md").read_text(encoding="utf-8")
    root_posix = dst_skills.resolve().as_posix()
    assert "${CLAUDE_SKILL_DIR}" not in rendered
    assert ".claude/skills/" not in rendered
    assert f'powershell -NoProfile -ExecutionPolicy Bypass -File "{root_posix}/epf-build/scripts/build.ps1"' in rendered
    assert f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{root_posix}/epf-validate/scripts/val.ps1"' in rendered
    assert f"{root_posix}/cf-info/SKILL.md" in rendered
    assert dm.CC1C_BSL_GUARD_MARKER in rendered

    # Inspector sees clean normalized directory
    info = dm.inspect_cc1c_skills_dir(dst_skills)
    assert info["installed"] is True
    assert info["totalSkills"] == 1
    assert info["needsRenormalize"] is False

    # If unreplaced token appears, inspector flags needsRenormalize
    (dst_skills / "epf-build" / "SKILL.md").write_text("${CLAUDE_SKILL_DIR}/scripts/build.ps1\n", encoding="utf-8")
    info_dirty = dm.inspect_cc1c_skills_dir(dst_skills)
    assert info_dirty["unreplacedTokenFound"] is True
    assert info_dirty["needsRenormalize"] is True

    # Optional ONEC_AI_TOOLS_MIRROR_URL support
    monkeypatch.delenv("ONEC_AI_TOOLS_MIRROR_URL", raising=False)
    assert dm.resolve_tools_mirror_url({}) == ""
    monkeypatch.setenv("ONEC_AI_TOOLS_MIRROR_URL", "https://tools.example.org/mirror/")
    assert dm.resolve_tools_mirror_url({}) == "https://tools.example.org/mirror"


