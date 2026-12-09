#!/usr/bin/env python3
"""Manage and update external git dependencies (onec-vecgraph/onec-lite, cc-1c-skills) for open-1c-ai-kit."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parents[1]

CC1C_SKILL_GROUPS: tuple[str, ...] = ("inspect", "author", "db-ops", "web-ops")

CC1C_SKILL_CATEGORIES: dict[str, tuple[str, ...]] = {
    "inspect": (
        "cf-info",
        "cf-validate",
        "cfe-diff",
        "cfe-validate",
        "db-list",
        "epf-validate",
        "erf-validate",
        "form-info",
        "form-validate",
        "img-grid",
        "interface-validate",
        "meta-info",
        "meta-validate",
        "mxl-info",
        "mxl-validate",
        "role-info",
        "role-validate",
        "skd-info",
        "skd-validate",
        "subsystem-info",
        "subsystem-validate",
        "web-info",
        "xdto-info",
        "xdto-validate",
    ),
    "author": (
        "cf-edit",
        "cf-init",
        "cfe-borrow",
        "cfe-init",
        "cfe-patch-method",
        "cfe-transfer",
        "epf-bsp-add-command",
        "epf-bsp-init",
        "epf-build",
        "epf-dump",
        "epf-init",
        "erf-build",
        "erf-dump",
        "erf-init",
        "form-add",
        "form-compile",
        "form-decompile",
        "form-edit",
        "form-remove",
        "help-add",
        "interface-edit",
        "meta-compile",
        "meta-decompile",
        "meta-edit",
        "meta-remove",
        "mxl-compile",
        "mxl-decompile",
        "role-compile",
        "role-edit",
        "skd-compile",
        "skd-decompile",
        "skd-edit",
        "subsystem-compile",
        "subsystem-edit",
        "support-edit",
        "template-add",
        "template-remove",
        "v8-xsd-fetch",
        "xdto-compile",
        "xdto-decompile",
        "xdto-edit",
    ),
    "db-ops": (
        "db-cfe-admin",
        "db-create",
        "db-dump-cf",
        "db-dump-dt",
        "db-dump-xml",
        "db-load-cf",
        "db-load-dt",
        "db-load-git",
        "db-load-xml",
        "db-repo",
        "db-run",
        "db-update",
    ),
    "web-ops": (
        "web-publish",
        "web-stop",
        "web-test",
        "web-unpublish",
    ),
}

_DEFAULT_SKILL_TO_GROUP: dict[str, str] = {
    skill: group
    for group, skills in CC1C_SKILL_CATEGORIES.items()
    for skill in skills
}

CC1C_DB_OPS_GUARD_MARKER = "<!-- open-1c-db-ops-guard -->"
CC1C_BSL_GUARD_MARKER = "<!-- open-1c-bsl-check-guard -->"

CC1C_DB_OPS_GUARD_BLOCK = (
    f"{CC1C_DB_OPS_GUARD_MARKER}\n"
    "> **[OPEN-1C SAFETY GUARD — ПРОД ЗАПРЕЩЁН]** Навыки группы `db-ops` разрешены ТОЛЬКО для локальных файловых ИБ и dev/test стендов. "
    "Категорически запрещено подключаться, выгружать, загружать или обновлять продуктивные базы и серверы 1С. "
    "Перед запуском убедитесь в выбранном контуре и сделайте резервную копию.\n"
)

CC1C_BSL_GUARD_BLOCK = (
    f"{CC1C_BSL_GUARD_MARKER}\n"
    "> **[OPEN-1C BSL CHECK — ОБЯЗАТЕЛЬНАЯ ПРОВЕРКА]** Ни `ibcmd`, ни `1cv8 /LoadExternalDataProcessorOrReportFromFiles` "
    "не компилируют BSL при упаковке `.epf`/`.erf`. Перед сборкой и после правок модулей обязательно прогоните "
    "`onec_bsl` / `bsl-analyzer`.\n"
)

CC1C_BSL_GUARD_SKILLS: frozenset[str] = frozenset(
    {"epf-build", "erf-build", "epf-validate", "erf-validate", "cfe-validate"}
)

_SKIP_COPY_NAMES = frozenset({".git", ".gitignore", "node_modules", "__pycache__", ".pytest_cache"})
_FRONTMATTER_PREFIX_RE = re.compile(r"^(---\s*\r?\n[\s\S]*?\r?\n---\s*\r?\n)")
_CROSS_CLAUDE_DIR_RE = re.compile(r"\$\{CLAUDE_SKILL_DIR\}/\.\./([a-z0-9-]+)(/[^\s`\"')>\]]*)?", re.IGNORECASE)
_DOT_CLAUDE_SKILLS_RE = re.compile(
    r"(^|[\s`\"'(])(?:\$\{CLAUDE_SKILL_DIR\}/|(?:\./)?)?\.(?:claude|agents)/skills/([a-z0-9-]+)(/[^\s`\"')>\]]*)?",
    re.IGNORECASE,
)
_PS_FILE_INVOCATION_RE = re.compile(
    r"""(powershell(?:\.exe)?)([^\r\n`]*?)\s+-File\s+(?:"([^"\r\n]+\.ps1)"|'([^'\r\n]+\.ps1)'|([^\r\n`"'<>|]+?\.ps1)(?=\s|$|[`"')]))""",
    re.IGNORECASE,
)


def _to_posix(path_val: Path | str) -> str:
    return str(path_val or "").replace("\\", "/").rstrip("/")


def classify_cc1c_skill(skill_name: str, overrides: dict[str, str] | None = None) -> str:
    """Classify a cc-1c-skills skill folder name into one of the 4 groups: inspect, author, db-ops, web-ops."""
    name = str(skill_name or "").strip()
    if not name:
        return "author"
    if overrides and name in overrides:
        return overrides[name]
    if name in _DEFAULT_SKILL_TO_GROUP:
        return _DEFAULT_SKILL_TO_GROUP[name]
    if name in {"db-list", "web-info", "img-grid", "form-patterns"}:
        return "inspect"
    if name.startswith("db-"):
        return "db-ops"
    if name.startswith("web-"):
        return "web-ops"
    if name.endswith("-info") or name.endswith("-validate") or name.endswith("-diff"):
        return "inspect"
    return "author"


def _run_git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    cmd = ["git"]
    if cwd is not None:
        cmd.extend(["-C", str(cwd)])
    cmd.extend(args)
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def resolve_tools_mirror_url(deps: dict | None = None) -> str:
    """Resolve optional HTTPS mirror URL from ONEC_AI_TOOLS_MIRROR_URL or deps.local.json (defaults to '' -> GitHub)."""
    env_url = os.environ.get("ONEC_AI_TOOLS_MIRROR_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    cfg_url = str((deps or {}).get("toolsMirrorUrl") or "").strip().rstrip("/")
    return cfg_url


def load_deps(kit_root: Path = KIT_ROOT) -> dict:
    deps_path = kit_root / "deps.json"
    data = json.loads(deps_path.read_text(encoding="utf-8-sig"))
    local_path = kit_root / "deps.local.json"
    if local_path.is_file():
        local_data = json.loads(local_path.read_text(encoding="utf-8-sig"))
        if isinstance(local_data, dict):
            data = _deep_merge(data, local_data)
    mirror_url = resolve_tools_mirror_url(data)
    if mirror_url:
        data["toolsMirrorUrl"] = mirror_url
    return data


def _git_head_sha(repo_dir: Path) -> str:
    p = _run_git(["rev-parse", "HEAD"], cwd=repo_dir)
    return p.stdout.strip() if p.returncode == 0 else ""


def _git_is_dirty(repo_dir: Path) -> bool:
    p = _run_git(["status", "--porcelain"], cwd=repo_dir)
    return bool(p.stdout.strip()) if p.returncode == 0 else False


def _git_branch(repo_dir: Path) -> str:
    p = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_dir)
    return p.stdout.strip() if p.returncode == 0 else ""


def sync_git_repo(
    repo_url: str,
    branch: str,
    target_dir: Path,
    *,
    allow_clone: bool = True,
    pull: bool = True,
) -> dict:
    """Clone or ff-pull a git repository safely without touching dirty working trees."""
    target = target_dir.resolve()
    if not (target / ".git").exists():
        if not allow_clone:
            return {"status": "missing", "path": str(target), "branch": branch, "old_sha": "", "new_sha": "", "updated": False}
        target.parent.mkdir(parents=True, exist_ok=True)
        proc = _run_git(["clone", "--branch", branch, "--single-branch", repo_url, str(target)])
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed for {repo_url}: {proc.stderr.strip()}")
        sha = _git_head_sha(target)
        return {"status": "cloned", "path": str(target), "branch": branch, "old_sha": "", "new_sha": sha, "updated": True}

    old_sha = _git_head_sha(target)
    if _git_is_dirty(target):
        return {
            "status": "dirty_skipped",
            "path": str(target),
            "branch": _git_branch(target),
            "old_sha": old_sha,
            "new_sha": old_sha,
            "updated": False,
        }

    if not pull:
        return {
            "status": "ok",
            "path": str(target),
            "branch": _git_branch(target),
            "old_sha": old_sha,
            "new_sha": old_sha,
            "updated": False,
        }

    fetch_proc = _run_git(["fetch", "origin", branch], cwd=target)
    if fetch_proc.returncode != 0:
        raise RuntimeError(f"git fetch failed in {target}: {fetch_proc.stderr.strip()}")

    pull_proc = _run_git(["pull", "--ff-only", "origin", branch], cwd=target)
    if pull_proc.returncode != 0:
        raise RuntimeError(f"git pull --ff-only failed in {target}: {pull_proc.stderr.strip()}")

    new_sha = _git_head_sha(target)
    updated = new_sha != old_sha
    return {
        "status": "updated" if updated else "up_to_date",
        "path": str(target),
        "branch": _git_branch(target),
        "old_sha": old_sha,
        "new_sha": new_sha,
        "updated": updated,
    }


def check_repo_status(target_dir: Path, branch: str, *, fetch: bool = False) -> dict:
    """Inspect local git repository status and optional behind count relative to origin/<branch>."""
    target = target_dir.resolve()
    if not (target / ".git").exists():
        return {"exists": False, "path": str(target), "branch": branch, "sha": "", "dirty": False, "behind": None}

    sha = _git_head_sha(target)
    cur_branch = _git_branch(target)
    dirty = _git_is_dirty(target)
    behind: int | None = None
    if fetch:
        fp = _run_git(["fetch", "origin", branch], cwd=target)
        if fp.returncode == 0:
            rev = _run_git(["rev-list", "--count", f"HEAD..origin/{branch}"], cwd=target)
            if rev.returncode == 0 and rev.stdout.strip().isdigit():
                behind = int(rev.stdout.strip())
    return {"exists": True, "path": str(target), "branch": cur_branch, "sha": sha, "dirty": dirty, "behind": behind}


def _dir_contains_skills(candidate: Path) -> bool:
    if not candidate.is_dir():
        return False
    for entry in candidate.iterdir():
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if (entry / "SKILL.md").is_file():
            return True
        if entry.name in CC1C_SKILL_GROUPS:
            for sub in entry.iterdir():
                if sub.is_dir() and (sub / "SKILL.md").is_file():
                    return True
    return False


def resolve_cc1c_skills_source_dir(repo_or_skills_dir: Path, configured_subdir: str = "") -> Path:
    """Locate cc-1c-skills source folder supporting both .claude/skills and .agents/skills layouts."""
    base = repo_or_skills_dir.resolve()
    candidates: list[Path] = []
    if configured_subdir.strip():
        candidates.append(base / configured_subdir.strip())
    candidates.extend([base / ".claude" / "skills", base / ".agents" / "skills", base])
    for cand in candidates:
        if _dir_contains_skills(cand):
            return cand
    for cand in candidates:
        if cand.is_dir():
            return cand
    return base


def _discover_source_skills(source_dir: Path) -> list[tuple[str, str, Path]]:
    """Return sorted list of (skill_name, group, src_dir) from flat or grouped skills layout."""
    resolved_src = resolve_cc1c_skills_source_dir(source_dir)
    if not resolved_src.is_dir():
        raise FileNotFoundError(f"External skills directory not found: {resolved_src}")

    found: list[tuple[str, str, Path]] = []
    for entry in sorted(resolved_src.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if (entry / "SKILL.md").is_file():
            found.append((entry.name, classify_cc1c_skill(entry.name), entry))
            continue
        if entry.name in CC1C_SKILL_GROUPS:
            for sub in sorted(entry.iterdir(), key=lambda p: p.name.lower()):
                if sub.is_dir() and not sub.name.startswith(".") and (sub / "SKILL.md").is_file():
                    found.append((sub.name, entry.name, sub))
    return found


def _ensure_ps_bypass(ps_exe: str, raw_flags: str, script_path: str) -> str:
    cleaned = re.sub(r"(^|\s)-NoProfile(?=\s|$)", " ", raw_flags or "", flags=re.IGNORECASE)
    cleaned = re.sub(r"(^|\s)-(?:ExecutionPolicy|EP)\s+\S+", " ", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    extra_part = f" {cleaned}" if cleaned else ""
    return f'{ps_exe} -NoProfile -ExecutionPolicy Bypass{extra_part} -File "{_to_posix(script_path)}"'


def _inject_guard_block(text: str, marker: str, block: str) -> str:
    if marker in text:
        return text
    m = _FRONTMATTER_PREFIX_RE.match(text)
    if m:
        rest = re.sub(r"^\r?\n", "", text[m.end():], count=1)
        return f"{m.group(1)}\n{block}\n{rest}"
    return f"{block}\n{text}"


def _normalize_skill_markdown(
    text: str,
    *,
    skill_name: str,
    dst_dir: Path,
    normalize_ps_bypass: bool,
    absolute_script_paths: bool,
    group: str = "",
    is_entry_skill_md: bool = True,
    inject_guards: bool = True,
    grouped_layout: bool = False,
    skill_group_map: dict[str, str] | None = None,
) -> str:
    eff_group = group or classify_cc1c_skill(skill_name, skill_group_map)
    out = str(text or "").lstrip("\ufeff")

    if absolute_script_paths:
        target_skill_posix = _to_posix(dst_dir.resolve())
        target_root_posix = _to_posix(dst_dir.resolve().parent.parent if grouped_layout else dst_dir.resolve().parent)
    else:
        target_root_posix = ".agents/skills"
        target_skill_posix = (
            f".agents/skills/{eff_group}/{skill_name}" if grouped_layout else f".agents/skills/{skill_name}"
        )

    def _ref_path(ref_skill: str, rest: str) -> str:
        if grouped_layout:
            ref_group = classify_cc1c_skill(ref_skill, skill_group_map)
            return f"{target_root_posix}/{ref_group}/{ref_skill}{rest}"
        return f"{target_root_posix}/{ref_skill}{rest}"

    # 1. Cross-skill references MUST run before replacing bare ${CLAUDE_SKILL_DIR}.
    out = _CROSS_CLAUDE_DIR_RE.sub(
        lambda m: _ref_path(m.group(1), m.group(2) or ""),
        out,
    )
    out = _DOT_CLAUDE_SKILLS_RE.sub(
        lambda m: f"{m.group(1)}{_ref_path(m.group(2), m.group(3) or '')}",
        out,
    )

    # 2. Replace remaining ${CLAUDE_SKILL_DIR} with exact target skill path.
    out = out.replace("${CLAUDE_SKILL_DIR}", target_skill_posix)

    # 3. Normalize all PowerShell -File <script.ps1> invocations with Bypass and quoted POSIX path.
    if normalize_ps_bypass:
        out = _PS_FILE_INVOCATION_RE.sub(
            lambda m: _ensure_ps_bypass(m.group(1), m.group(2), m.group(3) or m.group(4) or m.group(5) or ""),
            out,
        )

    # 4. Inject clean-room safety guards on entry SKILL.md.
    if inject_guards and is_entry_skill_md:
        if eff_group == "db-ops":
            out = _inject_guard_block(out, CC1C_DB_OPS_GUARD_MARKER, CC1C_DB_OPS_GUARD_BLOCK)
        if skill_name in CC1C_BSL_GUARD_SKILLS:
            out = _inject_guard_block(out, CC1C_BSL_GUARD_MARKER, CC1C_BSL_GUARD_BLOCK)

    return out


def _copy_and_normalize_skill_dir(
    src_dir: Path,
    dst_dir: Path,
    *,
    skill_name: str,
    group: str,
    normalize_ps_bypass: bool,
    absolute_script_paths: bool,
    dedup_py: bool,
    inject_guards: bool,
    grouped_layout: bool,
    skill_group_map: dict[str, str],
) -> None:
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)

    for cur_root, dirs, filenames in os.walk(src_dir):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_COPY_NAMES)
        cur_src = Path(cur_root)
        rel_dir = cur_src.relative_to(src_dir)
        cur_dst = dst_dir / rel_dir
        cur_dst.mkdir(parents=True, exist_ok=True)

        ps_stems = {
            Path(fn).stem.lower()
            for fn in filenames
            if Path(fn).suffix.lower() == ".ps1"
        }

        for fn in sorted(filenames):
            if fn in _SKIP_COPY_NAMES or fn.endswith(".pyc"):
                continue
            src_file = cur_src / fn
            if dedup_py and src_file.suffix.lower() == ".py" and src_file.stem.lower() in ps_stems:
                continue
            dst_file = cur_dst / fn
            if src_file.suffix.lower() == ".md":
                orig = src_file.read_text(encoding="utf-8-sig")
                is_entry = rel_dir == Path(".") and fn.lower() == "skill.md"
                norm = _normalize_skill_markdown(
                    orig,
                    skill_name=skill_name,
                    dst_dir=dst_dir,
                    normalize_ps_bypass=normalize_ps_bypass,
                    absolute_script_paths=absolute_script_paths,
                    group=group,
                    is_entry_skill_md=is_entry,
                    inject_guards=inject_guards,
                    grouped_layout=grouped_layout,
                    skill_group_map=skill_group_map,
                )
                dst_file.write_text(norm, encoding="utf-8")
            else:
                shutil.copy2(src_file, dst_file)


def sync_external_skills(
    skills_src_dir: Path,
    project_skills_dir: Path,
    manifest_path: Path,
    *,
    source_key: str = "cc_1c_skills",
    normalize_ps_bypass: bool = True,
    absolute_script_paths: bool = False,
    groups: list[str] | set[str] | tuple[str, ...] | None = None,
    dedup_py: bool | None = None,
    inject_guards: bool = True,
) -> dict:
    """Copy external skills into target skills dir, filter by groups, normalize Markdown, and prune removed ones."""
    src = resolve_cc1c_skills_source_dir(skills_src_dir)
    if not src.is_dir():
        raise FileNotFoundError(f"External skills directory not found: {src}")

    effective_dedup_py = (os.name == "nt") if dedup_py is None else bool(dedup_py)
    allowed_groups: set[str] | None = None
    if groups is not None:
        allowed_groups = {str(g).strip() for g in groups if str(g).strip()}

    project_skills_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict = {}
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                manifest = loaded
        except (OSError, ValueError):
            manifest = {}

    managed = dict(manifest.get("managedSkills") or {})
    prev_names = set(managed.get(source_key) or [])

    discovered = _discover_source_skills(src)
    skill_group_map = {name: grp for name, grp, _ in discovered}

    selected = [
        (name, grp, sdir)
        for name, grp, sdir in discovered
        if allowed_groups is None or grp in allowed_groups
    ]
    current_names = {name for name, _, _ in selected}

    removed: list[str] = []
    for stale in sorted(prev_names - current_names):
        stale_dir = project_skills_dir / stale
        if stale_dir.is_dir():
            shutil.rmtree(stale_dir)
            removed.append(stale)

    synced: list[str] = []
    counts_by_group: dict[str, int] = {g: 0 for g in CC1C_SKILL_GROUPS}
    for skill_name, grp, skill_dir in selected:
        dst_dir = project_skills_dir / skill_name
        _copy_and_normalize_skill_dir(
            skill_dir,
            dst_dir,
            skill_name=skill_name,
            group=grp,
            normalize_ps_bypass=normalize_ps_bypass,
            absolute_script_paths=absolute_script_paths,
            dedup_py=effective_dedup_py,
            inject_guards=inject_guards,
            grouped_layout=False,
            skill_group_map=skill_group_map,
        )
        synced.append(skill_name)
        counts_by_group[grp] = counts_by_group.get(grp, 0) + 1

    managed[source_key] = sorted(current_names)
    manifest["managedSkills"] = managed
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return {
        "source": source_key,
        "synced": synced,
        "removed": removed,
        "countsByGroup": counts_by_group,
    }


def inspect_cc1c_skills_dir(target_dir: Path) -> dict:
    """Inspect an installed cc-1c-skills directory (flat or grouped) and detect unreplaced tokens."""
    resolved_target = target_dir.resolve()
    counts_by_group: dict[str, int] = {g: 0 for g in CC1C_SKILL_GROUPS}
    skills_by_group: dict[str, list[str]] = {g: [] for g in CC1C_SKILL_GROUPS}

    if not resolved_target.is_dir():
        return {
            "installed": False,
            "targetDir": str(resolved_target),
            "totalSkills": 0,
            "countsByGroup": counts_by_group,
            "skillsByGroup": skills_by_group,
            "unreplacedTokenFound": False,
            "needsRenormalize": True,
        }

    total_skills = 0
    unreplaced_token_found = False

    def _visit_skill(name: str, grp: str, skill_md: Path) -> None:
        nonlocal total_skills, unreplaced_token_found
        skills_by_group.setdefault(grp, []).append(name)
        counts_by_group[grp] = counts_by_group.get(grp, 0) + 1
        total_skills += 1
        if not unreplaced_token_found:
            try:
                content = skill_md.read_text(encoding="utf-8-sig", errors="replace")
                if "${CLAUDE_SKILL_DIR}" in content:
                    unreplaced_token_found = True
            except OSError:
                pass

    for entry in sorted(resolved_target.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if (entry / "SKILL.md").is_file():
            _visit_skill(entry.name, classify_cc1c_skill(entry.name), entry / "SKILL.md")
        elif entry.name in CC1C_SKILL_GROUPS:
            for sub in sorted(entry.iterdir(), key=lambda p: p.name.lower()):
                if sub.is_dir() and not sub.name.startswith(".") and (sub / "SKILL.md").is_file():
                    _visit_skill(sub.name, entry.name, sub / "SKILL.md")

    installed = total_skills > 0
    return {
        "installed": installed,
        "targetDir": str(resolved_target),
        "totalSkills": total_skills,
        "countsByGroup": counts_by_group,
        "skillsByGroup": skills_by_group,
        "unreplacedTokenFound": unreplaced_token_found,
        "needsRenormalize": (not installed) or unreplaced_token_found,
    }


def _resolve_repo_dirs(deps: dict, repos_dir: Path, onec_lite_dir: str = "", cc_skills_dir: str = "") -> tuple[Path, Path]:
    lite_cfg = deps["dependencies"]["onec_lite"]
    cc_cfg = deps["dependencies"]["cc_1c_skills"]
    lite_path = Path(onec_lite_dir).resolve() if onec_lite_dir else (repos_dir / lite_cfg["installSubdir"]).resolve()
    cc_path = Path(cc_skills_dir).resolve() if cc_skills_dir else (repos_dir / cc_cfg["installSubdir"]).resolve()
    return lite_path, cc_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync/check open-1c-ai-kit external repositories")
    parser.add_argument("command", choices=("sync", "status", "sync-skills"))
    parser.add_argument("--repos-dir", default=str(Path.home() / ".onec-ai" / "repos"))
    parser.add_argument("--onec-lite-dir", default="")
    parser.add_argument("--cc-skills-dir", default="")
    parser.add_argument("--project-root", default=".")
    parser.add_argument("--groups", default="")
    parser.add_argument("--no-dedup-py", action="store_true")
    parser.add_argument("--check-updates", action="store_true")
    parser.add_argument("--no-pull", action="store_true")
    args = parser.parse_args(argv)

    deps = load_deps(KIT_ROOT)
    repos_dir = Path(args.repos_dir).resolve()
    lite_dir, cc_dir = _resolve_repo_dirs(deps, repos_dir, args.onec_lite_dir, args.cc_skills_dir)

    if args.command == "sync":
        lite_cfg = deps["dependencies"]["onec_lite"]
        cc_cfg = deps["dependencies"]["cc_1c_skills"]
        res = {
            "onec_lite": sync_git_repo(lite_cfg["repo"], lite_cfg["branch"], lite_dir, pull=not args.no_pull),
            "cc_1c_skills": sync_git_repo(cc_cfg["repo"], cc_cfg["branch"], cc_dir, pull=not args.no_pull),
        }
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == "status":
        kit_cfg = deps["kit"]
        lite_cfg = deps["dependencies"]["onec_lite"]
        cc_cfg = deps["dependencies"]["cc_1c_skills"]
        res = {
            "open_1c_ai_kit": check_repo_status(KIT_ROOT, kit_cfg["branch"], fetch=args.check_updates),
            "onec_lite": check_repo_status(lite_dir, lite_cfg["branch"], fetch=args.check_updates),
            "cc_1c_skills": check_repo_status(cc_dir, cc_cfg["branch"], fetch=args.check_updates),
        }
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    proj = Path(args.project_root).resolve()
    skills_sub = deps["dependencies"]["cc_1c_skills"].get("skillsSubdir", "")
    src_skills = resolve_cc1c_skills_source_dir(cc_dir, skills_sub)
    groups_list = [g.strip() for g in args.groups.split(",") if g.strip()] if args.groups.strip() else None
    res = sync_external_skills(
        src_skills,
        proj / ".agents" / "skills",
        proj / ".onec-ai-kit.json",
        groups=groups_list,
        dedup_py=False if args.no_dedup_py else None,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
