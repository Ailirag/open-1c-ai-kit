#!/usr/bin/env python3
"""Render and merge open-1c-ai-kit configs for DSH, Codex, and Antigravity."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

KIT_DIR = Path(__file__).resolve().parents[1] / "kit"
DSH_ADAPTER_DIR = Path(__file__).resolve().parent / "dsh"

AGENTS_BEGIN = "<!-- OPEN-1C-AI-KIT-BEGIN -->"
AGENTS_END = "<!-- OPEN-1C-AI-KIT-END -->"
ROLES_BEGIN = "<!-- open-1c-ai-kit:roles:start -->"
ROLES_END = "<!-- open-1c-ai-kit:roles:end -->"
TOML_BEGIN = "# OPEN-1C-AI-KIT-BEGIN"
TOML_END = "# OPEN-1C-AI-KIT-END"
YAML_BEGIN = "# OPEN-1C-AI-KIT-BEGIN"
YAML_END = "# OPEN-1C-AI-KIT-END"

RULE_DESCRIPTIONS = {
    "README.md": "Индекс правил разработки 1С:Предприятие.",
    "mcp-routing.md": "Маршрутизация инструментов 1С: onec_lite, cc-1c-skills, onec_bsl, onec_stand, rg.",
    "bsl-style.md": "Стиль кода BSL, области модулей, директивы компиляции и обработка исключений.",
    "queries.md": "Правила написания запросов 1С, временных таблиц, индексов и виртуальных таблиц.",
    "transactions-and-locks.md": "Транзакции 1С, управляемые блокировки, обработка исключений и проведение.",
    "managed-forms.md": "Управляемые формы 1С, разделение клиент/сервер, программное построение элементов.",
    "extensions-cfe.md": "Разработка расширений 1С (CFE), перехваты &Перед/&После/&Вместо и конфликты.",
    "metadata-xml.md": "Работа с XML-выгрузкой Конфигуратора и EDT, кодировки и cc-1c-skills.",
    "access-rights-rls.md": "Права доступа 1С, привилегированный режим и RLS в запросах.",
    "testing.md": "Уровни тестирования 1С, YAxUnit, onec_stand rollback и проверка записи.",
}


def _atomic_write(path: Path, content: str, *, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    try:
        tmp.write_text(content, encoding=encoding)
        tmp.replace(path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _merge_marked_block(existing: str, block_body: str, begin_marker: str, end_marker: str) -> str:
    wrapped = f"{begin_marker}\n{block_body.rstrip()}\n{end_marker}\n"
    pattern = re.compile(
        re.escape(begin_marker) + r"[\s\S]*?" + re.escape(end_marker) + r"\r?\n?",
        re.MULTILINE,
    )
    if pattern.search(existing):
        return pattern.sub(lambda _: wrapped, existing, count=1)
    if existing.strip():
        sep = "\n\n" if not existing.endswith("\n\n") else ""
        return existing.rstrip() + sep + wrapped
    return wrapped


_FRONTMATTER_RE = re.compile(r"^---\s*\r?\n[\s\S]*?\r?\n---\s*(?:\r?\n)?")
_ALL_CC1C_GROUPS = ("inspect", "author", "db-ops", "web-ops")
_VALID_ONEC_LITE_PROFILES = {"full", "lean", "review"}


def _strip_yaml_frontmatter(text: str) -> str:
    return _FRONTMATTER_RE.sub("", text.lstrip("\ufeff"), count=1).lstrip()


def load_roles_catalog(kit_dir: Path = KIT_DIR) -> dict:
    roles_file = kit_dir / "roles.json"
    if not roles_file.is_file():
        return {}
    return json.loads(roles_file.read_text(encoding="utf-8-sig")).get("roles", {})


def resolve_roles_selection(roles_arg: str, kit_dir: Path = KIT_DIR) -> dict:
    """Resolve --roles ('all' or comma-separated role ids) into skill/rule/cc1cSkills sets."""
    catalog = load_roles_catalog(kit_dir)
    raw = [r.strip().lower() for r in (roles_arg or "all").split(",") if r.strip()]
    if not raw or "all" in raw or not catalog:
        all_skills = sorted(d.name for d in (kit_dir / "skills").iterdir() if d.is_dir() and (d / "SKILL.md").is_file())
        return {
            "roles": sorted(catalog.keys()) if catalog else ["all"],
            "skills": set(all_skills),
            "rules": None,  # None = all rules
            "cc1cSkills": True,
            "cc_1c_skill_groups": None,  # None = all groups
        }
    unknown = set(raw) - set(catalog.keys())
    if unknown:
        raise ValueError(f"Unknown roles: {sorted(unknown)}. Available: {sorted(catalog.keys())}")
    skills: set[str] = set()
    rules: set[str] | None = set()
    cc1c = False
    cc1c_groups: set[str] = set()
    for role_id in raw:
        spec = catalog[role_id]
        skills.update(spec.get("skills") or [])
        role_cc1c = bool(spec.get("cc1cSkills"))
        cc1c = cc1c or role_cc1c
        raw_groups = spec.get("cc_1c_skill_groups")
        if raw_groups is None:
            raw_groups = spec.get("cc1cSkillGroups")
        if isinstance(raw_groups, list):
            cc1c_groups.update(str(g).strip() for g in raw_groups if str(g).strip())
        elif role_cc1c:
            cc1c_groups.update(_ALL_CC1C_GROUPS)
        r_spec = spec.get("rules")
        if r_spec == "all":
            rules = None
        elif rules is not None and isinstance(r_spec, list):
            rules.update(r_spec)
    return {
        "roles": raw,
        "skills": skills,
        "rules": rules,
        "cc1cSkills": cc1c,
        "cc_1c_skill_groups": sorted(cc1c_groups),
    }


def resolve_command_exe(cmd: str) -> str:
    """Resolve full executable path (checking PATH and ~/.local/bin) for GUI clients like DSH."""
    if not cmd:
        return cmd
    p = Path(cmd)
    if p.is_absolute() and p.is_file():
        return str(p)
    found = shutil.which(cmd)
    if found:
        return str(Path(found).resolve())
    local_bin = Path.home() / ".local" / "bin"
    for suffix in (".exe", ".cmd", ""):
        cand = local_bin / f"{cmd}{suffix}"
        if cand.is_file():
            return str(cand.resolve())
    return cmd


def detect_1c_config_root(project_root: Path) -> Path | None:
    """Auto-detect 1C Configuration.xml or EDT Configuration.mdo inside project_root."""
    for cand in (
        project_root,
        project_root / "src",
        project_root / "cf",
        project_root / "configuration",
    ):
        if (cand / "Configuration.xml").is_file() or (cand / "src" / "Configuration" / "Configuration.mdo").is_file():
            return cand.resolve()
    return None


def _remove_marked_block(existing: str, begin_marker: str, end_marker: str) -> str:
    pattern = re.compile(
        r"\r?\n*" + re.escape(begin_marker) + r"[\s\S]*?" + re.escape(end_marker) + r"\r?\n?",
        re.MULTILINE,
    )
    cleaned = pattern.sub("\n", existing)
    return cleaned.rstrip() + "\n" if cleaned.strip() else ""


def render_roles_markdown_block(
    selected_roles: list[str] | tuple[str, ...] | set[str],
    kit_dir: Path = KIT_DIR,
) -> str:
    """Render managed Markdown section with role systemPrompts and tool matrices from kit/roles.json."""
    catalog = load_roles_catalog(kit_dir)
    if not catalog or not selected_roles:
        return ""

    wanted: list[str] = []
    seen: set[str] = set()
    for raw in selected_roles:
        rid = str(raw or "").strip().lower()
        if rid and rid in catalog and rid not in seen:
            seen.add(rid)
            wanted.append(rid)
    if not wanted:
        return ""

    wanted.sort(key=lambda rid: (int(catalog[rid].get("order", 100) or 100), rid))

    lines: list[str] = [
        "## Активные роли 1С и матрица инструментов",
        "",
        "Ниже перечислены выбранные роли проекта, их ролевые инструкции и рекомендуемые инструменты.",
        "",
    ]
    for rid in wanted:
        spec = catalog[rid]
        title = str(spec.get("title") or rid).strip()
        preset_id = str(spec.get("presetId") or "").strip()
        desc = str(spec.get("description") or "").strip()
        mcp_list = [str(m).strip() for m in (spec.get("mcp") or []) if str(m).strip()]
        tools_list = [str(t).strip() for t in (spec.get("tools") or []) if str(t).strip()]
        cc_groups = [str(g).strip() for g in (spec.get("cc_1c_skill_groups") or []) if str(g).strip()]
        sys_prompt = str(spec.get("systemPrompt") or "").strip()

        heading = f"### {title} (`{rid}`)"
        if preset_id:
            heading += f" — preset `{preset_id}`"
        lines.append(heading)
        if desc:
            lines.append(f"_{desc}_")
        lines.append("")
        if mcp_list:
            lines.append("- **MCP-серверы:** " + ", ".join(f"`{m}`" for m in mcp_list))
        if tools_list:
            lines.append("- **Матрица инструментов:** " + ", ".join(f"`{t}`" for t in tools_list))
        if cc_groups:
            lines.append("- **Группы `cc-1c-skills`:** " + ", ".join(f"`{g}`" for g in cc_groups))
        if sys_prompt:
            lines.append("")
            lines.append(sys_prompt)
        lines.append("")

    return "\n".join(lines).rstrip()


def install_project_kit(
    project_root: Path,
    *,
    update_only: bool = False,
    selected_skills: set[str] | None = None,
    selected_rules: set[str] | None = None,
    selected_roles: list[str] | tuple[str, ...] | set[str] | None = None,
    kit_dir: Path = KIT_DIR,
) -> dict:
    """Install/update AGENTS.md (with optional managed roles block), rules/, and .agents/skills/."""
    agents_src = (kit_dir / "AGENTS.md").read_text(encoding="utf-8")
    agents_dst = project_root / "AGENTS.md"
    existing_agents = agents_dst.read_text(encoding="utf-8-sig") if agents_dst.is_file() else ""
    merged_agents = _merge_marked_block(existing_agents, agents_src, AGENTS_BEGIN, AGENTS_END)

    roles_block_rendered = False
    if selected_roles is not None:
        roles_md = render_roles_markdown_block(selected_roles, kit_dir=kit_dir)
        if roles_md:
            merged_agents = _merge_marked_block(merged_agents, roles_md, ROLES_BEGIN, ROLES_END)
            roles_block_rendered = True
        else:
            merged_agents = _remove_marked_block(merged_agents, ROLES_BEGIN, ROLES_END)

    _atomic_write(agents_dst, merged_agents, encoding="utf-8")

    rules_src = kit_dir / "rules"
    rules_dst = project_root / "rules"
    copied_rules: list[str] = []
    for src_file in sorted(rules_src.rglob("*")):
        if not src_file.is_file():
            continue
        rel = src_file.relative_to(rules_src)
        if rel.parts[0] == "project":
            dst_file = rules_dst / rel
            if dst_file.exists():
                continue
        elif selected_rules is not None and rel.name not in selected_rules:
            continue
        dst_file = rules_dst / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)
        copied_rules.append(rel.as_posix())

    skills_src = kit_dir / "skills"
    skills_dst = project_root / ".agents" / "skills"
    copied_skills: list[str] = []
    for skill_dir in sorted(skills_src.iterdir()):
        if not skill_dir.is_dir():
            continue
        is_shared_refs = skill_dir.name == "_references"
        if selected_skills is not None:
            if is_shared_refs:
                if not selected_skills:
                    continue
            elif skill_dir.name not in selected_skills:
                continue
        for src_file in sorted(skill_dir.rglob("*")):
            if not src_file.is_file():
                continue
            rel = src_file.relative_to(skills_src)
            dst_file = skills_dst / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
            copied_skills.append(rel.as_posix())

    return {
        "agents": str(agents_dst),
        "rules": copied_rules,
        "skills": copied_skills,
        "roles_block": roles_block_rendered,
        "update_only": update_only,
    }


_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SENSITIVE_QUERY_KEYS = {"token", "access_token", "auth", "apikey", "api_key", "secret", "password", "pwd"}


def _validate_env_var_name(name: str) -> str:
    cleaned = name.strip()
    if cleaned and not _ENV_VAR_RE.match(cleaned):
        raise ValueError(
            f"Invalid environment variable name '{name}': must match ^[A-Za-z_][A-Za-z0-9_]*$ (never pass raw secret tokens)."
        )
    return cleaned


def _validate_clean_url(url: str, label: str) -> str:
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{label} must be a valid http:// or https:// URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not contain embedded user:password credentials")
    for k, _ in parse_qsl(parsed.query, keep_blank_values=True):
        if k.lower() in _SENSITIVE_QUERY_KEYS:
            raise ValueError(f"{label} must not contain sensitive query parameter '{k}'")
    return cleaned


def _build_mcp_specs(
    *,
    onec_lite_cmd: str,
    onec_bsl_cmd: str,
    onec_stand_cmd: str,
    bsl_exe: str = "",
    bsl_heap_mb: int = 0,
    bsl_engine: str = "",
    onec_ai_home: str = "",
    stand_url: str = "",
    stand_role: str = "dev",
    stand_user: str = "",
    stand_registry: str = "",
    onec_lite_workspace: str = "",
    onec_lite_mode: str = "local_stdio",
    onec_lite_url: str = "",
    onec_lite_token_env: str = "",
    onec_lite_profile: str = "full",
) -> dict[str, dict]:
    specs: dict[str, dict] = {}

    mode = (onec_lite_mode or "local_stdio").strip().lower()
    if mode not in {"local_stdio", "shared_http"}:
        raise ValueError(f"Unsupported onec_lite_mode '{onec_lite_mode}': expected local_stdio or shared_http")

    profile = (onec_lite_profile or "full").strip().lower()
    if profile not in _VALID_ONEC_LITE_PROFILES:
        raise ValueError(
            f"Unsupported onec_lite_profile '{onec_lite_profile}': expected one of {sorted(_VALID_ONEC_LITE_PROFILES)}"
        )

    if mode == "shared_http":
        url = _validate_clean_url(onec_lite_url, "onec_lite_url")
        token_env = _validate_env_var_name(onec_lite_token_env)
        specs["onec_lite"] = {
            "transport": "streamable-http",
            "url": url,
            "workspace": onec_lite_workspace,
            "token_env": token_env,
        }
    else:
        lite_env: dict[str, str] = {"ONEC_LITE_PROFILE": profile}
        if onec_lite_workspace:
            lite_env["ONEC_LITE_WORKSPACE"] = onec_lite_workspace
        specs["onec_lite"] = {
            "transport": "stdio",
            "command": resolve_command_exe(onec_lite_cmd),
            "args": [],
            "env": lite_env,
        }

    bsl_env: dict[str, str] = {}
    if bsl_engine and bsl_engine.strip().lower() in {"auto", "bsl-analyzer", "bsl-ls"}:
        bsl_env["ONEC_BSL_ENGINE"] = bsl_engine.strip().lower()
    if bsl_exe:
        bsl_env["ONEC_BSL_EXE"] = bsl_exe
    if bsl_heap_mb and int(bsl_heap_mb) > 0:
        bsl_env["ONEC_BSL_HEAP_MB"] = str(int(bsl_heap_mb))
    if onec_ai_home:
        bsl_env["ONEC_AI_HOME"] = onec_ai_home
    specs["onec_bsl"] = {
        "transport": "stdio",
        "command": resolve_command_exe(onec_bsl_cmd),
        "args": [],
        "env": bsl_env,
    }

    has_stands_file = False
    if stand_registry:
        reg_path = Path(stand_registry)
        if reg_path.is_file():
            try:
                reg_data = json.loads(reg_path.read_text(encoding="utf-8-sig"))
                has_stands_file = bool((reg_data or {}).get("stands"))
            except (OSError, ValueError):
                has_stands_file = False

    if stand_url or has_stands_file:
        stand_env: dict[str, str] = {
            "ONEC_STAND_ROLE": stand_role or "dev",
            "ONEC_STAND_ALLOW_WRITE": "false",
        }
        if stand_url:
            stand_env["ONEC_STAND_URL"] = _validate_clean_url(stand_url, "stand_url")
        if stand_user:
            stand_env["ONEC_STAND_USER"] = stand_user
        if has_stands_file:
            stand_env["ONEC_STANDS_FILE"] = str(Path(stand_registry).resolve())
        specs["onec_stand"] = {
            "transport": "stdio",
            "command": resolve_command_exe(onec_stand_cmd),
            "args": [],
            "env": stand_env,
        }
    return specs


def _toml_str(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def render_codex_toml(config_path: Path, specs: dict[str, dict]) -> dict:
    """Merge [mcp_servers.onec_*] into Codex config.toml inside marked block and validate via tomllib."""
    lines: list[str] = []
    for name, spec in specs.items():
        lines.append(f"[mcp_servers.{name}]")
        if spec.get("transport") == "streamable-http":
            lines.append(f"url = {_toml_str(spec['url'])}")
            lines.append("startup_timeout_sec = 30")
            if spec.get("token_env"):
                lines.append(f"bearer_token_env_var = {_toml_str(spec['token_env'])}")
            if spec.get("workspace"):
                lines.append("")
                lines.append(f"[mcp_servers.{name}.http_headers]")
                lines.append(f"X-Workspace = {_toml_str(spec['workspace'])}")
        else:
            lines.append(f"command = {_toml_str(spec['command'])}")
            args_rendered = ", ".join(_toml_str(a) for a in spec.get("args", []))
            lines.append(f"args = [{args_rendered}]")
            lines.append("startup_timeout_sec = 30")
            if spec.get("env"):
                lines.append("")
                lines.append(f"[mcp_servers.{name}.env]")
                for k, v in spec["env"].items():
                    lines.append(f"{k} = {_toml_str(v)}")
        lines.append("")

    block = "\n".join(lines).rstrip()
    existing = config_path.read_text(encoding="utf-8-sig") if config_path.is_file() else ""
    merged = _merge_marked_block(existing, block, TOML_BEGIN, TOML_END)
    tomllib.loads(merged)
    _atomic_write(config_path, merged, encoding="utf-8")
    return {"client": "codex", "config": str(config_path), "servers": list(specs)}


def render_antigravity(
    config_path: Path,
    project_root: Path,
    specs: dict[str, dict],
    *,
    selected_rules: set[str] | None = None,
) -> dict:
    """Merge mcpServers into Antigravity mcp_config.json and emit .agents/rules/1c-*.md."""
    data: dict = {}
    if config_path.is_file():
        data = json.loads(config_path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object in {config_path}")
    mcp_servers = data.setdefault("mcpServers", {})
    if not isinstance(mcp_servers, dict):
        raise ValueError(f"Expected mcpServers object in {config_path}")

    for name, spec in specs.items():
        if spec.get("transport") == "streamable-http":
            entry: dict = {"url": spec["url"]}
            headers: dict[str, str] = {}
            if spec.get("workspace"):
                headers["X-Workspace"] = spec["workspace"]
            if spec.get("token_env"):
                headers["Authorization"] = f"Bearer ${{{spec['token_env']}}}"
            if headers:
                entry["headers"] = headers
        else:
            entry = {"command": spec["command"], "args": spec.get("args", [])}
            if spec.get("env"):
                entry["env"] = spec["env"]
        mcp_servers[name] = entry

    _atomic_write(config_path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    agy_rules_dir = project_root / ".agents" / "rules"
    agy_rules_dir.mkdir(parents=True, exist_ok=True)
    emitted_rules: list[str] = []
    for src_file in sorted((KIT_DIR / "rules").glob("*.md")):
        if selected_rules is not None and src_file.name not in selected_rules:
            continue
        desc = RULE_DESCRIPTIONS.get(src_file.name, f"Правила 1С: {src_file.stem}")
        body = _strip_yaml_frontmatter(src_file.read_text(encoding="utf-8-sig"))
        rendered = f"---\ntrigger: model_decision\ndescription: {json.dumps(desc, ensure_ascii=False)}\n---\n\n{body}"
        dst_name = "1c-" + src_file.name.lower()
        _atomic_write(agy_rules_dir / dst_name, rendered, encoding="utf-8")
        emitted_rules.append(dst_name)

    return {
        "client": "antigravity",
        "config": str(config_path),
        "servers": list(specs),
        "rules": emitted_rules,
    }


def _yaml_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _build_dsh_insert_block(specs: dict[str, dict]) -> str:
    entries: list[str] = ["- insert:"]
    for name, spec in specs.items():
        entries.append(f"    - id: mcp-{name.replace('_', '-')}")
        entries.append("      name: '@deepseek-ai/dsh-mcp-client'")
        entries.append("      config:")
        entries.append(f"        serverName: {name}")
        if spec.get("transport") == "streamable-http":
            entries.append("        transport: streamable-http")
            entries.append(f"        url: {_yaml_quote(spec['url'])}")
            if spec.get("workspace") or spec.get("token_env"):
                entries.append("        headers:")
                if spec.get("workspace"):
                    entries.append(f"          X-Workspace: {_yaml_quote(spec['workspace'])}")
                if spec.get("token_env"):
                    entries.append(
                        f"          Authorization: !!js '`Bearer ${{process.env.{spec['token_env']}}}`'"
                    )
            entries.append("        toolCallTimeoutMs: 120000")
            entries.append("        failOnStartupError: false")
        else:
            entries.append("        transport: stdio")
            entries.append(f"        command: {_yaml_quote(spec['command'])}")
            args = spec.get("args", [])
            if args:
                entries.append("        args:")
                for a in args:
                    entries.append(f"          - {_yaml_quote(a)}")
            else:
                entries.append("        args: []")
            if spec.get("env"):
                entries.append("        env:")
                for k, v in spec["env"].items():
                    entries.append(f"          {k}: {_yaml_quote(v)}")
            entries.append("        failOnStartupError: false")
        entries.append("")
    return "\n".join(entries).rstrip()


def render_dsh_bundle(bundle_dir: Path, specs: dict[str, dict]) -> dict:
    """Generate standalone DSH plugin bundle (package.json + cordis.patch.yml)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(DSH_ADAPTER_DIR / "package.json", bundle_dir / "package.json")
    rendered = "# Zero-Docker 1C MCP servers for DeepSeek Harness (generated by open-1c-ai-kit)\n" + _build_dsh_insert_block(specs) + "\n"
    _atomic_write(bundle_dir / "cordis.patch.yml", rendered, encoding="utf-8")
    return {"client": "dsh", "bundle_dir": str(bundle_dir), "servers": list(specs)}


def patch_dsh_cordis_file(cordis_patch_path: Path, specs: dict[str, dict]) -> dict:
    """Safely merge MCP entries directly into DSH profile cordis.patch.yml (creates .bak if modified)."""
    existing = cordis_patch_path.read_text(encoding="utf-8-sig") if cordis_patch_path.is_file() else ""
    block = _build_dsh_insert_block(specs)
    merged = _merge_marked_block(existing, block, YAML_BEGIN, YAML_END)
    changed = merged != existing
    backup_path = ""
    if changed and cordis_patch_path.is_file():
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        bak = cordis_patch_path.with_name(f"{cordis_patch_path.name}.bak-{ts}")
        shutil.copy2(cordis_patch_path, bak)
        backup_path = str(bak)
    if changed or not cordis_patch_path.is_file():
        _atomic_write(cordis_patch_path, merged, encoding="utf-8")
    return {
        "client": "dsh_patch",
        "cordis_patch": str(cordis_patch_path),
        "changed": changed,
        "backup": backup_path,
        "servers": list(specs),
    }


def _select_platform_help_entry(entries: list[dict], version_pin: str) -> dict | None:
    pin = str(version_pin or "").strip()
    if not pin:
        return None
    valid = [e for e in entries if isinstance(e, dict) and str(e.get("version") or "").strip()]
    for e in valid:
        if str(e["version"]).strip() == pin:
            return dict(e)
    prefix_matches = [e for e in valid if str(e["version"]).strip().startswith(pin)]
    if prefix_matches:
        prefix_matches.sort(key=lambda e: str(e["version"]).strip(), reverse=True)
        return dict(prefix_matches[0])
    return None


def init_onec_lite_state(
    state_path: Path,
    config_root: Path,
    *,
    workspace_name: str = "",
    fts_dir: str = "",
    ext_exclude_patterns: list[str] | None = None,
    bsp_roots: list[str] | None = None,
    repo: str = "",
    branch: str = "",
    update_on_start: str = "",
    platform_version: str = "",
) -> dict:
    """Register workspace & auto-detected .hbk in ~/.onec-lite/config.json preserving existing state."""
    root = config_root.resolve()
    ws_name = workspace_name.strip() or re.sub(r"[^\w.\-]", "_", root.name)[:64] or "default"

    saved: dict = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                saved = loaded
        except (OSError, ValueError):
            saved = {}

    workspaces = dict(saved.get("workspaces") or {})
    if not workspaces and str(saved.get("root") or "").strip():
        workspaces["default"] = {"root": str(saved["root"]).strip(), "ext_roots": list(saved.get("ext_roots") or [])}

    ext_roots: list[str] = []
    for cand_dir in (root.parent / "extensions", root.parent / "cfe", root / "extensions"):
        if cand_dir.is_dir():
            for sub in sorted(cand_dir.iterdir()):
                if sub.is_dir() and ((sub / "Configuration.xml").is_file() or (sub / "src").is_dir()):
                    ext_roots.append(str(sub))

    platform_help: list[dict] = list(saved.get("platform_help") or [])
    known_help_paths = {item.get("path") for item in platform_help if isinstance(item, dict)}
    for base_prog in (os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", "")):
        if not base_prog:
            continue
        v8_dir = Path(base_prog) / "1cv8"
        if not v8_dir.is_dir():
            continue
        for ver_dir in sorted(v8_dir.iterdir(), reverse=True):
            bin_dir = ver_dir / "bin"
            if bin_dir.is_dir() and any(bin_dir.glob("*.hbk")):
                bin_str = str(bin_dir)
                if bin_str not in known_help_paths:
                    platform_help.append({"version": ver_dir.name, "path": bin_str})
                    known_help_paths.add(bin_str)

    prev = workspaces.get(ws_name) or {}
    prev_help = [dict(x) for x in (prev.get("platform_help") or []) if isinstance(x, dict)]
    eff_platform_version = platform_version.strip() or str(prev.get("platform_version") or "").strip()

    if eff_platform_version:
        pinned_entry = _select_platform_help_entry(platform_help, eff_platform_version) or _select_platform_help_entry(
            prev_help, eff_platform_version
        )
        ws_platform_help = [pinned_entry] if pinned_entry else (prev_help or [dict(x) for x in platform_help])
    elif prev_help:
        ws_platform_help = prev_help
    else:
        ws_platform_help = [dict(x) for x in platform_help]

    ws_entry = {
        "root": str(root),
        "ext_roots": ext_roots or list(prev.get("ext_roots") or []),
        "bsp_roots": list(bsp_roots) if bsp_roots is not None else list(prev.get("bsp_roots") or []),
        "platform_help": ws_platform_help,
        "repo": repo if repo else str(prev.get("repo") or ""),
        "branch": branch if branch else str(prev.get("branch") or ""),
        "update_on_start": update_on_start if update_on_start else str(prev.get("update_on_start") or "off"),
    }
    if eff_platform_version:
        ws_entry["platform_version"] = eff_platform_version
    if ext_exclude_patterns is not None:
        ws_entry["ext_exclude_patterns"] = list(ext_exclude_patterns)
    elif prev.get("ext_exclude_patterns"):
        ws_entry["ext_exclude_patterns"] = list(prev["ext_exclude_patterns"])
    workspaces[ws_name] = ws_entry

    known_top = {"version", "workspaces", "active", "platform_help", "rg_path", "fts_dir"}
    extras = {k: v for k, v in saved.items() if k not in known_top}
    out = {
        **extras,
        "version": 2,
        "workspaces": workspaces,
        "active": ws_name,
        "platform_help": platform_help,
        "rg_path": str(saved.get("rg_path") or ""),
    }
    effective_fts_dir = fts_dir.strip() if fts_dir.strip() else str(saved.get("fts_dir") or "")
    if effective_fts_dir:
        out["fts_dir"] = effective_fts_dir
    _atomic_write(state_path, json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return {
        "state_file": str(state_path),
        "workspace": ws_name,
        "root": str(root),
        "ext_roots": ext_roots,
        "help_entries": len(platform_help),
        "workspace_help_entries": len(ws_platform_help),
    }


def _copy_kit_skills_to(skills_dst: Path, selected_skills: set[str] | None) -> list[str]:
    skills_src = KIT_DIR / "skills"
    copied: list[str] = []
    for skill_dir in sorted(skills_src.iterdir()):
        if not skill_dir.is_dir():
            continue
        is_shared_refs = skill_dir.name == "_references"
        if selected_skills is not None:
            if is_shared_refs:
                if not selected_skills:
                    continue
            elif skill_dir.name not in selected_skills:
                continue
        for src_file in sorted(skill_dir.rglob("*")):
            if not src_file.is_file():
                continue
            rel = src_file.relative_to(skills_src)
            dst_file = skills_dst / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
            copied.append(rel.as_posix())
    return copied


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render open-1c-ai-kit for DSH, Codex, Antigravity")
    parser.add_argument("--project-root", default=".")
    parser.add_argument("--clients", default="dsh,codex,antigravity")
    parser.add_argument("--roles", default="all")
    parser.add_argument("--force-cc-skills", action="store_true")
    parser.add_argument("--update-only", action="store_true")
    parser.add_argument("--codex-config", default=str(Path.home() / ".codex" / "config.toml"))
    parser.add_argument("--agy-config", default=str(Path.home() / ".gemini" / "config" / "mcp_config.json"))
    parser.add_argument("--dsh-bundle-dir", default=str(Path.home() / ".onec-ai" / "dsh-bundle"))
    parser.add_argument("--dsh-cordis-patch", default="")
    parser.add_argument("--global-skills-dir", default="")
    parser.add_argument("--onec-lite-cmd", default="onec-lite")
    parser.add_argument("--onec-bsl-cmd", default="onec-bsl-mcp")
    parser.add_argument("--onec-stand-cmd", default="onec-stand-mcp")
    parser.add_argument("--bsl-exe", default="")
    parser.add_argument("--bsl-heap-mb", type=int, default=0)
    parser.add_argument("--bsl-engine", default="")
    parser.add_argument("--onec-ai-home", default="")
    parser.add_argument("--stand-url", default="")
    parser.add_argument("--stand-role", default="dev")
    parser.add_argument("--stand-user", default="")
    parser.add_argument("--stand-registry", default="")
    parser.add_argument("--onec-lite-root", default="")
    parser.add_argument("--no-auto-onec-lite", action="store_true")
    parser.add_argument("--onec-lite-workspace", default="")
    parser.add_argument("--onec-lite-mode", choices=["local_stdio", "shared_http"], default="local_stdio")
    parser.add_argument("--onec-lite-profile", choices=["full", "lean", "review"], default="full")
    parser.add_argument("--onec-lite-platform-version", default="")
    parser.add_argument("--onec-lite-url", default="")
    parser.add_argument("--onec-lite-token-env", default="")
    parser.add_argument("--onec-lite-fts-dir", default="")
    parser.add_argument("--onec-lite-state", default=str(Path.home() / ".onec-lite" / "config.json"))
    parser.add_argument("--cc-skills-dir", default="")
    parser.add_argument("--onec-lite-dir", default="")
    args = parser.parse_args(argv)

    project_root = Path(args.project_root).resolve()
    clients = [c.strip().lower() for c in args.clients.split(",") if c.strip()]
    unsupported = set(clients) - {"dsh", "codex", "antigravity"}
    if unsupported:
        raise ValueError(f"Unsupported clients: {sorted(unsupported)}. Supported: dsh, codex, antigravity")

    role_sel = resolve_roles_selection(args.roles, KIT_DIR)

    summary: dict = {
        "roles": role_sel["roles"],
        "project": install_project_kit(
            project_root,
            update_only=args.update_only,
            selected_skills=role_sel["skills"],
            selected_rules=role_sel["rules"],
            selected_roles=role_sel["roles"],
        ),
        "clients": [],
    }

    manifest_path = project_root / ".onec-ai-kit.json"
    existing_manifest: dict = {}
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                existing_manifest = loaded
        except (OSError, ValueError):
            existing_manifest = {}

    if args.global_skills_dir:
        g_dir = Path(args.global_skills_dir).resolve()
        summary["global_skills"] = {"dir": str(g_dir), "kit_skills": _copy_kit_skills_to(g_dir, role_sel["skills"])}

    role_cc_groups = role_sel.get("cc_1c_skill_groups")
    want_cc = bool(role_sel["cc1cSkills"] or role_cc_groups or args.force_cc_skills)
    if args.cc_skills_dir and want_cc:
        import deps_manager as _dm

        cc_root = Path(args.cc_skills_dir).resolve()
        src_skills = _dm.resolve_cc1c_skills_source_dir(cc_root)
        effective_groups = None if args.force_cc_skills else role_cc_groups
        if src_skills.is_dir():
            summary["cc_1c_skills"] = _dm.sync_external_skills(
                src_skills,
                project_root / ".agents" / "skills",
                manifest_path,
                normalize_ps_bypass=True,
                absolute_script_paths=False,
                groups=effective_groups,
            )
            if args.global_skills_dir:
                g_dir = Path(args.global_skills_dir).resolve()
                g_manifest = g_dir / ".onec-ai-kit-global.json"
                summary["global_cc_1c_skills"] = _dm.sync_external_skills(
                    src_skills,
                    g_dir,
                    g_manifest,
                    normalize_ps_bypass=True,
                    absolute_script_paths=True,
                    groups=effective_groups,
                )
            if manifest_path.is_file():
                existing_manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))

    lite_root_path: Path | None = Path(args.onec_lite_root).resolve() if args.onec_lite_root else None
    if lite_root_path is None and not args.no_auto_onec_lite:
        lite_root_path = detect_1c_config_root(project_root)

    if lite_root_path is not None:
        lite_info = init_onec_lite_state(
            Path(args.onec_lite_state),
            lite_root_path,
            workspace_name=args.onec_lite_workspace,
            fts_dir=args.onec_lite_fts_dir,
            platform_version=args.onec_lite_platform_version,
        )
        summary["onec_lite"] = lite_info
        ws_name = lite_info["workspace"]
    else:
        ws_name = args.onec_lite_workspace

    if not args.update_only:
        specs = _build_mcp_specs(
            onec_lite_cmd=args.onec_lite_cmd,
            onec_bsl_cmd=args.onec_bsl_cmd,
            onec_stand_cmd=args.onec_stand_cmd,
            bsl_exe=args.bsl_exe,
            bsl_heap_mb=args.bsl_heap_mb,
            bsl_engine=args.bsl_engine,
            onec_ai_home=args.onec_ai_home,
            stand_url=args.stand_url,
            stand_role=args.stand_role,
            stand_user=args.stand_user,
            stand_registry=args.stand_registry,
            onec_lite_workspace=ws_name,
            onec_lite_mode=args.onec_lite_mode,
            onec_lite_url=args.onec_lite_url,
            onec_lite_token_env=args.onec_lite_token_env,
            onec_lite_profile=args.onec_lite_profile,
        )
        if "codex" in clients:
            summary["clients"].append(render_codex_toml(Path(args.codex_config), specs))
        if "antigravity" in clients:
            summary["clients"].append(
                render_antigravity(Path(args.agy_config), project_root, specs, selected_rules=role_sel["rules"])
            )
        if "dsh" in clients:
            summary["clients"].append(render_dsh_bundle(Path(args.dsh_bundle_dir), specs))
            if args.dsh_cordis_patch:
                summary["clients"].append(patch_dsh_cordis_file(Path(args.dsh_cordis_patch), specs))

    import deps_manager as _dm

    kit_root = Path(__file__).resolve().parents[1]
    deps_cfg = _dm.load_deps(kit_root)
    deps_shas = {
        "open_1c_ai_kit": _dm.check_repo_status(kit_root, deps_cfg["kit"]["branch"], fetch=False).get("sha", ""),
    }
    if args.onec_lite_dir:
        deps_shas["onec_lite"] = _dm.check_repo_status(
            Path(args.onec_lite_dir), deps_cfg["dependencies"]["onec_lite"]["branch"], fetch=False
        ).get("sha", "")
    if args.cc_skills_dir:
        deps_shas["cc_1c_skills"] = _dm.check_repo_status(
            Path(args.cc_skills_dir), deps_cfg["dependencies"]["cc_1c_skills"]["branch"], fetch=False
        ).get("sha", "")

    kit_version = "0.5.2"
    try:
        pkg_path = kit_root / "adapters" / "dsh-plugin" / "package.json"
        if pkg_path.is_file():
            pkg_ver = str(json.loads(pkg_path.read_text(encoding="utf-8")).get("version") or "").strip()
            if pkg_ver:
                kit_version = pkg_ver
    except Exception:
        pass

    manifest = {
        **existing_manifest,
        "kit": "open-1c-ai-kit",
        "version": kit_version,
        "clients": clients,
        "roles": role_sel["roles"],
        "deps": deps_shas,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }
    _atomic_write(manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
