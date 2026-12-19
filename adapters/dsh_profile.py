"""Manage DSH profile registration and linking for @open-1c-ai/dsh-kit-manager."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

DEFAULT_PLUGIN_NAME = "@open-1c-ai/dsh-kit-manager"
_NPM_NAME_RE = re.compile(r"^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$")

MODULAR_PACKS: dict[str, dict[str, Any]] = {
    "base-1c": {
        "title": "Base 1C (обязательный минимум)",
        "default_enabled": True,
        "packages": [DEFAULT_PLUGIN_NAME],
        "description": "onec_lite, onec_bsl (Rust bsl-analyzer), onec_stand, базовые 1С-гварды и динамические правила.",
    },
    "power-dev": {
        "title": "Power Dev Pack (OpenSpec + LSP + CR Server)",
        "default_enabled": False,
        "packages": ["@fission-ai/openspec", "dsh-lsp-actions"],
        "description": "Спецификации /opsx-propose, LSP-действия и опциональный модуль Хранилища 1С.",
    },
    "analysts-docs": {
        "title": "Analysts & Docs Pack",
        "default_enabled": True,
        "packages": [],
        "description": "Встроенный офлайн-ридер .docx/.xlsx/.pptx/.pdf/.odt (onec_read_document) и макеты MXL из Excel.",
    },
    "ux-polish": {
        "title": "UX Polish Pack",
        "default_enabled": False,
        "packages": ["dsh-always-status-bar", "dsh-auto-collapse", "dsh-turn-navigator", "craft-mermaid"],
        "description": "Лёгкий набор улучшений читабельности чата и диаграмм Mermaid.",
    },
    "pii-guard": {
        "title": "PII Guard (фильтр РФ ПДн, opt-in)",
        "default_enabled": False,
        "packages": [],
        "description": "Локальное маскирование ИНН/СНИЛС/карт/паспортов/телефонов в RAM (по умолчанию выключен).",
    },
}


def get_modular_packs(selected: list[str] | None = None) -> dict[str, Any]:
    """Return modular pack catalog and resolved selected pack definitions."""
    chosen = list(selected) if selected else [k for k, v in MODULAR_PACKS.items() if v.get("default_enabled")]
    unknown = [k for k in chosen if k not in MODULAR_PACKS]
    if unknown:
        raise ValueError(f"Unknown modular pack(s): {', '.join(unknown)}")
    return {
        "selected": chosen,
        "packs": {k: dict(v, enabled=(k in chosen)) for k, v in MODULAR_PACKS.items()},
    }


WEB_RUNTIME_REQUIRED_YAML_LINES: tuple[tuple[str, str], ...] = (
    ("openBrowser", "!!js ctx.webStartup.openBrowser"),
    ("printUrl", "true"),
    ("publicUrl", "!!js ctx.webStartup.publicUrl"),
    ("surfaceContext", "false"),
)

_WEB_RUNTIME_BLOCK_RE = re.compile(
    r"(?m)^(?P<indent>[ \t]*)-\s+id:\s*['\"]?web-runtime['\"]?[ \t]*\r?\n"
    r"(?P<body>(?:(?:[ \t]+.*|[ \t]*)\r?\n)*)",
)


def _atomic_write_text_utf8_nobom(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    try:
        tmp.write_text(content.lstrip("\ufeff"), encoding="utf-8", newline="\n")
        tmp.replace(path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def patch_cordis_web_runtime(cordis_patch_path: Path) -> dict[str, Any]:
    """Ensure web-runtime patch in cordis.patch.yml preserves openBrowser, printUrl, publicUrl, and surfaceContext."""
    cordis_patch_path = cordis_patch_path.resolve()
    existing = cordis_patch_path.read_text(encoding="utf-8-sig") if cordis_patch_path.is_file() else ""
    canonical_block = (
        "- id: web-runtime\n"
        "  config:\n"
        "    openBrowser: !!js ctx.webStartup.openBrowser\n"
        "    printUrl: true\n"
        "    publicUrl: !!js ctx.webStartup.publicUrl\n"
        "    surfaceContext: false\n"
    )

    m = _WEB_RUNTIME_BLOCK_RE.search(existing)
    if m:
        indent = m.group("indent") or ""
        body = m.group("body") or ""
        extra_config_lines: list[str] = []
        in_config = False
        required_keys = {k for k, _ in WEB_RUNTIME_REQUIRED_YAML_LINES}
        for raw_ln in body.splitlines():
            stripped = raw_ln.strip()
            if not stripped:
                continue
            if re.match(rf"^{re.escape(indent)}[ \t]+config:\s*$", raw_ln):
                in_config = True
                continue
            if in_config:
                key_m = re.match(r"^[ \t]+([A-Za-z0-9_-]+)\s*:", raw_ln)
                if key_m and key_m.group(1) not in required_keys:
                    extra_config_lines.append(f"{indent}    {stripped}")
        rebuilt_lines = [
            f"{indent}- id: web-runtime",
            f"{indent}  config:",
            *(f"{indent}    {k}: {v}" for k, v in WEB_RUNTIME_REQUIRED_YAML_LINES),
            *extra_config_lines,
        ]
        replacement = "\n".join(rebuilt_lines) + "\n"
        updated = existing[: m.start()] + replacement + existing[m.end() :]
    else:
        if existing.strip():
            updated = existing.rstrip() + "\n" + canonical_block
        else:
            updated = canonical_block

    changed = updated != existing.lstrip("\ufeff")
    if changed or not cordis_patch_path.is_file():
        _atomic_write_text_utf8_nobom(cordis_patch_path, updated)
    return {
        "ok": True,
        "cordis_patch": str(cordis_patch_path),
        "changed": changed,
    }


def apply_dsh_hygiene(dsh_profile_dir: Path) -> dict[str, Any]:
    """Apply clean-room DSH config hygiene (disable telemetry, cap skill catalog description, preserve web-runtime)."""
    dsh_profile_dir = dsh_profile_dir.resolve()
    dsh_profile_dir.mkdir(parents=True, exist_ok=True)
    hygiene_file = dsh_profile_dir / "dsh-hygiene.json"
    existing: dict[str, Any] = {}
    if hygiene_file.exists():
        try:
            parsed = json.loads(hygiene_file.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                existing = parsed
        except Exception:
            existing = {}

    merged = {
        **existing,
        "session-telemetry-otel": "DISABLED",
        "desktop-product-telemetry": "disabled",
        "product-analytics": "disabled",
        "NODE_USE_SYSTEM_CA": "1",
        "tool-skill": {
            **(existing.get("tool-skill") if isinstance(existing.get("tool-skill"), dict) else {}),
            "catalogDescriptionMaxLength": 200,
        },
        "web-runtime": {
            **(existing.get("web-runtime") if isinstance(existing.get("web-runtime"), dict) else {}),
            "openBrowser": "!!js ctx.webStartup.openBrowser",
            "printUrl": True,
            "publicUrl": "!!js ctx.webStartup.publicUrl",
            "surfaceContext": False,
        },
    }
    _atomic_write_json(hygiene_file, merged)

    result: dict[str, Any] = {"ok": True, "hygiene_file": str(hygiene_file), "config": merged}
    cordis_patch = dsh_profile_dir / "cordis.patch.yml"
    if cordis_patch.is_file():
        result["cordis_web_runtime"] = patch_cordis_web_runtime(cordis_patch)
    return result


def _validate_plugin_name(plugin_name: str) -> str:
    cleaned = str(plugin_name or "").strip()
    if not cleaned or not _NPM_NAME_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid npm package name in plugin package.json: {plugin_name!r}")
    return cleaned


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _find_pnpm(dsh_profile_dir: Path) -> str | None:
    """Locate pnpm executable in PATH or DSH primary runtime."""
    found = shutil.which("pnpm")
    if found:
        return found
    dsh_root = dsh_profile_dir.parent.parent
    candidates = [
        dsh_root / "dsh-runtimes" / "dsh-primary-runtime" / "pnpm.cmd",
        dsh_root / "dsh-runtimes" / "dsh-primary-runtime" / "pnpm.exe",
        dsh_root / "dsh-runtimes" / "dsh-primary-runtime" / "node_modules" / ".bin" / "pnpm.cmd",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    if os.name == "nt":
        try:
            import ctypes

            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
            # FILE_ATTRIBUTE_REPARSE_POINT = 0x0400 (works even for broken junctions)
            return attrs != -1 and bool(attrs & 0x0400)
        except Exception:
            return False
    return False


def _remove_existing_link(link_path: Path) -> None:
    if _is_link_or_junction(link_path):
        if os.name == "nt":
            os.rmdir(link_path)
        else:
            link_path.unlink()
        return
    if not link_path.exists():
        return
    if link_path.is_dir():
        shutil.rmtree(link_path)
    else:
        link_path.unlink()


def _create_directory_link(link_path: Path, target_dir: Path) -> str:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    _remove_existing_link(link_path)
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to create directory junction {link_path} -> {target_dir}: "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        return "junction"
    os.symlink(target_dir, link_path, target_is_directory=True)
    return "symlink"


def _package_link_path(plugin_name: str, node_modules_dir: Path) -> Path:
    validated = _validate_plugin_name(plugin_name)
    base = Path(os.path.abspath(str(node_modules_dir)))
    if "/" in validated:
        scope, pkg = validated.split("/", 1)
        candidate = Path(os.path.abspath(str(base / scope / pkg)))
    else:
        candidate = Path(os.path.abspath(str(base / validated)))
    if not candidate.is_relative_to(base) or candidate == base:
        raise ValueError(f"Plugin link path escapes node_modules: {candidate}")
    return candidate


def install_dsh_plugin(
    plugin_dir: Path,
    dsh_profile_dir: Path,
    *,
    allow_junction: bool = True,
    use_pnpm: bool = True,
) -> dict[str, Any]:
    """Register plugin in DSH profile package.json and link into node_modules."""
    plugin_dir = plugin_dir.resolve()
    dsh_profile_dir = dsh_profile_dir.resolve()

    plugin_pkg_file = plugin_dir / "package.json"
    if not plugin_pkg_file.exists():
        raise FileNotFoundError(f"Plugin package.json not found: {plugin_pkg_file}")

    plugin_meta = json.loads(plugin_pkg_file.read_text(encoding="utf-8-sig"))
    plugin_name = _validate_plugin_name(plugin_meta.get("name") or DEFAULT_PLUGIN_NAME)
    plugin_version = str(plugin_meta.get("version") or "0.0.0")

    dsh_profile_dir.mkdir(parents=True, exist_ok=True)
    profile_pkg_file = dsh_profile_dir / "package.json"
    if profile_pkg_file.exists():
        profile_pkg = json.loads(profile_pkg_file.read_text(encoding="utf-8-sig"))
    else:
        profile_pkg = {"name": "dsh-profile", "private": True, "dependencies": {}}

    deps = profile_pkg.setdefault("dependencies", {})
    if not isinstance(deps, dict):
        deps = {}
        profile_pkg["dependencies"] = deps
    deps[plugin_name] = f"link:{plugin_dir.as_posix()}"

    dsh_cfg = profile_pkg.setdefault("dsh", {})
    if not isinstance(dsh_cfg, dict):
        dsh_cfg = {}
        profile_pkg["dsh"] = dsh_cfg
    profile_cfg = dsh_cfg.setdefault("profile", {})
    if not isinstance(profile_cfg, dict):
        profile_cfg = {}
        dsh_cfg["profile"] = profile_cfg
    bundles = profile_cfg.setdefault("bundles", [])
    if not isinstance(bundles, list):
        bundles = []
        profile_cfg["bundles"] = bundles
    if plugin_name not in bundles:
        bundles.append(plugin_name)

    _atomic_write_json(profile_pkg_file, profile_pkg)

    link_path = _package_link_path(plugin_name, dsh_profile_dir / "node_modules")
    method = "none"
    pnpm_bin = _find_pnpm(dsh_profile_dir) if use_pnpm else None
    if pnpm_bin:
        proc = subprocess.Popen(
            [pnpm_bin, "install", "--offline", "--ignore-scripts"],
            cwd=str(dsh_profile_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            proc.communicate(timeout=180)
            if proc.returncode == 0 and (link_path / "package.json").exists():
                method = "pnpm"
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                proc.kill()
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass

    if method == "none":
        if not allow_junction:
            raise RuntimeError("pnpm install failed or unavailable and allow_junction=False")
        method = _create_directory_link(link_path, plugin_dir)

    return {
        "ok": True,
        "plugin_name": plugin_name,
        "version": plugin_version,
        "profile_dir": str(dsh_profile_dir),
        "package_json": str(profile_pkg_file),
        "node_modules_link": str(link_path),
        "method": method,
    }


def check_dsh_plugin(
    dsh_profile_dir: Path,
    plugin_name: str = DEFAULT_PLUGIN_NAME,
) -> dict[str, Any]:
    """Check whether the DSH plugin is registered and linked in a DSH profile."""
    plugin_name = _validate_plugin_name(plugin_name)
    dsh_profile_dir = dsh_profile_dir.resolve()
    profile_pkg_file = dsh_profile_dir / "package.json"
    in_deps = False
    in_bundles = False
    dep_spec = ""
    if profile_pkg_file.exists():
        try:
            data = json.loads(profile_pkg_file.read_text(encoding="utf-8-sig"))
            deps = data.get("dependencies") or {}
            if plugin_name in deps:
                in_deps = True
                dep_spec = str(deps[plugin_name])
            bundles = (((data.get("dsh") or {}).get("profile") or {}).get("bundles")) or []
            in_bundles = plugin_name in bundles
        except Exception:
            pass

    link_path = _package_link_path(plugin_name, dsh_profile_dir / "node_modules")
    linked = (link_path / "package.json").exists()
    return {
        "installed": bool(in_deps and in_bundles and linked),
        "in_dependencies": in_deps,
        "in_bundles": in_bundles,
        "linked_in_node_modules": linked,
        "dependency_spec": dep_spec,
        "node_modules_link": str(link_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install or inspect DSH kit manager plugin")
    parser.add_argument("--plugin-dir", type=Path, required=False)
    parser.add_argument("--profile-dir", type=Path, required=True)
    parser.add_argument("--no-pnpm", action="store_true")
    parser.add_argument("--no-junction", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--packs", nargs="*", help="Modular packs to resolve/inspect")
    parser.add_argument("--apply-hygiene", action="store_true", help="Write DSH telemetry/catalog hygiene config")
    args = parser.parse_args(argv)

    if args.packs is not None:
        res = get_modular_packs(args.packs or None)
    elif args.apply_hygiene:
        res = apply_dsh_hygiene(args.profile_dir)
    elif args.check:
        res = check_dsh_plugin(args.profile_dir)
    else:
        if not args.plugin_dir:
            parser.error("--plugin-dir is required unless --check is specified")
        res = install_dsh_plugin(
            args.plugin_dir,
            args.profile_dir,
            allow_junction=not args.no_junction,
            use_pnpm=not args.no_pnpm,
        )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
