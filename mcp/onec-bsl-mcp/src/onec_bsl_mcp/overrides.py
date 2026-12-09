"""Scan 1C extension directories for &Вместо/&Перед/&После/&ИзменениеИКонтроль conflicts."""
from __future__ import annotations

import os
import re
from pathlib import Path

METADATA_COLLECTIONS = {
    "catalogs",
    "documents",
    "commonmodules",
    "informationregisters",
    "accumulationregisters",
    "accountingregisters",
    "calculationregisters",
    "dataprocessors",
    "reports",
    "chartsofcharacteristictypes",
    "chartsofaccounts",
    "chartsofcalculationtypes",
    "businessprocesses",
    "tasks",
    "exchangeplans",
    "constants",
    "enums",
    "httpservices",
    "webservices",
    "scheduledjobs",
    "eventsubscriptions",
    "commonforms",
    "commoncommands",
    "sessionparameters",
    "functionaloptions",
    "subsystems",
    "roles",
    "filtercriteria",
    "definedtypes",
    "commandgroups",
    "documentjournals",
    "sequences",
    "settingsstorages",
    "src",
}

_OVERRIDE_RX = re.compile(
    r'^\s*&(Вместо|Перед|После|ИзменениеИКонтроль)\(\s*"([^"]+)"\s*\)'
    r'(?:\s*(?:\r?\n\s*(?:&[^\r\n]+\r?\n\s*)*(?:Процедура|Функция)\s+([A-Za-zА-Яа-яЁё0-9_]+)))?',
    re.IGNORECASE | re.MULTILINE,
)

_SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".build"}


def resolve_extension_and_module_scope(abs_root: Path, rel_path: str) -> tuple[str, str]:
    """Distinguish extension name and object-scoped module path without false collisions."""
    norm = rel_path.replace("\\", "/").lstrip("/")
    parts = [p for p in norm.split("/") if p]
    default_ext = abs_root.name or "default"
    if not parts:
        return default_ext, norm
    first_lower = parts[0].lower()
    if first_lower in METADATA_COLLECTIONS:
        scope = "/".join(parts[1:]) if first_lower == "src" and len(parts) > 1 else norm
        return default_ext, scope
    if len(parts) == 1:
        return default_ext, norm
    rest = parts[1:]
    scope = "/".join(rest[1:]) if rest[0].lower() == "src" and len(rest) > 1 else "/".join(rest)
    return parts[0], scope or norm


def scan_extension_overrides(root_dir: Path, *, max_interceptors: int = 25000) -> dict:
    """Scan .bsl files under root_dir for extension interceptors and highlight conflicts."""
    abs_root = root_dir.resolve()
    if not abs_root.exists():
        raise FileNotFoundError(f"Directory not found: {abs_root}")

    interceptors: list[dict] = []
    for parent, dirs, files in os.walk(abs_root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for fname in files:
            if len(interceptors) >= max_interceptors:
                break
            if Path(fname).suffix.lower() != ".bsl":
                continue
            full = Path(parent) / fname
            try:
                text = full.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            rel = full.relative_to(abs_root).as_posix()
            ext_name, module_scope = resolve_extension_and_module_scope(abs_root, rel)
            for match in _OVERRIDE_RX.finditer(text):
                line = text[: match.start()].count("\n") + 1
                interceptors.append(
                    {
                        "extension": ext_name,
                        "moduleScope": module_scope,
                        "kind": match.group(1),
                        "targetMethod": match.group(2),
                        "localHandler": match.group(3) or "",
                        "file": rel,
                        "line": line,
                    }
                )
                if len(interceptors) >= max_interceptors:
                    break

    by_target: dict[str, list[dict]] = {}
    for item in interceptors:
        key = f"{item['moduleScope'].lower()}::{item['targetMethod'].lower()}"
        by_target.setdefault(key, []).append(item)

    conflicts: list[dict] = []
    for entries in by_target.values():
        instead_count = sum(1 for e in entries if e["kind"].lower() == "вместо")
        distinct_exts = {e["extension"] for e in entries}
        if len(entries) > 1 and (instead_count >= 1 or len(distinct_exts) > 1):
            severity = "critical" if instead_count > 1 else ("high" if instead_count == 1 else "medium")
            reason = (
                "Multiple &Вместо interceptors target the same procedure in the same module."
                if instead_count > 1
                else "Multiple extensions intercept the same method in the same module."
            )
            conflicts.append(
                {
                    "moduleScope": entries[0]["moduleScope"],
                    "targetMethod": entries[0]["targetMethod"],
                    "severity": severity,
                    "reason": reason,
                    "entries": entries,
                }
            )

    return {
        "rootDir": str(abs_root),
        "totalInterceptors": len(interceptors),
        "conflictsCount": len(conflicts),
        "conflicts": conflicts,
        "interceptors": interceptors[:200],
    }
