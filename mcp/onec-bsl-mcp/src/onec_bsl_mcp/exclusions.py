"""Scope exclusions, git diff discovery, and 1C configuration root lookup."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

BSL_SUFFIXES = {".bsl", ".os"}
_SAFE_PATH_RX = re.compile(r"^[\w ./-]+$", re.UNICODE)


def find_configuration_root(start_path: Path, stop_root: Path | None = None) -> Path | None:
    """Walk up from start_path to find Designer Configuration.xml or EDT Configuration.mdo root."""
    cur = start_path.resolve()
    if cur.is_file():
        cur = cur.parent
    stop = stop_root.resolve() if stop_root else None
    while True:
        if (cur / "Configuration.xml").is_file():
            return cur
        if (cur / "src" / "Configuration" / "Configuration.mdo").is_file():
            return cur
        if stop is not None and cur == stop:
            return None
        if cur.parent == cur:
            return None
        cur = cur.parent


def scope_exclusions(
    all_bsl_rel_paths: list[str] | set[str],
    selected_rel_paths: list[str] | set[str],
    *,
    root_prefix: str = "",
) -> list[str]:
    """Build minimal excludePaths globs relative to configuration root before BSL builds AST.

    Every path in all_bsl_rel_paths and selected_rel_paths must be POSIX-relative to the
    configuration root. Raises ValueError if selected is empty, outside inventory, or unsafe.
    """
    names = {p.strip("/") for p in all_bsl_rel_paths if Path(p).suffix.casefold() in BSL_SUFFIXES}
    included = {p.strip("/") for p in selected_rel_paths if Path(p).suffix.casefold() in BSL_SUFFIXES}
    if not included or not included <= names:
        raise ValueError("Selective BSL requires a non-empty subset of configuration BSL files")
    check_set = names | ({root_prefix.strip("/")} if root_prefix.strip("/") else set())
    if any(not _SAFE_PATH_RX.fullmatch(p) or p != p.strip() for p in check_set):
        raise ValueError("A BSL path contains characters unsafe for literal exclusion globs")

    prefix_part = (root_prefix.strip("/") + "/") if root_prefix.strip("/") else ""
    prefixes = {p[:i] for p in included for i, ch in enumerate(p) if ch == "/"}
    excluded: set[str] = set()
    for name in names - included:
        parts = name.split("/")
        for count in range(1, len(parts)):
            parent = "/".join(parts[:count])
            if parent not in prefixes:
                excluded.add(f"**/{prefix_part}{parent}/")
                break
        else:
            excluded.add(f"**/{prefix_part}{name}")
    return sorted(excluded)


def git_changed_bsl_files(repo_root: Path, base_ref: str = "") -> list[str]:
    """Return sorted repo-relative POSIX paths of modified/added/untracked .bsl/.os files."""
    root = repo_root.resolve()
    changed: set[str] = set()

    if base_ref.strip():
        proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR", base_ref.strip()],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff failed: {proc.stderr.strip()}")
        for line in proc.stdout.splitlines():
            p = line.strip().replace("\\", "/")
            if p and Path(p).suffix.casefold() in BSL_SUFFIXES and (root / p).is_file():
                changed.add(p)

    # Also include working tree changes + untracked files
    proc2 = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "-uall"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc2.returncode != 0:
        raise RuntimeError(f"git status failed: {proc2.stderr.strip()}")
    for raw in proc2.stdout.splitlines():
        if len(raw) < 4:
            continue
        status = raw[:2]
        if "D" in status:
            continue
        rel = raw[3:].strip()
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip()
        rel = rel.strip('"').replace("\\", "/")
        if rel and Path(rel).suffix.casefold() in BSL_SUFFIXES and (root / rel).is_file():
            changed.add(rel)

    return sorted(changed)
