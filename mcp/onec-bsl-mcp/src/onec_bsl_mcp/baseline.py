"""Lightweight baseline capture and diff-comparison for BSL diagnostics."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path


def _line_hash(lines: list[str], line_idx: int) -> str:
    if 0 <= line_idx < len(lines):
        normalized = lines[line_idx].strip()
    else:
        normalized = ""
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _load_lines(root: Path, rel_path: str, cache: dict[str, list[str]]) -> list[str]:
    if rel_path not in cache:
        full = root / rel_path
        try:
            cache[rel_path] = full.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            cache[rel_path] = []
    return cache[rel_path]


def capture_baseline(diagnostics: list[dict], root: Path) -> dict:
    """Capture baseline keyed by relative file path with multiset-ready line hashes."""
    lines_cache: dict[str, list[str]] = {}
    files: dict[str, list[dict]] = {}
    for diag in diagnostics:
        rel = diag["path"].replace("\\", "/")
        start_line = int(diag.get("range", {}).get("start", {}).get("line", 0))
        lines = _load_lines(root, rel, lines_cache)
        entry = {
            "code": diag["code"],
            "severity": diag["severity"],
            "lineHash": _line_hash(lines, start_line),
        }
        files.setdefault(rel, []).append(entry)
    return {"version": 1, "files": files}


def save_baseline(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def load_baseline(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("files"), dict):
        raise ValueError(f"Invalid BSL baseline format: {path}")
    return data


def compare_with_baseline(diagnostics: list[dict], root: Path, baseline: dict) -> dict:
    """Filter out pre-existing diagnostics; ParseError is never suppressed."""
    lines_cache: dict[str, list[str]] = {}
    base_files = baseline.get("files", {})
    remaining: dict[str, Counter] = {}
    for rel, entries in base_files.items():
        c: Counter = Counter()
        for e in entries:
            c[(e["code"], e["severity"], e["lineHash"])] += 1
        remaining[rel] = c

    new_diagnostics: list[dict] = []
    existing_count = 0
    for diag in diagnostics:
        rel = diag["path"].replace("\\", "/")
        if diag["code"] == "ParseError":
            new_diagnostics.append(diag)
            continue
        start_line = int(diag.get("range", {}).get("start", {}).get("line", 0))
        lines = _load_lines(root, rel, lines_cache)
        key = (diag["code"], diag["severity"], _line_hash(lines, start_line))
        counter = remaining.get(rel)
        if counter and counter[key] > 0:
            counter[key] -= 1
            existing_count += 1
        else:
            new_diagnostics.append(diag)

    new_errors = sum(1 for d in new_diagnostics if d["severity"] == "Error" or d["code"] == "ParseError")
    new_warnings = sum(1 for d in new_diagnostics if d["severity"] == "Warning")
    return {
        "new_errors": new_errors,
        "new_warnings": new_warnings,
        "existing_count": existing_count,
        "new_diagnostics": new_diagnostics,
    }
