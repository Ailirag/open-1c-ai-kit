#!/usr/bin/env python3
"""Universal OSS CI hygiene gate for open-1c-ai-kit.

Checks every text file in the repository for:
  1. Leaked credentials / secrets (tokens, API keys, private keys, Bearer headers).
  2. Private RFC1918 IPv4 addresses (excluding loopback 127.0.0.1 and RFC 5737 doc ranges).
  3. Valid UTF-8 encoding, valid JSON, and valid TOML syntax.
  4. Optional external denylist regexes (`--extra-denylist` / `OSS_HYGIENE_EXTRA_DENYLIST`).
  5. Optional 6-gram overlap audit against an external reference directory
     (`--reference-corpus` / `OSS_HYGIENE_REFERENCE_CORPUS`, default threshold `< 2.0%`).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".build", "node_modules", "dist", "build"}
SKIP_FILES = {"scripts/ci/check-oss-hygiene.py"}

TEXT_EXTS = {
    ".py", ".ps1", ".md", ".txt", ".json", ".toml", ".yml", ".yaml",
    ".bsl", ".os", ".xml", ".mjs", ".js", ".ts", ".sh", ".cmd", ".gitignore",
}

CORPUS_TEXT_EXTS = {
    ".md", ".txt", ".py", ".js", ".mjs", ".ts", ".ps1", ".bsl", ".os", ".yml", ".yaml", ".json",
}

SECRET_PATTERNS = [
    r"\bghp_[A-Za-z0-9]{20,}\b",
    r"\bglpat-[A-Za-z0-9_-]{12,}\b",
    r"\bsk-[A-Za-z0-9_-]{20,}\b",
    r"\by0_Ag[A-Za-z0-9_-]{16,}\b",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"Bearer\s+[A-Za-z0-9._-]{20,}",
]

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
PRIVATE_IP_RE = re.compile(
    rf"(?<![\d.])("
    rf"10\.{_OCTET}\.{_OCTET}\.{_OCTET}"
    rf"|172\.(?:1[6-9]|2\d|3[01])\.{_OCTET}\.{_OCTET}"
    rf"|192\.168\.{_OCTET}\.{_OCTET}"
    rf")(?![\d./])"
)
_DOC_CIDR_PLACEHOLDERS = frozenset({"10.0.0.0", "172.16.0.0", "192.168.0.0"})
_TOKEN_RE = re.compile(r"[0-9a-zа-яё]+", re.IGNORECASE)


def iter_files(root: Path):
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        rel_posix = rel.as_posix()
        if rel_posix in SKIP_FILES:
            continue
        yield p, rel_posix


def load_extra_denylist(path_str: str) -> re.Pattern[str] | None:
    if not path_str:
        return None
    deny_path = Path(path_str).expanduser().resolve()
    if not deny_path.is_file():
        raise FileNotFoundError(f"Extra denylist file not found: {deny_path}")
    patterns: list[str] = []
    for raw_line in deny_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    if not patterns:
        return None
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)


def _extract_ngrams(text: str, n: int = 6) -> set[tuple[str, ...]]:
    tokens = _TOKEN_RE.findall(text.lower())
    if len(tokens) < n:
        return set()
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


def load_reference_ngrams(corpus_dir: str, n: int = 6) -> set[tuple[str, ...]]:
    corpus_path = Path(corpus_dir).expanduser().resolve()
    if not corpus_path.is_dir():
        raise FileNotFoundError(f"Reference corpus directory not found: {corpus_path}")
    ngrams: set[tuple[str, ...]] = set()
    for p in sorted(corpus_path.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(corpus_path).parts):
            continue
        if p.suffix.lower() not in CORPUS_TEXT_EXTS:
            continue
        try:
            text = p.read_text(encoding="utf-8-sig", errors="ignore")
        except OSError:
            continue
        ngrams.update(_extract_ngrams(text, n=n))
    return ngrams


def run_hygiene_check(
    root: Path = ROOT,
    *,
    extra_denylist_path: str = "",
    reference_corpus_dir: str = "",
    ngram_size: int = 6,
    ngram_threshold_pct: float = 2.0,
) -> tuple[int, list[str]]:
    issues: list[str] = []
    secret_rx = re.compile("|".join(SECRET_PATTERNS))
    extra_rx = load_extra_denylist(extra_denylist_path) if extra_denylist_path else None
    ref_ngrams = load_reference_ngrams(reference_corpus_dir, n=ngram_size) if reference_corpus_dir else None

    checked = 0
    for path, rel in iter_files(root):
        suffix = path.suffix.lower()
        if suffix not in TEXT_EXTS and path.name not in (".gitignore", "LICENSE"):
            continue
        checked += 1
        try:
            text = path.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            issues.append(f"{rel}: UTF-8 decode error: {exc}")
            continue

        for line_no, line in enumerate(text.splitlines(), 1):
            if m := secret_rx.search(line):
                issues.append(f"{rel}:{line_no}: secret pattern matched: {m.group(0)[:16]}...")
            if m := PRIVATE_IP_RE.search(line):
                if m.group(1) not in _DOC_CIDR_PLACEHOLDERS:
                    issues.append(f"{rel}:{line_no}: private RFC1918 IP matched: {m.group(1)!r}")
            if extra_rx and (m := extra_rx.search(line)):
                issues.append(f"{rel}:{line_no}: extra denylist matched: {m.group(0)!r}")

        if suffix == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                issues.append(f"{rel}: invalid JSON: {exc}")
        elif suffix == ".toml":
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as exc:
                issues.append(f"{rel}: invalid TOML: {exc}")

        if ref_ngrams is not None and suffix in CORPUS_TEXT_EXTS:
            file_ngrams = _extract_ngrams(text, n=ngram_size)
            if len(file_ngrams) >= 10:
                overlap_pct = 100.0 * len(file_ngrams & ref_ngrams) / len(file_ngrams)
                if overlap_pct >= ngram_threshold_pct:
                    issues.append(
                        f"{rel}: {ngram_size}-gram overlap with reference corpus is "
                        f"{overlap_pct:.2f}% (limit < {ngram_threshold_pct:.2f}%)"
                    )

    return checked, issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Universal OSS CI hygiene gate for open-1c-ai-kit")
    parser.add_argument(
        "--extra-denylist",
        default=os.environ.get("OSS_HYGIENE_EXTRA_DENYLIST", ""),
        help="Optional path to external newline-separated regex denylist file (outside repo).",
    )
    parser.add_argument(
        "--reference-corpus",
        default=os.environ.get("OSS_HYGIENE_REFERENCE_CORPUS", ""),
        help="Optional path to external reference directory for N-gram overlap audit.",
    )
    parser.add_argument(
        "--ngram-size",
        type=int,
        default=6,
        help="Token N-gram size for reference corpus audit (default: 6).",
    )
    parser.add_argument(
        "--ngram-threshold",
        type=float,
        default=2.0,
        help="Max allowed N-gram overlap percentage (default: 2.0).",
    )
    args = parser.parse_args(argv)

    checked, issues = run_hygiene_check(
        ROOT,
        extra_denylist_path=args.extra_denylist.strip(),
        reference_corpus_dir=args.reference_corpus.strip(),
        ngram_size=max(2, args.ngram_size),
        ngram_threshold_pct=args.ngram_threshold,
    )
    print(f"check-oss-hygiene: checked {checked} files, issues={len(issues)}")
    for item in issues:
        print(f"  FAIL: {item}")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
