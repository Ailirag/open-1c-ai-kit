"""MCP server and CLI entrypoint for onec-bsl-mcp."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .baseline import capture_baseline, compare_with_baseline, load_baseline, save_baseline
from .engine import check_bsl_snippet, detect_bsl_engine, run_bsl_check, setup_bsl_engine
from .exclusions import git_changed_bsl_files
from .overrides import scan_extension_overrides

mcp = FastMCP("onec-bsl")


@mcp.tool()
def bsl_doctor() -> dict:
    """Check BSL Analyzer / BSL Language Server executable/JAR, Java runtime, version, and capabilities."""
    return detect_bsl_engine()


@mcp.tool()
def bsl_check_files(
    files: list[str],
    project_root: str = ".",
    baseline_path: str = "",
    severity_filter: str = "Error,Warning",
    allow_full_config: bool = False,
) -> dict:
    """Run BSL Analyzer / BSL LS on specific .bsl/.os files or directories with optional baseline filtering."""
    root = Path(project_root).resolve()
    severities = {s.strip() for s in severity_filter.split(",") if s.strip()} if severity_filter else None
    result = run_bsl_check(
        files,
        root,
        severity_filter=severities,
        allow_full_config=allow_full_config,
    )
    if baseline_path and result.get("status") in ("passed", "failed"):
        base = load_baseline(Path(baseline_path))
        cmp = compare_with_baseline(result["diagnostics"], root, base)
        result["baseline"] = {
            "existing_suppressed": cmp["existing_count"],
            "new_errors": cmp["new_errors"],
            "new_warnings": cmp["new_warnings"],
        }
        result["diagnostics"] = cmp["new_diagnostics"]
        result["error_count"] = cmp["new_errors"]
        result["warning_count"] = cmp["new_warnings"]
        result["status"] = "failed" if cmp["new_errors"] > 0 else "passed"
        result["ok"] = cmp["new_errors"] == 0
    return result


@mcp.tool()
def bsl_check_snippet(
    code: str,
    mode: str = "auto",
    configuration_root: str = "",
    include_hints: bool = False,
) -> dict:
    """Check a standalone BSL code snippet or 1C query text without modifying project files."""
    return check_bsl_snippet(
        code,
        mode=mode,
        configuration_root=configuration_root,
        include_hints=include_hints,
    )


@mcp.tool()
def bsl_check_diff(
    project_root: str = ".",
    base_ref: str = "",
    baseline_path: str = "",
) -> dict:
    """Run BSL LS only on git-changed/untracked .bsl/.os files; skips JVM if none changed."""
    root = Path(project_root).resolve()
    changed = git_changed_bsl_files(root, base_ref=base_ref)
    if not changed:
        return {
            "status": "not_needed",
            "reason": "No modified or untracked .bsl/.os files in git diff.",
            "checked_files": [],
            "error_count": 0,
            "warning_count": 0,
            "diagnostics": [],
        }
    return bsl_check_files(changed, project_root=str(root), baseline_path=baseline_path)


@mcp.tool()
def bsl_baseline_capture(
    project_root: str,
    output_path: str,
    files: list[str] | None = None,
) -> dict:
    """Capture current BSL diagnostics as a baseline JSON for the given files or git diff."""
    root = Path(project_root).resolve()
    target_files = files if files is not None else git_changed_bsl_files(root)
    if not target_files:
        data = {"version": 1, "files": {}}
        save_baseline(Path(output_path), data)
        return {"status": "saved", "output_path": output_path, "files_count": 0, "diagnostics_count": 0}
    res = run_bsl_check(target_files, root, severity_filter=None)
    if res.get("status") not in ("passed", "failed"):
        return res
    data = capture_baseline(res["diagnostics"], root)
    save_baseline(Path(output_path), data)
    return {
        "status": "saved",
        "output_path": output_path,
        "files_count": len(data["files"]),
        "diagnostics_count": len(res["diagnostics"]),
    }


@mcp.tool()
def bsl_scan_overrides(root_dir: str) -> dict:
    """Scan 1C extension folders for &Вместо/&Перед/&После/&ИзменениеИКонтроль conflicts."""
    return scan_extension_overrides(Path(root_dir))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="onec-bsl-mcp", description="Zero-Docker BSL Analyzer / BSL LS MCP server")
    parser.add_argument("mode", nargs="?", choices=("stdio", "http", "doctor", "setup"), default="stdio")
    parser.add_argument("--engine", choices=("bsl-analyzer", "bsl-ls"), default="bsl-analyzer")
    parser.add_argument("--mirror-url", default="")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8012)
    args = parser.parse_args(argv)

    if args.mode == "doctor":
        print(json.dumps(detect_bsl_engine(), ensure_ascii=False, indent=2))
        return 0
    if args.mode == "setup":
        print(json.dumps(setup_bsl_engine(engine=args.engine, mirror_url=args.mirror_url), ensure_ascii=False, indent=2))
        return 0
    if args.mode == "http":
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        mcp.run(transport="streamable-http")
        return 0

    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
