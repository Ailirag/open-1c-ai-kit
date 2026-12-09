"""BSL Language Server & native Rust bsl-analyzer detection, execution, isolated-file fallback, and setup."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from .bsl_report import iter_fileinfos
from .exclusions import BSL_SUFFIXES, find_configuration_root, scope_exclusions

_ENGINE_FATAL_RX = re.compile(
    r"OutOfMemoryError|StackOverflowError|^Exception in thread |\bERROR\s+\d+\s+---"
)
_VERSION_RX = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9.]+)?")

BSL_SCAN_LIMIT = 600
BSL_MAIN_CONFIG_LIMIT = 200
UNC_MAX_FILES = 500
UNC_MAX_BYTES = 50 * 1024 * 1024

_BSL_WALK_SKIP_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".idea", ".vscode"}
)
_EXT_PURPOSE_RX = re.compile(r"<ConfigurationExtensionPurpose(?:\s|>)", re.IGNORECASE)
_SYNTAX_OR_QUERY_ERR_RX = re.compile(
    r"ParseError|Syntax|UnknownQueryFunction|QueryParseError|IncorrectUse", re.IGNORECASE
)
SNIPPET_STRUCTURAL_NOISE_CODES = frozenset(
    {
        "CodeOutOfRegion",
        "UnusedLocalMethod",
        "PublicMethodsDescription",
        "MissingReturnedValueDescription",
        "MissingParameterDescription",
    }
)


def supports_exclude_paths(version: str) -> bool:
    """excludePaths is supported in BSL LS >= 1.1.0 (including 1.1.0-rc.*)."""
    m = _VERSION_RX.search(version or "")
    if not m:
        return False
    major, minor = int(m.group(1)), int(m.group(2))
    return (major, minor) >= (1, 1)


def _probe_version(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(
            cmd + ["--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode == 0 and out:
            return out.splitlines()[0].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _detect_java() -> tuple[str, str]:
    java_bin = shutil.which("java") or ""
    if not java_bin:
        return "", ""
    try:
        proc = subprocess.run(
            [java_bin, "-version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        out = (proc.stderr or proc.stdout or "").strip()
        return java_bin, (out.splitlines()[0].strip() if out else "")
    except (OSError, subprocess.SubprocessError):
        return java_bin, ""


def default_tools_dir() -> Path:
    ai_home = os.environ.get("ONEC_AI_HOME", "").strip()
    if ai_home:
        return Path(ai_home) / "tools" / "bsl-ls"
    return Path.home() / ".onec-ai" / "tools" / "bsl-ls"


def default_bsl_analyzer_dir() -> Path:
    ai_home = os.environ.get("ONEC_AI_HOME", "").strip()
    if ai_home:
        return Path(ai_home) / "tools" / "bsl-analyzer"
    return Path.home() / ".onec-ai" / "tools" / "bsl-analyzer"


def _is_bsl_analyzer_name(path: Path | str) -> bool:
    return "bsl-analyzer" in Path(path).name.lower()


def _bsl_analyzer_asset_name() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if sys_name == "windows":
        return "bsl-analyzer-app-windows-amd64.exe"
    if sys_name == "darwin":
        return "bsl-analyzer-app-darwin-arm64" if "arm" in mach or "aarch64" in mach else "bsl-analyzer-app-darwin-amd64"
    return "bsl-analyzer-app-linux-amd64"


def detect_bsl_engine(preferred_engine: str = "") -> dict:
    """Locate native Rust bsl-analyzer (default, no Java) or Java BSL Language Server."""
    java_path, java_version = _detect_java()
    pref = (preferred_engine or os.environ.get("ONEC_BSL_ENGINE", "auto")).strip().lower()
    if pref not in {"auto", "bsl-analyzer", "bsl-ls"}:
        pref = "auto"

    env_analyzer_exe = os.environ.get("ONEC_BSL_ANALYZER_EXE", "").strip()
    env_exe = os.environ.get("ONEC_BSL_EXE", "").strip()
    env_jar = os.environ.get("ONEC_BSL_JAR", "").strip()

    # 1. Native Rust bsl-analyzer (Zero-Java)
    if pref in {"auto", "bsl-analyzer"}:
        analyzer_candidates: list[tuple[str, Path]] = []
        if env_analyzer_exe:
            analyzer_candidates.append(("env_analyzer_exe", Path(env_analyzer_exe)))
        if env_exe and _is_bsl_analyzer_name(env_exe):
            analyzer_candidates.append(("env_exe", Path(env_exe)))

        analyzer_dir = default_bsl_analyzer_dir()
        if analyzer_dir.is_dir():
            expected_name = _bsl_analyzer_asset_name()
            if (analyzer_dir / expected_name).is_file():
                analyzer_candidates.append(("dir_native", analyzer_dir / expected_name))
            for cand in sorted(analyzer_dir.glob("bsl-analyzer-app*"), reverse=True):
                if cand.is_file() and cand != analyzer_dir / expected_name:
                    analyzer_candidates.append(("dir_native", cand))
            for fallback_name in ("bsl-analyzer.exe", "bsl-analyzer"):
                if (analyzer_dir / fallback_name).is_file():
                    analyzer_candidates.append(("dir_native", analyzer_dir / fallback_name))

        for cmd_name in ("bsl-analyzer-app", "bsl-analyzer-app-windows-amd64", "bsl-analyzer"):
            which_an = shutil.which(cmd_name)
            if which_an:
                analyzer_candidates.append(("path_native", Path(which_an)))

        for source, target in analyzer_candidates:
            if not target.is_file():
                continue
            ver = _probe_version([str(target)])
            if ver:
                return {
                    "available": True,
                    "engine": "bsl-analyzer",
                    "source": source,
                    "mode": "native",
                    "requires_java": False,
                    "path": str(target),
                    "java_path": java_path,
                    "java_version": java_version,
                    "version": ver,
                    "supports_exclude_paths": True,
                    "supports_changed_files": True,
                }

    # 2. Fallback: Java BSL Language Server
    if pref in {"auto", "bsl-ls"}:
        candidates: list[tuple[str, str, Path | str]] = []
        if env_exe and not _is_bsl_analyzer_name(env_exe):
            candidates.append(("env_exe", "exe", Path(env_exe)))
        if env_jar:
            candidates.append(("env_jar", "jar", Path(env_jar)))

        search_dirs = [
            default_tools_dir(),
            Path(r"C:\tools\bsl-ls"),
            Path(r"D:\tools\bsl-ls"),
        ]
        for d in search_dirs:
            if not d.is_dir():
                continue
            exe_name = "bsl-language-server.exe" if os.name == "nt" else "bsl-language-server"
            exe = d / exe_name
            if exe.is_file():
                candidates.append(("dir_exe", "exe", exe))
            for sub in sorted(d.iterdir()):
                if sub.is_dir():
                    sub_exe = sub / exe_name
                    if sub_exe.is_file():
                        candidates.append(("dir_exe", "exe", sub_exe))
            for jar in sorted(d.glob("bsl-language-server*.jar"), reverse=True):
                candidates.append(("dir_jar", "jar", jar))

        which_exe = shutil.which("bsl-language-server")
        if which_exe:
            candidates.append(("path_exe", "exe", Path(which_exe)))

        for source, mode, target in candidates:
            if mode == "exe":
                if not Path(target).is_file():
                    continue
                ver = _probe_version([str(target)])
                if ver:
                    return {
                        "available": True,
                        "engine": "bsl-ls",
                        "source": source,
                        "mode": "exe",
                        "requires_java": False,
                        "path": str(target),
                        "java_path": java_path,
                        "java_version": java_version,
                        "version": ver,
                        "supports_exclude_paths": supports_exclude_paths(ver),
                        "supports_changed_files": False,
                    }
            else:
                if not java_path or not Path(target).is_file():
                    continue
                ver = _probe_version([java_path, "-jar", str(target)])
                if ver:
                    return {
                        "available": True,
                        "engine": "bsl-ls",
                        "source": source,
                        "mode": "jar",
                        "requires_java": True,
                        "path": str(target),
                        "java_path": java_path,
                        "java_version": java_version,
                        "version": ver,
                        "supports_exclude_paths": supports_exclude_paths(ver),
                        "supports_changed_files": False,
                    }

    return {
        "available": False,
        "engine": None,
        "source": None,
        "mode": None,
        "requires_java": False,
        "path": "",
        "java_path": java_path,
        "java_version": java_version,
        "version": "",
        "supports_exclude_paths": False,
        "supports_changed_files": False,
        "hint": "Run 'onec-bsl-mcp setup' to install native Rust bsl-analyzer (no Java required) or set ONEC_BSL_ANALYZER_EXE / ONEC_BSL_EXE.",
    }


def _platform_key() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "win32"
    if sys_name == "darwin":
        return "darwin"
    return "linux"


def _write_bsl_analyzer_meta(
    target_dir: Path,
    *,
    version: str,
    sha256: str,
    source: str,
    mirror_url: str = "",
) -> Path:
    meta: dict = {
        "version": version,
        "sha256": sha256,
        "source": source,
        "installedAt": datetime.now(timezone.utc).isoformat(),
    }
    if mirror_url:
        meta["mirrorUrl"] = mirror_url
    meta_path = target_dir / "bsl-analyzer-meta.json"
    tmp_meta = target_dir / f"bsl-analyzer-meta.json.tmp-{os.getpid()}"
    try:
        tmp_meta.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp_meta.replace(meta_path)
    except Exception:
        tmp_meta.unlink(missing_ok=True)
        raise
    return meta_path


def _parse_checksums_txt(text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in (text or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            fname = parts[-1].lstrip("*").split("/")[-1]
            mapping[fname] = parts[0].lower()
    return mapping


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def setup_bsl_analyzer(install_dir: Path | None = None, mirror_url: str = "") -> dict:
    """Download native Rust bsl-analyzer-app binary (optional mirror or GitHub Releases) and verify SHA-256."""
    target_dir = (install_dir or default_bsl_analyzer_dir()).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    asset_name = _bsl_analyzer_asset_name()
    dest_path = target_dir / asset_name
    tmp_path = target_dir / f"{asset_name}.tmp"

    effective_mirror = (mirror_url or os.environ.get("ONEC_BSL_MIRROR_URL", "")).strip().rstrip("/")
    mirror_error = ""

    if effective_mirror:
        try:
            manifest_req = urllib.request.Request(
                f"{effective_mirror}/manifest.json",
                headers={"Accept": "application/json", "User-Agent": "onec-bsl-mcp"},
            )
            with urllib.request.urlopen(manifest_req, timeout=20) as m_resp:
                manifest = json.loads(m_resp.read().decode("utf-8"))
            plat_entry = ((manifest.get("files") or {}).get(_platform_key()) or {}) if isinstance(manifest, dict) else {}
            file_name = str(plat_entry.get("fileName") or asset_name)
            expected_sha = str(plat_entry.get("sha256") or "").strip().lower()
            tag = str(manifest.get("version") or "mirror") if isinstance(manifest, dict) else "mirror"
            bin_url = f"{effective_mirror}/{quote(file_name)}"
            dl_req = urllib.request.Request(bin_url, headers={"User-Agent": "onec-bsl-mcp"})
            try:
                with urllib.request.urlopen(dl_req, timeout=300) as dl, tmp_path.open("wb") as out:
                    shutil.copyfileobj(dl, out)
                actual_sha = _sha256_file(tmp_path)
                if expected_sha and actual_sha != expected_sha:
                    raise RuntimeError(
                        f"SHA-256 mismatch for {file_name}: expected {expected_sha}, got {actual_sha}"
                    )
                if os.name != "nt":
                    os.chmod(tmp_path, 0o755)
                tmp_path.replace(dest_path)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise

            meta_path = _write_bsl_analyzer_meta(
                target_dir,
                version=tag,
                sha256=actual_sha,
                source="mirror",
                mirror_url=effective_mirror,
            )
            detected = detect_bsl_engine("bsl-analyzer")
            return {
                "ok": True,
                "engine": "bsl-analyzer",
                "mode": "native",
                "source": "mirror",
                "version": tag,
                "path": str(dest_path),
                "meta_path": str(meta_path),
                "sha256": actual_sha,
                "sha256_verified": bool(expected_sha),
                "detected": detected,
            }
        except RuntimeError as exc:
            if "SHA-256 mismatch" in str(exc):
                raise
            mirror_error = str(exc)
        except Exception as exc:
            mirror_error = str(exc)

    api_url = "https://api.github.com/repos/itrous/bsl-analyzer/releases?per_page=10"
    print("Поиск релиза native Rust bsl-analyzer на GitHub...", file=sys.stderr, flush=True)
    req = urllib.request.Request(
        api_url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "onec-bsl-mcp"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        releases = json.loads(resp.read().decode("utf-8"))
    if not isinstance(releases, list) or not releases:
        raise RuntimeError("GitHub returned no releases for itrous/bsl-analyzer")

    release = next((r for r in releases if not r.get("prerelease")), releases[0])
    tag = str(release.get("tag_name") or "")
    assets = release.get("assets", [])
    bin_asset = next((a for a in assets if str(a.get("name", "")) == asset_name), None)
    if bin_asset is None:
        raise RuntimeError(f"Asset '{asset_name}' not found in itrous/bsl-analyzer release {tag}")

    checksums_asset = next((a for a in assets if str(a.get("name", "")) == "checksums.txt"), None)
    expected_sha = ""
    if checksums_asset is not None:
        cs_req = urllib.request.Request(
            checksums_asset["browser_download_url"],
            headers={"User-Agent": "onec-bsl-mcp"},
        )
        with urllib.request.urlopen(cs_req, timeout=30) as cs_resp:
            cs_map = _parse_checksums_txt(cs_resp.read().decode("utf-8", errors="replace"))
        expected_sha = cs_map.get(asset_name, "")

    print(f"Скачивание {asset_name} ({tag})...", file=sys.stderr, flush=True)
    dl_req = urllib.request.Request(bin_asset["browser_download_url"], headers={"User-Agent": "onec-bsl-mcp"})
    try:
        with urllib.request.urlopen(dl_req, timeout=300) as dl, tmp_path.open("wb") as out:
            shutil.copyfileobj(dl, out)
        actual_sha = _sha256_file(tmp_path)
        if expected_sha and actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 mismatch for {asset_name}: expected {expected_sha}, got {actual_sha}"
            )
        if os.name != "nt":
            os.chmod(tmp_path, 0o755)
        tmp_path.replace(dest_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    meta_path = _write_bsl_analyzer_meta(
        target_dir,
        version=tag,
        sha256=actual_sha,
        source="github",
    )
    detected = detect_bsl_engine("bsl-analyzer")
    result = {
        "ok": True,
        "engine": "bsl-analyzer",
        "mode": "native",
        "source": "github",
        "version": tag,
        "path": str(dest_path),
        "meta_path": str(meta_path),
        "sha256": actual_sha,
        "sha256_verified": bool(expected_sha),
        "detected": detected,
    }
    if mirror_error:
        result["mirror_fallback_reason"] = mirror_error
    return result


def setup_bsl_engine(engine: str = "bsl-analyzer", install_dir: Path | None = None, mirror_url: str = "") -> dict:
    """Install requested BSL engine ('bsl-analyzer' default native Rust, or 'bsl-ls' Java)."""
    clean = (engine or "bsl-analyzer").strip().lower()
    if clean == "bsl-ls":
        return setup_bsl_ls(install_dir=install_dir)
    return setup_bsl_analyzer(install_dir=install_dir, mirror_url=mirror_url)


def setup_bsl_ls(install_dir: Path | None = None) -> dict:
    """Download bsl-language-server (Windows jpackage zip preferred, else -exec.jar) into ~/.onec-ai/tools/bsl-ls."""
    target_dir = (install_dir or default_tools_dir()).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    java_path, java_version = _detect_java()

    api_url = "https://api.github.com/repos/1c-syntax/bsl-language-server/releases?per_page=10"
    print(f"Поиск релиза BSL Language Server на GitHub...", file=sys.stderr, flush=True)
    req = urllib.request.Request(api_url, headers={"Accept": "application/vnd.github+json", "User-Agent": "onec-bsl-mcp"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        releases = json.loads(resp.read().decode("utf-8"))
    if not isinstance(releases, list) or not releases:
        raise RuntimeError("GitHub returned no releases for 1c-syntax/bsl-language-server")

    # On Windows prefer standalone jpackage zip (bundles its own JRE, no system Java needed).
    if os.name == "nt":
        for rel in releases:
            assets = rel.get("assets", [])
            win_zip = next(
                (
                    a
                    for a in assets
                    if str(a.get("name", "")).lower().endswith(".zip")
                    and ("win" in str(a.get("name", "")).lower())
                ),
                None,
            )
            if win_zip is not None:
                tag = str(rel.get("tag_name") or "")
                zip_path = target_dir / win_zip["name"]
                print(f"Скачивание {win_zip['name']} ({tag})...", file=sys.stderr, flush=True)
                dl_req = urllib.request.Request(win_zip["browser_download_url"], headers={"User-Agent": "onec-bsl-mcp"})
                with urllib.request.urlopen(dl_req, timeout=300) as dl, zip_path.open("wb") as out:
                    shutil.copyfileobj(dl, out)
                print(f"Распаковка в {target_dir}...", file=sys.stderr, flush=True)
                with zipfile.ZipFile(zip_path, "r") as zf:
                    zf.extractall(target_dir)
                zip_path.unlink(missing_ok=True)
                detected = detect_bsl_engine()
                return {
                    "ok": True,
                    "mode": "jpackage-zip",
                    "version": tag,
                    "install_dir": str(target_dir),
                    "detected": detected,
                }

    release = next((r for r in releases if not r.get("prerelease")), releases[0])
    tag = str(release.get("tag_name") or "")
    asset = next(
        (
            a
            for a in release.get("assets", [])
            if str(a.get("name", "")).endswith("-exec.jar")
        ),
        None,
    )
    if asset is None:
        raise RuntimeError(f"No -exec.jar asset found in release {tag}")

    jar_path = target_dir / asset["name"]
    dl_req = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": "onec-bsl-mcp"})
    with urllib.request.urlopen(dl_req, timeout=180) as dl, jar_path.open("wb") as out:
        shutil.copyfileobj(dl, out)

    result = {
        "ok": True,
        "mode": "jar",
        "version": tag,
        "jar_path": str(jar_path),
        "java_available": bool(java_path),
        "java_version": java_version,
    }
    if not java_path:
        result["warning"] = "Java 17+ is not in PATH. Install via: winget install EclipseAdoptium.Temurin.21.JRE"
    return result


def _strip_win_extended_prefix(path_str: str) -> str:
    s = str(path_str or "")
    if re.match(r"^\\\\\?\\UNC\\", s, re.IGNORECASE):
        return "\\\\" + s[8:]
    if s.startswith("\\\\?\\") or s.startswith("//?/"):
        s = s[4:]
    return s


def _is_unc_path(path: Path | str) -> bool:
    s = str(path or "").strip()
    if re.match(r"^\\\\\?\\UNC\\", s, re.IGNORECASE):
        return True
    return bool(re.match(r"^\\\\[^?\\]", s)) or bool(re.match(r"^//[^?/]", s))


def _copy_dir_with_limits(
    src_dir: Path,
    dst_dir: Path,
    *,
    max_files: int = UNC_MAX_FILES,
    max_bytes: int = UNC_MAX_BYTES,
) -> tuple[bool, int, int]:
    """Copy directory tree enforcing max_files and max_bytes limits (for UNC staging)."""
    file_count = 0
    byte_count = 0
    skip_names = {".git", "node_modules"}

    for cur_root, dirs, filenames in os.walk(src_dir):
        dirs[:] = [d for d in dirs if d not in skip_names]
        rel_root = Path(cur_root).relative_to(src_dir)
        target_root = dst_dir / rel_root
        target_root.mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            src_file = Path(cur_root) / fname
            try:
                fsize = src_file.stat().st_size
            except OSError:
                continue
            file_count += 1
            byte_count += fsize
            if file_count > max_files or byte_count > max_bytes:
                return False, file_count, byte_count
            shutil.copy2(src_file, target_root / fname)
    return True, file_count, byte_count


def _collect_bsl_files_limited(scan_dir: Path, max_files: int = BSL_SCAN_LIMIT + 1) -> list[Path]:
    """Collect .bsl/.os files recursively up to max_files without traversing heavy/VCS dirs."""
    collected: list[Path] = []
    for cur_root, dirs, filenames in os.walk(scan_dir):
        dirs[:] = sorted(d for d in dirs if d not in _BSL_WALK_SKIP_DIRS)
        for fname in sorted(filenames):
            p = Path(cur_root) / fname
            if p.suffix.casefold() in BSL_SUFFIXES:
                collected.append(p)
                if len(collected) >= max_files:
                    return collected
    return collected


def _is_main_configuration(scan_dir: Path) -> bool:
    """Return True if scan_dir holds a main Configuration.xml (without ConfigurationExtensionPurpose)."""
    cfg_xml = scan_dir / "Configuration.xml"
    if not cfg_xml.is_file():
        return False
    try:
        text = cfg_xml.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return False
    return not bool(_EXT_PURPOSE_RX.search(text))


def _make_blocked_full_config_result(scan_dir: Path, bsl_count: int) -> dict:
    count_text = f"более {BSL_SCAN_LIMIT}" if bsl_count > BSL_SCAN_LIMIT else str(bsl_count)
    return {
        "ok": False,
        "blocked": True,
        "status": "blocked_full_config",
        "check_level": "blocked_full_config",
        "bsl_check_degraded": False,
        "fallback_reason": None,
        "scan_dir": str(scan_dir),
        "checked_files": [],
        "diagnostics": [],
        "error_count": 0,
        "warning_count": 0,
        "error": (
            f"Проверка BSL заблокирована для каталога полной конфигурации ({count_text} .bsl/.os-файлов). "
            "Не запускайте bsl-analyzer на всю конфигурацию."
        ),
        "hint": (
            "Передавайте конкретные .bsl-файлы, каталог отдельного объекта или каталог расширения (CFE), "
            "либо укажите allow_full_config=True."
        ),
    }


def _validate_bsl_syntax_fast(source: str) -> list[dict]:
    """Lightweight clean-room BSL syntax check (string literals, parentheses, block pairs)."""
    clean = str(source or "").lstrip("\ufeff").replace("\r\n", "\n")
    lines = clean.split("\n")
    errors: list[dict] = []

    openers = [
        ("proc", "КонецПроцедуры", re.compile(r"^\s*(?:Асинх\s+|Async\s+)?(?:Процедура|Procedure)\b", re.IGNORECASE)),
        ("func", "КонецФункции", re.compile(r"^\s*(?:Асинх\s+|Async\s+)?(?:Функция|Function)\b", re.IGNORECASE)),
        ("if", "КонецЕсли", re.compile(r"^\s*(?:Если|If)\b", re.IGNORECASE)),
        ("loop", "КонецЦикла", re.compile(r"^\s*(?:Для|Пока|For|While)\b.*\b(?:Цикл|Do)\b", re.IGNORECASE)),
        ("try", "КонецПопытки", re.compile(r"^\s*(?:Попытка|Try)\b", re.IGNORECASE)),
    ]
    closers = [
        ("proc", re.compile(r"^\s*(?:КонецПроцедуры|EndProcedure)\b", re.IGNORECASE)),
        ("func", re.compile(r"^\s*(?:КонецФункции|EndFunction)\b", re.IGNORECASE)),
        ("if", re.compile(r"^\s*(?:КонецЕсли|EndIf)\b", re.IGNORECASE)),
        ("loop", re.compile(r"^\s*(?:КонецЦикла|EndDo)\b", re.IGNORECASE)),
        ("try", re.compile(r"^\s*(?:КонецПопытки|EndTry)\b", re.IGNORECASE)),
    ]

    block_stack: list[tuple[str, str, int]] = []
    in_multiline_string = False
    paren_balance = 0
    last_open_paren_line = 0

    for idx, raw_line in enumerate(lines, start=1):
        in_str = in_multiline_string
        code_chars: list[str] = []
        i = 0
        n = len(raw_line)
        while i < n:
            ch = raw_line[i]
            if in_str:
                if ch == '"':
                    if i + 1 < n and raw_line[i + 1] == '"':
                        i += 2
                        continue
                    in_str = False
                i += 1
                continue
            if ch == "/" and i + 1 < n and raw_line[i + 1] == "/":
                break
            if ch == '"':
                in_str = True
                i += 1
                continue
            code_chars.append(ch)
            if ch == "(":
                if paren_balance == 0:
                    last_open_paren_line = idx
                paren_balance += 1
            elif ch == ")":
                paren_balance -= 1
                if paren_balance < 0:
                    errors.append(
                        {
                            "line": idx,
                            "code": "BSL_UNMATCHED_PAREN",
                            "severity": "Error",
                            "message": "Лишняя закрывающая круглая скобка ')'.",
                        }
                    )
                    paren_balance = 0
            i += 1
        in_multiline_string = in_str
        code_only = "".join(code_chars)

        if re.match(r"^\s*[#&]", code_only):
            continue

        for kind, close_kw, op_rx in openers:
            if op_rx.search(code_only):
                rest = op_rx.sub("", code_only, count=1)
                if not any(cl_kind == kind and cl_rx.search(rest) for cl_kind, cl_rx in closers):
                    block_stack.append((kind, close_kw, idx))
                break

        for cl_kind, cl_rx in closers:
            if cl_rx.search(code_only):
                if not block_stack:
                    errors.append(
                        {
                            "line": idx,
                            "code": "BSL_UNEXPECTED_CLOSER",
                            "severity": "Error",
                            "message": f"Лишний закрывающий оператор на строке {idx} без открывающего блока.",
                        }
                    )
                elif block_stack[-1][0] != cl_kind:
                    _, exp_close, open_line = block_stack.pop()
                    errors.append(
                        {
                            "line": idx,
                            "code": "BSL_MISMATCHED_BLOCK",
                            "severity": "Error",
                            "message": f"Несоответствие блоков: открыт блок на строке {open_line} (ожидалось {exp_close}).",
                        }
                    )
                else:
                    block_stack.pop()
                break

    if in_multiline_string:
        errors.append(
            {
                "line": len(lines),
                "code": "BSL_UNCLOSED_STRING",
                "severity": "Error",
                "message": "Незакрытый строковый литерал в конце модуля.",
            }
        )
    if paren_balance > 0:
        err_line = last_open_paren_line or len(lines)
        errors.append(
            {
                "line": err_line,
                "code": "BSL_UNCLOSED_PAREN",
                "severity": "Error",
                "message": f"Незакрытая круглая скобка '(' (строка {err_line}).",
            }
        )
    for _, exp_close, open_line in block_stack:
        errors.append(
            {
                "line": open_line,
                "code": "BSL_UNCLOSED_BLOCK",
                "severity": "Error",
                "message": f"Незакрытый блок (строка {open_line}): отсутствует {exp_close}.",
            }
        )

    return errors


def _detect_snippet_mode(code: str) -> str:
    """Auto-detect whether a standalone snippet is raw 1C query text ('query') or BSL code ('bsl')."""
    normalized = str(code or "").lstrip("\ufeff").replace("\r\n", "\n")
    without_comments = "\n".join(
        line for line in normalized.split("\n") if not re.match(r"^\s*//", line)
    ).strip()
    if not without_comments:
        return "bsl"
    if re.search(
        r"(?:^|\n)\s*(?:&(?:НаСервере|НаКлиенте|НаСервереБезКонтекста|НаКлиентеНаСервереБезКонтекста|"
        r"Перед|После|Вместо|ИзменениеИКонтроль)\b|#(?:Область|Region|Если|If)\b|"
        r"(?:Процедура|Функция|Procedure|Function|КонецПроцедуры|КонецФункции|EndProcedure|EndFunction)\b)",
        without_comments,
        re.IGNORECASE,
    ) or re.search(r"Запрос\.Текст\s*=|Новый\s+Запрос\b", without_comments, re.IGNORECASE):
        return "bsl"
    if re.match(
        r"^(?:ВЫБРАТЬ|SELECT|ПОМЕСТИТЬ|УНИЧТОЖИТЬ|DROP)(?:$|[^A-Za-zА-Яа-яЁё0-9_])",
        without_comments,
        re.IGNORECASE,
    ):
        return "query"
    return "bsl"


def _wrap_query_for_bsl_analyzer(query_text: str) -> dict:
    clean = str(query_text or "").lstrip("\ufeff").replace("\r\n", "\n")
    raw_lines = clean.split("\n")
    query_lines: list[str] = []
    for idx, line in enumerate(raw_lines):
        escaped = line.replace('"', '""')
        query_lines.append(f'\t\t"{escaped}' if idx == 0 else f"\t\t|{escaped}")
    query_lines[-1] += '";'
    header_lines = [
        "#Область СлужебныеПроцедурыИФункции",
        "",
        "// Проверка текста запроса 1С.",
        "//",
        "// Возвращаемое значение:",
        "//  Запрос - проверенный объект запроса.",
        "Функция ПроверкаЗапроса() Экспорт",
        "\tЗапрос = Новый Запрос;",
        "\tЗапрос.Текст =",
    ]
    footer_lines = [
        "\tВозврат Запрос;",
        "КонецФункции",
        "",
        "#КонецОбласти",
        "",
    ]
    return {
        "source": "\r\n".join(header_lines + query_lines + footer_lines),
        "line_offset": len(header_lines),
        "input_line_count": len(raw_lines),
        "wrapped": True,
    }


def _wrap_bsl_fragment_for_bsl_analyzer(bsl_text: str) -> dict:
    clean = str(bsl_text or "").lstrip("\ufeff").replace("\r\n", "\n")
    raw_lines = clean.split("\n")
    has_routine = bool(
        re.search(
            r"(?:^|\n)\s*(?:Асинх\s+|Async\s+)?(?:Процедура|Функция|Procedure|Function)\s+[A-Za-zА-Яа-яЁё_]",
            clean,
            re.IGNORECASE,
        )
    )
    if has_routine:
        return {
            "source": clean.replace("\n", "\r\n") + "\r\n",
            "line_offset": 0,
            "input_line_count": len(raw_lines),
            "wrapped": False,
        }
    header_lines = [
        "#Область СлужебныеПроцедурыИФункции",
        "",
        "// Проверка фрагмента BSL.",
        "Процедура ПроверкаФрагмента() Экспорт",
    ]
    footer_lines = [
        "КонецПроцедуры",
        "",
        "#КонецОбласти",
        "",
    ]
    return {
        "source": "\r\n".join(header_lines + raw_lines + footer_lines),
        "line_offset": len(header_lines),
        "input_line_count": len(raw_lines),
        "wrapped": True,
    }


def check_bsl_snippet(
    code: str,
    *,
    mode: str = "auto",
    configuration_root: str = "",
    include_hints: bool = False,
    timeout_sec: int = 30,
) -> dict:
    """Check a standalone BSL code snippet or 1C query text using bsl-analyzer (with syntax fallback)."""
    raw_code = str(code or "")
    if not raw_code.strip():
        empty_err = {
            "line": 1,
            "code": "EMPTY_SNIPPET",
            "severity": "Error",
            "message": "Пустой фрагмент кода или текста запроса.",
        }
        return {
            "ok": False,
            "mode": "bsl",
            "wrapped": False,
            "check_level": "full",
            "bsl_check_degraded": False,
            "fallback_reason": None,
            "error": "Передан пустой текст запроса или BSL-кода.",
            "error_count": 1,
            "warning_count": 0,
            "errors": [empty_err],
            "warnings": [],
            "diagnostics": [empty_err],
        }

    req_mode = str(mode or "auto").strip().lower()
    effective_mode = req_mode if req_mode in {"query", "bsl"} else _detect_snippet_mode(raw_code)
    prepared = (
        _wrap_query_for_bsl_analyzer(raw_code)
        if effective_mode == "query"
        else _wrap_bsl_fragment_for_bsl_analyzer(raw_code)
    )
    line_offset = int(prepared["line_offset"])
    input_line_count = int(prepared["input_line_count"])

    def _fast_fallback(warning_msg: str, fallback_reason: str, check_level: str) -> dict:
        fast_errs = _validate_bsl_syntax_fast(prepared["source"])
        mapped_errs = [
            {
                "line": max(1, min(input_line_count, int(e["line"]) - line_offset)),
                "code": e["code"],
                "severity": "Error",
                "message": e["message"],
            }
            for e in fast_errs
        ]
        return {
            "ok": len(mapped_errs) == 0,
            "mode": effective_mode,
            "wrapped": prepared["wrapped"],
            "engine": "fast_syntax_fallback",
            "check_level": check_level,
            "bsl_check_degraded": True,
            "fallback_reason": fallback_reason,
            "metadata_checked": False,
            "skipped_metadata_checks": 0,
            "error_count": len(mapped_errs),
            "warning_count": 0,
            "errors": mapped_errs,
            "warnings": [],
            "diagnostics": mapped_errs,
            "warning": warning_msg,
        }

    engine = detect_bsl_engine("bsl-analyzer")
    if not engine.get("available") or engine.get("engine") != "bsl-analyzer":
        return _fast_fallback(
            "Локальный Rust bsl-analyzer не найден — выполнена только базовая проверка скобок и блоков.",
            "binary_missing",
            "syntax_only",
        )

    cfg_root_path: Path | None = None
    if configuration_root.strip():
        cand = Path(configuration_root.strip()).resolve()
        if (cand / "Configuration.xml").is_file():
            cfg_root_path = cand

    with tempfile.TemporaryDirectory(prefix="onec_bsl_snippet_") as tmp_str:
        tmp_dir = Path(tmp_str)
        snippet_path = tmp_dir / "Snippet.bsl"
        snippet_path.write_text(prepared["source"], encoding="utf-8-sig")

        def _invoke(use_cfg: bool) -> tuple[bool, list[dict], str]:
            extra_args = ["--configuration-root", str(cfg_root_path)] if (use_cfg and cfg_root_path) else []
            try:
                items, _ = _run_bsl_analyzer_process(
                    engine,
                    tmp_dir,
                    None,
                    timeout_sec,
                    extra_args=extra_args,
                )
                return True, items, ""
            except Exception as exc:
                return False, [], str(exc)

        metadata_checked = cfg_root_path is not None
        ok_run, items, err_msg = _invoke(metadata_checked)
        if not ok_run and metadata_checked:
            metadata_checked = False
            ok_run, items, err_msg = _invoke(False)
        if not ok_run:
            return _fast_fallback(
                f"Запуск bsl-analyzer завершился ошибкой ({err_msg}) — выполнен базовый синтаксический фолбэк.",
                "analyzer_failed",
                "degraded",
            )

    errors: list[dict] = []
    warnings: list[dict] = []
    hints: list[dict] = []
    skipped_metadata_checks = 0

    for item in items:
        for d in item.get("diagnostics") or []:
            code_id = str(d.get("code") or "")
            sev = str(d.get("severity") or "Warning")
            sev_lower = sev.lower()
            is_syntax_or_query = bool(_SYNTAX_OR_QUERY_ERR_RX.search(code_id))
            rng = d.get("range") or {}
            start = rng.get("start") or {}
            raw_line = int(start.get("line", 0) or 0) + 1
            raw_col = int(start.get("character", 0) or 0) + 1

            if prepared["wrapped"]:
                if raw_line <= line_offset:
                    continue
                if raw_line > line_offset + input_line_count and not is_syntax_or_query:
                    continue

            if not include_hints and code_id in SNIPPET_STRUCTURAL_NOISE_CODES:
                continue
            if not metadata_checked and code_id == "QueryToMissingMetadata":
                skipped_metadata_checks += 1
                continue

            mapped_line = (
                max(1, min(input_line_count, raw_line - line_offset))
                if prepared["wrapped"]
                else raw_line
            )
            diag_entry = {
                "line": mapped_line,
                "column": raw_col,
                "code": code_id,
                "severity": sev,
                "message": str(d.get("message") or ""),
            }
            if sev_lower in {"blocker", "critical", "major", "error"} or is_syntax_or_query:
                errors.append(diag_entry)
            elif sev_lower == "warning":
                warnings.append(diag_entry)
            elif include_hints:
                hints.append(diag_entry)

    out: dict = {
        "ok": len(errors) == 0,
        "mode": effective_mode,
        "wrapped": prepared["wrapped"],
        "engine": "bsl-analyzer",
        "engine_version": engine.get("version", ""),
        "check_level": "full",
        "bsl_check_degraded": False,
        "fallback_reason": None,
        "metadata_checked": metadata_checked,
        "skipped_metadata_checks": skipped_metadata_checks,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
        "diagnostics": errors + warnings + hints,
    }
    if include_hints:
        out["hints"] = hints
    return out


def _uri_to_path(uri_str: str) -> Path:
    parsed = urlsplit(uri_str)
    if parsed.scheme != "file":
        return Path(_strip_win_extended_prefix(uri_str))
    p = unquote(parsed.path)
    if os.name == "nt" and re.match(r"^/[A-Za-z]:/", p):
        p = p[1:]
    return Path(_strip_win_extended_prefix(p)).resolve()


def _parse_bsl_analyzer_jsonl(stdout: str) -> list[dict]:
    """Convert bsl-analyzer --format jsonl events to canonical fileinfos list."""
    items: list[dict] = []
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict) or ev.get("type") != "file":
            continue
        file_path = _strip_win_extended_prefix(ev.get("path", ""))
        diags_out: list[dict] = []
        for d in ev.get("diagnostics") or []:
            if not isinstance(d, dict):
                continue
            diags_out.append(
                {
                    "code": d.get("code", ""),
                    "severity": d.get("severity", ""),
                    "message": d.get("message", ""),
                    "range": {
                        "start": {
                            "line": int(d.get("start_line", 0) or 0),
                            "character": int(d.get("start_column", 0) or 0),
                        },
                        "end": {
                            "line": int(d.get("end_line", 0) or 0),
                            "character": int(d.get("end_column", 0) or 0),
                        },
                    },
                }
            )
        items.append({"path": file_path, "diagnostics": diags_out})
    return items


def _run_bsl_analyzer_process(
    engine: dict,
    source_root: Path,
    changed_rel_files: list[str] | None,
    timeout_sec: int,
    *,
    extra_args: list[str] | None = None,
) -> tuple[list[dict], str]:
    cmd = [
        engine["path"],
        "analyze",
        "-s",
        str(source_root),
        "--format",
        "jsonl",
        "-q",
    ]
    if changed_rel_files:
        cmd.extend(["--changed-files", ",".join(changed_rel_files)])
    if extra_args:
        cmd.extend(extra_args)

    proc = subprocess.run(
        cmd,
        cwd=str(source_root),
        env=dict(os.environ),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
    )
    if proc.returncode != 0:
        if "{" in (proc.stdout or ""):
            parsed = _parse_bsl_analyzer_jsonl(proc.stdout or "")
            if parsed:
                return parsed, engine["version"]
        combined_log = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        raise RuntimeError(f"bsl-analyzer exited with code {proc.returncode}:\n{combined_log[-1000:]}")
    return _parse_bsl_analyzer_jsonl(proc.stdout or ""), engine["version"]


def _has_valid_configuration_root(source_root: Path) -> bool:
    cfg_xml = source_root / "Configuration.xml"
    if cfg_xml.is_file():
        try:
            head = cfg_xml.read_text(encoding="utf-8-sig", errors="replace")[:4096]
            return "<Configuration" in head
        except OSError:
            return False
    return (source_root / "src" / "Configuration" / "Configuration.mdo").is_file()


def _run_bsl_process(
    engine: dict,
    source_root: Path,
    exclude_paths: list[str] | None,
    heap_mb: int,
    timeout_sec: int,
) -> tuple[list[dict], str]:
    with tempfile.TemporaryDirectory(prefix="onec_bsl_") as tmp_str:
        tmp = Path(tmp_str)
        work_dir = tmp / "work"
        reports_dir = tmp / "reports"
        work_dir.mkdir()
        reports_dir.mkdir()

        cfg: dict = {
            "language": "ru",
            "sendErrors": "never",
            "diagnostics": {"mode": "on", "skipSupport": "never"},
        }
        if _has_valid_configuration_root(source_root):
            cfg["configurationRoot"] = str(source_root)
        if exclude_paths:
            cfg["excludePaths"] = exclude_paths

        cfg_path = tmp / "engine.json"
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

        env = {
            k: v
            for k, v in os.environ.items()
            if not k.upper().startswith(("JAVA_", "JDK_", "_JAVA_", "SPRING_", "BSL"))
        }
        env["_JAVA_OPTIONS"] = (
            f"-Xmx{heap_mb}m -XX:ActiveProcessorCount=2 "
            "-Dspring.main.web-application-type=none -Dserver.address=127.0.0.1 -Dserver.port=0"
        )

        base_cmd = (
            [engine["path"]]
            if engine["mode"] == "exe"
            else [engine["java_path"], "-jar", engine["path"]]
        )
        cmd = base_cmd + [
            "analyze",
            "-s",
            str(source_root),
            "-w",
            str(work_dir),
            "-c",
            str(cfg_path),
            "-o",
            str(reports_dir),
            "-r",
            "json",
        ]

        proc = subprocess.run(
            cmd,
            cwd=str(work_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        combined_log = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for line in combined_log.splitlines():
            if _ENGINE_FATAL_RX.search(line):
                raise RuntimeError(f"BSL LS engine fatal error: {line.strip()}")
        if proc.returncode != 0:
            exc_lines = [ln for ln in combined_log.splitlines() if "Exception" in ln or "Caused by" in ln][:8]
            snippet = "\n".join(exc_lines) if exc_lines else combined_log[-1000:]
            raise RuntimeError(f"BSL LS exited with code {proc.returncode}:\n{snippet}")

        report_file = reports_dir / "bsl-json.json"
        if not report_file.is_file():
            raise RuntimeError("BSL LS did not produce bsl-json.json")

        items = list(iter_fileinfos(report_file))
        return items, engine["version"]


def _format_output_path(orig: Path, root: Path) -> str:
    try:
        if orig.is_relative_to(root):
            return orig.relative_to(root).as_posix()
    except ValueError:
        pass
    return str(orig)


def _append_fast_syntax_diagnostics(
    group_files: list[Path],
    root: Path,
    checked_rel: list[str],
    all_diagnostics: list[dict],
    severity_filter: set[str] | None,
) -> None:
    for p in group_files:
        rel_out = _format_output_path(p, root)
        checked_rel.append(rel_out)
        try:
            src = p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        for err in _validate_bsl_syntax_fast(src):
            sev = err.get("severity", "Error")
            if severity_filter and sev not in severity_filter:
                continue
            line_0 = max(0, int(err.get("line", 1)) - 1)
            all_diagnostics.append(
                {
                    "path": rel_out,
                    "code": err.get("code", "BSL_SYNTAX"),
                    "severity": sev,
                    "message": err.get("message", ""),
                    "range": {
                        "start": {"line": line_0, "character": 0},
                        "end": {"line": line_0, "character": 0},
                    },
                }
            )


def _append_analyzer_items(
    items: list[dict],
    lookup_map: dict[Path, Path],
    root: Path,
    checked_rel: list[str],
    all_diagnostics: list[dict],
    severity_filter: set[str] | None,
) -> None:
    for item in items:
        raw_item_path = _strip_win_extended_prefix(item.get("path", ""))
        if not raw_item_path:
            continue
        item_path = Path(raw_item_path)
        orig = lookup_map.get(item_path)
        if orig is None:
            try:
                orig = lookup_map.get(item_path.resolve())
            except OSError:
                orig = None
        if orig is None:
            continue
        rel_out = _format_output_path(orig, root)
        checked_rel.append(rel_out)
        for d in item.get("diagnostics", []):
            sev = d.get("severity", "")
            if severity_filter and sev not in severity_filter and d.get("code") != "ParseError":
                continue
            all_diagnostics.append(
                {
                    "path": rel_out,
                    "code": d.get("code", ""),
                    "severity": sev,
                    "message": d.get("message", ""),
                    "range": d.get("range", {}),
                }
            )


def run_bsl_check(
    files: list[str],
    project_root: Path,
    *,
    severity_filter: set[str] | None = None,
    heap_mb: int | None = None,
    timeout_sec: int = 180,
    allow_full_config: bool = False,
) -> dict:
    """Run BSL Analyzer / BSL LS on .bsl/.os files or directories with full-config guard and UNC staging."""
    root = project_root if _is_unc_path(project_root) else project_root.resolve()
    if not files:
        return {
            "ok": True,
            "status": "not_needed",
            "check_level": "full",
            "bsl_check_degraded": False,
            "fallback_reason": None,
            "checked_files": [],
            "diagnostics": [],
            "error_count": 0,
            "warning_count": 0,
        }

    resolved_files: list[Path] = []
    seen_files: set[str] = set()

    def _add_file(path_obj: Path) -> None:
        key = str(path_obj).lower() if os.name == "nt" else str(path_obj)
        if key not in seen_files:
            seen_files.add(key)
            resolved_files.append(path_obj)

    for f in files:
        raw_f = str(f or "").strip()
        if not raw_f:
            continue
        p_raw = Path(raw_f)
        if _is_unc_path(raw_f):
            p = p_raw
        elif not p_raw.is_absolute():
            p = (root / p_raw) if _is_unc_path(root) else (root / p_raw).resolve()
        else:
            p = p_raw.resolve()

        if p.is_dir():
            found = _collect_bsl_files_limited(p, BSL_SCAN_LIMIT + 1)
            if not allow_full_config:
                is_main = _is_main_configuration(p)
                if len(found) > BSL_SCAN_LIMIT or (is_main and len(found) > BSL_MAIN_CONFIG_LIMIT):
                    return _make_blocked_full_config_result(p, len(found))
            for item_p in found:
                _add_file(item_p if _is_unc_path(item_p) else item_p.resolve())
        elif p.is_file() and p.suffix.casefold() == ".xml":
            if p.name.lower() == "configuration.xml":
                scan_dir = p.parent
            else:
                sibling = p.parent / p.stem
                scan_dir = sibling if sibling.is_dir() else p.parent
            found = _collect_bsl_files_limited(scan_dir, BSL_SCAN_LIMIT + 1)
            if not allow_full_config:
                is_main = _is_main_configuration(scan_dir)
                if len(found) > BSL_SCAN_LIMIT or (is_main and len(found) > BSL_MAIN_CONFIG_LIMIT):
                    return _make_blocked_full_config_result(scan_dir, len(found))
            for item_p in found:
                _add_file(item_p if _is_unc_path(item_p) else item_p.resolve())
        elif p.is_file() and p.suffix.casefold() in BSL_SUFFIXES:
            _add_file(p)

    if not resolved_files:
        return {
            "ok": True,
            "status": "not_needed",
            "check_level": "full",
            "bsl_check_degraded": False,
            "fallback_reason": None,
            "checked_files": [],
            "diagnostics": [],
            "error_count": 0,
            "warning_count": 0,
        }

    # Group files by configuration root (and enforce full-config scan guard before spawning engine)
    by_cfg: dict[Path | None, list[Path]] = {}
    for p in resolved_files:
        cfg_root = find_configuration_root(p, stop_root=root)
        by_cfg.setdefault(cfg_root, []).append(p)

    if not allow_full_config:
        if len(resolved_files) > BSL_SCAN_LIMIT:
            return _make_blocked_full_config_result(root, len(resolved_files))
        for cfg_root, group_files in by_cfg.items():
            if cfg_root is not None and _is_main_configuration(cfg_root) and len(group_files) > BSL_MAIN_CONFIG_LIMIT:
                return _make_blocked_full_config_result(cfg_root, len(group_files))

    engine = detect_bsl_engine()
    if not engine["available"]:
        return {
            "ok": False,
            "status": "unavailable",
            "check_level": "degraded",
            "bsl_check_degraded": True,
            "fallback_reason": "binary_missing",
            "error": engine.get("hint", "BSL Analyzer / BSL Language Server not found"),
            "checked_files": sorted({_format_output_path(p, root) for p in resolved_files}),
            "error_count": 0,
            "warning_count": 0,
            "diagnostics": [],
        }

    eff_heap = heap_mb or int(os.environ.get("ONEC_BSL_HEAP_MB", "768"))

    all_diagnostics: list[dict] = []
    checked_rel: list[str] = []
    warnings_meta: list[str] = []
    metadata_context = "configuration"
    bsl_check_degraded = False
    check_level = "full"
    fallback_reason: str | None = None

    for cfg_root, group_files in by_cfg.items():
        use_isolated = cfg_root is None
        exclude_paths: list[str] | None = None

        # Guarantee all requested files appear in checked_files even when 0 diagnostics are emitted.
        for p in group_files:
            checked_rel.append(_format_output_path(p, root))

        if engine.get("engine") == "bsl-analyzer":
            needs_unc_staging = (
                _is_unc_path(root)
                or (cfg_root is not None and _is_unc_path(cfg_root))
                or any(_is_unc_path(p) for p in group_files)
            )
            if needs_unc_staging:
                unc_tmp = Path(tempfile.mkdtemp(prefix="onec_bsl_unc_"))
                try:
                    if cfg_root is not None:
                        ok_copy, _, _ = _copy_dir_with_limits(
                            cfg_root, unc_tmp, max_files=UNC_MAX_FILES, max_bytes=UNC_MAX_BYTES
                        )
                        if not ok_copy:
                            bsl_check_degraded = True
                            check_level = "syntax_only"
                            fallback_reason = "unc_limit_exceeded"
                            warnings_meta.append(
                                "UNC directory exceeded local staging limit (500 files / 50 MB); "
                                "performed clean-room syntax fallback."
                            )
                            _append_fast_syntax_diagnostics(
                                group_files, root, checked_rel, all_diagnostics, severity_filter
                            )
                            continue
                        selected_rel = [p.relative_to(cfg_root).as_posix() for p in group_files]
                        stage_map: dict[Path, Path] = {}
                        for p in group_files:
                            staged_p = unc_tmp / p.relative_to(cfg_root)
                            stage_map[staged_p] = p
                            try:
                                stage_map[staged_p.resolve()] = p
                            except OSError:
                                pass
                        try:
                            items, _ = _run_bsl_analyzer_process(engine, unc_tmp, selected_rel, timeout_sec)
                            _append_analyzer_items(
                                items, stage_map, root, checked_rel, all_diagnostics, severity_filter
                            )
                        except Exception as exc:
                            bsl_check_degraded = True
                            check_level = "degraded"
                            fallback_reason = "analyzer_failed"
                            warnings_meta.append(f"bsl-analyzer failed on UNC stage ({exc}); performed syntax fallback.")
                            _append_fast_syntax_diagnostics(
                                group_files, root, checked_rel, all_diagnostics, severity_filter
                            )
                    else:
                        if metadata_context == "configuration":
                            metadata_context = "isolated-files"
                        total_bytes = 0
                        exceeded = len(group_files) > UNC_MAX_FILES
                        stage_map = {}
                        if not exceeded:
                            for idx_f, p in enumerate(group_files):
                                try:
                                    fsize = p.stat().st_size
                                except OSError:
                                    fsize = 0
                                total_bytes += fsize
                                if total_bytes > UNC_MAX_BYTES:
                                    exceeded = True
                                    break
                                try:
                                    rel = p.relative_to(root) if p.is_relative_to(root) else Path(f"{idx_f}_{p.name}")
                                except ValueError:
                                    rel = Path(f"{idx_f}_{p.name}")
                                dst = unc_tmp / rel
                                dst.parent.mkdir(parents=True, exist_ok=True)
                                shutil.copy2(p, dst)
                                stage_map[dst] = p
                                try:
                                    stage_map[dst.resolve()] = p
                                except OSError:
                                    pass
                        if exceeded:
                            bsl_check_degraded = True
                            check_level = "syntax_only"
                            fallback_reason = "unc_limit_exceeded"
                            warnings_meta.append(
                                "UNC files exceeded local staging limit (500 files / 50 MB); "
                                "performed clean-room syntax fallback."
                            )
                            _append_fast_syntax_diagnostics(
                                group_files, root, checked_rel, all_diagnostics, severity_filter
                            )
                            continue
                        try:
                            items, _ = _run_bsl_analyzer_process(engine, unc_tmp, None, timeout_sec)
                            _append_analyzer_items(
                                items, stage_map, root, checked_rel, all_diagnostics, severity_filter
                            )
                        except Exception as exc:
                            bsl_check_degraded = True
                            check_level = "degraded"
                            fallback_reason = "analyzer_failed"
                            warnings_meta.append(f"bsl-analyzer failed on UNC stage ({exc}); performed syntax fallback.")
                            _append_fast_syntax_diagnostics(
                                group_files, root, checked_rel, all_diagnostics, severity_filter
                            )
                finally:
                    shutil.rmtree(unc_tmp, ignore_errors=True)
                continue

            if use_isolated:
                if metadata_context == "configuration":
                    metadata_context = "isolated-files"
                with tempfile.TemporaryDirectory(prefix="onec_bsl_iso_") as iso_str:
                    iso_root = Path(iso_str)
                    iso_map: dict[Path, Path] = {}
                    for p in group_files:
                        rel = p.relative_to(root) if p.is_relative_to(root) else Path(p.name)
                        dst = iso_root / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(p, dst)
                        iso_map[dst.resolve()] = p
                    try:
                        items, _ = _run_bsl_analyzer_process(engine, iso_root, None, timeout_sec)
                        _append_analyzer_items(
                            items, iso_map, root, checked_rel, all_diagnostics, severity_filter
                        )
                    except Exception as exc:
                        bsl_check_degraded = True
                        check_level = "degraded"
                        fallback_reason = "analyzer_failed"
                        warnings_meta.append(f"bsl-analyzer failed ({exc}); performed syntax fallback.")
                        _append_fast_syntax_diagnostics(
                            group_files, root, checked_rel, all_diagnostics, severity_filter
                        )
            else:
                assert cfg_root is not None
                selected_rel = [p.relative_to(cfg_root).as_posix() for p in group_files]
                wanted = {p.resolve(): p for p in group_files}
                try:
                    items, _ = _run_bsl_analyzer_process(engine, cfg_root, selected_rel, timeout_sec)
                    _append_analyzer_items(
                        items, wanted, root, checked_rel, all_diagnostics, severity_filter
                    )
                except Exception as exc:
                    bsl_check_degraded = True
                    check_level = "degraded"
                    fallback_reason = "analyzer_failed"
                    warnings_meta.append(f"bsl-analyzer failed ({exc}); performed syntax fallback.")
                    _append_fast_syntax_diagnostics(
                        group_files, root, checked_rel, all_diagnostics, severity_filter
                    )
            continue

        if cfg_root is not None:
            all_bsl = [
                p.relative_to(cfg_root).as_posix()
                for p in cfg_root.rglob("*")
                if p.is_file() and p.suffix.casefold() in BSL_SUFFIXES
            ]
            selected_rel = [p.relative_to(cfg_root).as_posix() for p in group_files]
            if engine["supports_exclude_paths"]:
                try:
                    exclude_paths = scope_exclusions(all_bsl, selected_rel)
                except ValueError:
                    use_isolated = True
            elif len(all_bsl) > 200:
                use_isolated = True
                metadata_context = "isolated-files"
                warnings_meta.append(
                    f"BSL LS {engine['version']} does not support excludePaths and config has {len(all_bsl)} files; "
                    "running on isolated file copies without full metadata context. Upgrade to >= 1.1.0-rc.7."
                )

        if use_isolated:
            if metadata_context == "configuration":
                metadata_context = "isolated-files"
            with tempfile.TemporaryDirectory(prefix="onec_bsl_iso_") as iso_str:
                iso_root = Path(iso_str)
                iso_map: dict[Path, Path] = {}
                for p in group_files:
                    rel = p.relative_to(root) if p.is_relative_to(root) else Path(p.name)
                    dst = iso_root / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, dst)
                    iso_map[dst.resolve()] = p
                items, _ = _run_bsl_process(engine, iso_root, None, eff_heap, timeout_sec)
                for item in items:
                    orig = iso_map.get(_uri_to_path(item.get("path", "")))
                    if orig is None:
                        continue
                    rel_out = _format_output_path(orig, root)
                    checked_rel.append(rel_out)
                    for d in item.get("diagnostics", []):
                        sev = d.get("severity", "")
                        if severity_filter and sev not in severity_filter and d.get("code") != "ParseError":
                            continue
                        all_diagnostics.append(
                            {
                                "path": rel_out,
                                "code": d.get("code", ""),
                                "severity": sev,
                                "message": d.get("message", ""),
                                "range": d.get("range", {}),
                            }
                        )
        else:
            assert cfg_root is not None
            wanted = {p.resolve(): p for p in group_files}
            items, _ = _run_bsl_process(engine, cfg_root, exclude_paths, eff_heap, timeout_sec)
            for item in items:
                resolved_item = _uri_to_path(item.get("path", ""))
                orig = wanted.get(resolved_item)
                if orig is None:
                    continue
                rel_out = _format_output_path(orig, root)
                checked_rel.append(rel_out)
                for d in item.get("diagnostics", []):
                    sev = d.get("severity", "")
                    if severity_filter and sev not in severity_filter and d.get("code") != "ParseError":
                        continue
                    all_diagnostics.append(
                        {
                            "path": rel_out,
                            "code": d.get("code", ""),
                            "severity": sev,
                            "message": d.get("message", ""),
                            "range": d.get("range", {}),
                        }
                    )

    checked_unique = sorted(set(checked_rel))
    err_cnt = sum(1 for d in all_diagnostics if d["severity"] == "Error" or d["code"] == "ParseError")
    warn_cnt = sum(1 for d in all_diagnostics if d["severity"] == "Warning")
    return {
        "ok": err_cnt == 0,
        "status": "failed" if err_cnt > 0 else "passed",
        "check_level": check_level,
        "bsl_check_degraded": bsl_check_degraded,
        "fallback_reason": fallback_reason,
        "engine": engine.get("engine", "bsl-ls"),
        "engine_version": engine["version"],
        "metadata_context": metadata_context,
        "checked_files": checked_unique,
        "error_count": err_cnt,
        "warning_count": warn_cnt,
        "diagnostics": all_diagnostics,
        **({"warnings": warnings_meta} if warnings_meta else {}),
    }
