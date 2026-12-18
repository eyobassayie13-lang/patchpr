"""Safe disposable workspace preparation, quotas, dependency policy, and symlink containment (ADR-002)."""

import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse
from typing import Any, Optional

from patchpr.models import (
    DependencyPrepResult,
    WorkspaceQuotaExceededError,
    validate_https_url_syntax,
)
from patchpr.sandbox.executor import (
    CONTAINER_UID_GID,
    CONTAINER_WORKSPACE,
    DEFAULT_DOCKER_IMAGE,
)

DEFAULT_MAX_REPO_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_CLONE_MB = 100
DEFAULT_MAX_FILE_COUNT = 10_000
DEFAULT_MAX_WORKSPACE_BYTES = 300 * 1024 * 1024
DEFAULT_MAX_WORKSPACE_LIFETIME_SECONDS = 600

IGNORED_WORKSPACE_NAMES = frozenset({
    ".git",
    "venv",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
})

_UNSUPPORTED_DEPENDENCY_FILES: tuple[tuple[str, str], ...] = (
    ("yarn.lock", "yarn"),
    ("pnpm-lock.yaml", "pnpm"),
    ("bun.lockb", "bun"),
    ("bun.lock", "bun"),
    ("poetry.lock", "poetry"),
    ("Pipfile.lock", "pipenv"),
    ("Pipfile", "pipenv"),
    ("environment.yml", "conda"),
    ("environment.yaml", "conda"),
    ("uv.lock", "uv"),
)

_SPECIFIER = r"(?:===|==|!=|~=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+"
# A PyPI requirement: name, optional extras, optional version specifiers, optional environment
# marker (`requests>=2.31,<3`, `uvicorn[standard]~=0.30`, `audioop-lts; python_version>='3.13'`).
# Never a URL, path, VCS reference, `name @ url` or pip option.
_MARKER_WORDS = frozenset({
    "python_version", "python_full_version", "os_name", "sys_platform", "platform_release",
    "platform_system", "platform_version", "platform_machine", "platform_python_implementation",
    "implementation_name", "implementation_version", "extra", "and", "or", "in", "not",
})
_REQUIREMENT_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*"
    r"(?:\s*\[[A-Za-z0-9._,\s-]+\])?"
    rf"(?:\s*{_SPECIFIER}(?:\s*,\s*{_SPECIFIER})*)?"
    r"(?:\s*;\s*[A-Za-z0-9_.\s'\"<>=!~()]+)?$"
)
_RESTRICTED_META_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.aws.internal",
    "169.254.169.254",
    "100.100.100.200",
})


def _validate_dependency_url(raw_url: str, *, context: str) -> Optional[str]:
    """Validates dependency/registry URLs against SSRF (private/loopback/link-local/metadata/non-HTTPS)."""
    cleaned = raw_url.strip()
    if not cleaned:
        return f"Empty dependency URL in {context}"
    try:
        _, host, _ = validate_https_url_syntax(cleaned)
    except ValueError as exc:
        return f"Restricted or unsafe network destination in {context} ({cleaned!r}): {exc}"
    if host in _RESTRICTED_META_HOSTS or host.endswith((".local", ".internal")):
        return f"Restricted internal/metadata host in {context}: {host}"
    return None


def _is_npm_workspace_link(link: Any, resolved: str) -> bool:
    """True for an npm workspace symlink entry: "link": true with a plain repo-relative directory."""
    return (
        link is True
        and ":" not in resolved  # no scheme at all: https:, file:, git+ssh:, C:
        and "\\" not in resolved
        and not resolved.startswith(("/", "~"))
        and ".." not in PurePosixPath(resolved).parts
    )


def _validate_node_manifests(proj_dir: Path) -> Optional[DependencyPrepResult]:
    """Checks package.json, package-lock.json resolved URLs, and .npmrc for restricted network targets."""
    npmrc_path = proj_dir / ".npmrc"
    if npmrc_path.is_file():
        try:
            npmrc_lines = npmrc_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            return DependencyPrepResult(
                supported=True,
                complete=False,
                detected_format="package-lock.json",
                check_name="dependency_prep_incomplete",
                summary=f"Failed to read '.npmrc': {exc}",
            )
        for line_no, line in enumerate(npmrc_lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            key_lower = stripped.split("=", 1)[0].strip().lower()
            if (
                key_lower in ("proxy", "https-proxy", "http-proxy", "script-shell", "registry")
                or key_lower.endswith(":registry")
                or (key_lower == "ignore-scripts" and "false" in stripped.lower())
            ):
                return DependencyPrepResult(
                    supported=True,
                    complete=False,
                    detected_format="package-lock.json",
                    check_name="dependency_prep_incomplete",
                    summary=(
                        f"Disallowed custom registry, proxy, or script directive in "
                        f".npmrc:{line_no} ({stripped!r}); outbound overrides are denied."
                    ),
                )

    pkg_json = proj_dir / "package.json"
    if not pkg_json.is_file():
        return None

    try:
        pkg_data = json.loads(pkg_json.read_text(encoding="utf-8"))
    except Exception as exc:
        return DependencyPrepResult(
            supported=True,
            complete=False,
            detected_format="package.json",
            check_name="dependency_prep_incomplete",
            summary=f"Invalid package.json: {exc}",
        )

    if isinstance(pkg_data, dict):
        for dep_section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = pkg_data.get(dep_section)
            if not isinstance(deps, dict):
                continue
            for pkg_name, ver_spec in deps.items():
                if not isinstance(ver_spec, str):
                    continue
                v_clean = ver_spec.strip()
                v_lower = v_clean.lower()
                if (
                    "://" in v_lower
                    or v_lower.startswith(("git+", "file:", "github:", "./", "../", "/", "~"))
                ):
                    return DependencyPrepResult(
                        supported=True,
                        complete=False,
                        detected_format="package.json",
                        check_name="dependency_prep_incomplete",
                        summary=(
                            f"Disallowed URL or local path dependency '{pkg_name}: {v_clean}' in "
                            "package.json; restricted/non-registry destinations are denied."
                        ),
                    )

    lock_path = proj_dir / "package-lock.json"
    if not (proj_dir / "node_modules").exists() and not lock_path.is_file():
        return DependencyPrepResult(
            supported=True,
            complete=False,
            detected_format="package.json",
            check_name="dependency_prep_incomplete",
            summary="package-lock.json required for reproducible npm ci",
        )

    if lock_path.is_file():
        try:
            lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return DependencyPrepResult(
                supported=True,
                complete=False,
                detected_format="package-lock.json",
                check_name="dependency_prep_incomplete",
                summary=f"Invalid package-lock.json: {exc}",
            )
        stack: list[Any] = [lock_data]
        while stack:
            curr = stack.pop()
            if isinstance(curr, dict):
                resolved_url = curr.get("resolved")
                if (
                    isinstance(resolved_url, str)
                    and resolved_url.strip()
                    and not _is_npm_workspace_link(curr.get("link"), resolved_url)
                ):
                    url_err = _validate_dependency_url(
                        resolved_url, context=f"package-lock.json ({curr.get('name', 'package')})"
                    )
                    # .npmrc registry overrides are denied, so npm ci may only fetch from the default registry.
                    if not url_err and urllib.parse.urlsplit(resolved_url.strip()).hostname != "registry.npmjs.org":
                        url_err = (
                            f"Non-registry host in package-lock.json ({curr.get('name', 'package')}): "
                            f"{resolved_url.strip()!r}; only https://registry.npmjs.org tarballs are allowed."
                        )
                    if url_err:
                        return DependencyPrepResult(
                            supported=True,
                            complete=False,
                            detected_format="package-lock.json",
                            check_name="dependency_prep_incomplete",
                            summary=url_err,
                        )
                for val in curr.values():
                    if isinstance(val, (dict, list)):
                        stack.append(val)
            elif isinstance(curr, list):
                for item in curr:
                    if isinstance(item, (dict, list)):
                        stack.append(item)

    return None


def _validate_python_dep_configs(proj_dir: Path) -> Optional[DependencyPrepResult]:
    """Checks pip.conf/pip.ini/pyproject.toml for custom index URLs, proxies, or restricted URLs."""
    for cfg_name in ("pip.conf", "pip.ini"):
        cfg_path = proj_dir / cfg_name
        if cfg_path.is_file():
            try:
                lines = cfg_path.read_text(encoding="utf-8").splitlines()
            except OSError as exc:
                return DependencyPrepResult(
                    supported=True,
                    complete=False,
                    detected_format="requirements.txt",
                    check_name="dependency_prep_incomplete",
                    summary=f"Failed to read '{cfg_name}': {exc}",
                )
            for line_no, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", ";", "[")):
                    continue
                key = stripped.split("=", 1)[0].strip().lower()
                if key in ("index-url", "extra-index-url", "find-links", "trusted-host", "proxy"):
                    return DependencyPrepResult(
                        supported=True,
                        complete=False,
                        detected_format="requirements.txt",
                        check_name="dependency_prep_incomplete",
                        summary=(
                            f"Disallowed custom index/proxy setting in {cfg_name}:{line_no} ({stripped!r}); "
                            "outbound index overrides are denied."
                        ),
                    )

    pyproj = proj_dir / "pyproject.toml"
    if pyproj.is_file():
        try:
            data = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        tools = data.get("tool")
        if isinstance(tools, dict):
            stack: list[Any] = [tools]
            while stack:
                curr = stack.pop()
                if isinstance(curr, dict):
                    for k, v in curr.items():
                        k_low = str(k).lower()
                        if k_low in ("index-url", "extra-index-url", "find-links", "url") and isinstance(v, str):
                            url_err = _validate_dependency_url(v, context=f"pyproject.toml ({k})")
                            if url_err or k_low in ("index-url", "extra-index-url", "find-links"):
                                return DependencyPrepResult(
                                    supported=True,
                                    complete=False,
                                    detected_format="pyproject.toml",
                                    check_name="dependency_prep_incomplete",
                                    summary=url_err
                                    or f"Disallowed custom package index '{k}' in pyproject.toml.",
                                )
                        elif isinstance(v, (dict, list)):
                            stack.append(v)
                elif isinstance(curr, list):
                    for item in curr:
                        if isinstance(item, (dict, list)):
                            stack.append(item)

    return None


def _lockfile_superseded_by_pep621(proj_dir: Path, lockfile: str) -> bool:
    """True when a uv.lock / poetry.lock can be ignored: pyproject.toml lists clean PEP 621
    `[project].dependencies`, which are installed with pip (wheels only) like any pyproject.toml.

    Never when uv/poetry tables redirect packages (git, path, workspace or private index): pip would
    then fetch the same names from public PyPI instead (dependency confusion).
    """
    pyproject = proj_dir / "pyproject.toml"
    if lockfile not in ("uv.lock", "poetry.lock") or not pyproject.is_file() or pyproject.is_symlink():
        return False
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError):
        return False
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    if "sources" in uv or "index" in uv or "source" in poetry:
        return False
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    deps = project.get("dependencies")
    return (
        isinstance(deps, list)
        and bool(deps)
        and all(isinstance(d, str) and d.strip() and not _unsafe_requirement(d.strip()) for d in deps)
    )


def _unsafe_requirement(cleaned: str) -> bool:
    """True for pip options, editable/VCS/URL/local-path entries and anything not a PyPI requirement."""
    lowered = cleaned.lower()
    return (
        cleaned.startswith(("-", ".", "/", "~"))
        or any(scheme in lowered for scheme in ("git+", "hg+", "svn+", "bzr+", "://", "file:"))
        or "@" in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or not _REQUIREMENT_RE.fullmatch(cleaned)
        # outside quoted values, a marker may only use PEP 508 variables and operators
        or not set(re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", re.sub(r"'[^']*'|\"[^\"]*\"", "", cleaned.partition(";")[2])))
        <= _MARKER_WORDS
    )


def validate_requirements_file(req_path: Path) -> Optional[str]:
    """Validates every non-empty, non-comment line in requirements.txt as a plain PyPI requirement.

    Version ranges, extras and environment markers are allowed. Pip options (`-e`, `-r`, `-c`,
    `--index-url`, ...), VCS/HTTP(S)/file URLs, `name @ url` and local paths are rejected.
    Returns None when valid, or a descriptive reason string on failure.
    """
    if req_path.is_symlink():  # its lines are quoted in errors: never read through a symlink
        return f"'{req_path.name}' must be a regular file, not a symlink."
    try:
        raw_lines = req_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return f"Failed to read '{req_path.name}': {exc}"

    for line_no, raw_line in enumerate(raw_lines, start=1):
        cleaned = re.sub(r"\s+#.*$", "", raw_line.strip()).strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        if _unsafe_requirement(cleaned):
            return (
                f"Unsafe or non-registry dependency entry in {req_path.name}:{line_no} ({cleaned!r}); "
                "only PyPI requirements (name, extras, version specifiers, markers) are allowed."
            )
    return None


_OPTIONAL_PY_REQUIREMENT_FILES = ("requirements-dev.txt", "tests/requirements.txt")


def python_dependency_specs(proj_dir: Path) -> tuple[list[str], list[str], list[str]]:
    """PyPI requirement specs to install: requirements.txt lines plus PEP 621 `[project].dependencies`.

    Returns (specs, skipped, sources). requirements.txt must already pass validate_requirements_file;
    pyproject entries that are not plain PyPI requirements (`pkg @ https://...`, paths) are skipped
    and reported, never installed. The project itself is never built or installed.
    """
    specs: list[str] = []
    skipped: list[str] = []
    sources: list[str] = []
    req_txt = proj_dir / "requirements.txt"
    if req_txt.is_file() and not req_txt.is_symlink():
        for raw_line in req_txt.read_text(encoding="utf-8").splitlines():
            cleaned = re.sub(r"\s+#.*$", "", raw_line.strip()).strip()
            if cleaned and not cleaned.startswith("#"):
                (skipped if _unsafe_requirement(cleaned) else specs).append(cleaned)
        sources.append("requirements.txt")
    pyproject = proj_dir / "pyproject.toml"
    if pyproject.is_file() and not pyproject.is_symlink():
        try:
            deps = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("project", {}).get("dependencies")
        except (tomllib.TOMLDecodeError, AttributeError, OSError, UnicodeDecodeError):
            deps = None
        if isinstance(deps, list) and deps:
            for dep in deps:
                cleaned = dep.strip() if isinstance(dep, str) else ""
                if cleaned:
                    (skipped if _unsafe_requirement(cleaned) else specs).append(cleaned)
            sources.append("pyproject.toml")
    return list(dict.fromkeys(specs)), skipped, sources


def python_test_dependency_specs(proj_dir: Path) -> tuple[list[str], list[str], list[str]]:
    """PyPI specs from the optional test requirement files (requirements-dev.txt, tests/requirements.txt).

    Read only next to requirements.txt or pyproject.toml. Unlike requirements.txt they never fail
    dependency prep: unsafe lines and symlinked or unreadable files are skipped and reported.
    Returns (specs, skipped, sources) like python_dependency_specs.
    """
    specs: list[str] = []
    skipped: list[str] = []
    sources: list[str] = []
    if (proj_dir / "requirements.txt").is_file() or (proj_dir / "pyproject.toml").is_file():
        for rel in _OPTIONAL_PY_REQUIREMENT_FILES:
            path = proj_dir / rel
            if path.is_symlink() or path.parent.is_symlink():
                skipped.append(f"{rel} (symlink, not read)")
                continue
            if not path.is_file():
                continue
            try:
                raw_lines = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                skipped.append(f"{rel} (unreadable)")
                continue
            for raw_line in raw_lines:
                cleaned = re.sub(r"\s+#.*$", "", raw_line.strip()).strip()
                if cleaned and not cleaned.startswith("#"):
                    if _unsafe_requirement(cleaned):
                        skipped.append(f"{rel}: {cleaned}")
                    else:
                        specs.append(cleaned)
            sources.append(rel)
    return list(dict.fromkeys(specs)), skipped, sources
def validate_dependency_manifests(repo_path: Path) -> Optional[DependencyPrepResult]:
    """Validates lockfiles, network restrictions, and pinned specs before any dependency install."""
    support = inspect_dependency_support(repo_path)
    if not support.supported:
        return support

    for proj_dir in _candidate_project_dirs(Path(repo_path)):
        node_issue = _validate_node_manifests(proj_dir)
        if node_issue is not None:
            return node_issue

        py_cfg_issue = _validate_python_dep_configs(proj_dir)
        if py_cfg_issue is not None:
            return py_cfg_issue

        req_txt = proj_dir / "requirements.txt"
        # tests/requirements.txt next to a root manifest is read by python_test_dependency_specs,
        # which skips and reports unsafe lines instead of failing the runtime install.
        root_test_reqs = proj_dir == Path(repo_path) / "tests" and bool(python_test_dependency_specs(repo_path)[2])
        if req_txt.is_file() and not (proj_dir / ".patchpr_pydeps").exists() and not root_test_reqs:
            req_error = validate_requirements_file(req_txt)
            if req_error is not None:
                return DependencyPrepResult(
                    supported=True,
                    complete=False,
                    detected_format="requirements.txt",
                    check_name="dependency_prep_incomplete",
                    summary=req_error,
                )

    return None

_NODE_LIFECYCLE_BUILD_SCRIPTS = frozenset({"preinstall", "install", "postinstall", "prepare"})
_NODE_BUILTIN_MODULES = frozenset({
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
    "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http",
    "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
    "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
    "test", "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm",
    "wasi", "worker_threads", "zlib",
})

_PY_MISSING_MOD_RE = re.compile(
    r"(?:ModuleNotFoundError|ImportError):\s+No module named ['\"]?([A-Za-z0-9_.-]+)['\"]?"
)
_JS_MISSING_MOD_RE = re.compile(
    r"(?:TS2307:\s*Cannot find module|Cannot find module|Cannot find package)\s+['\"]([^'\"]+)['\"]"
)


def _resolve_positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return value


def get_max_repo_bytes() -> int:
    """Returns configured PATCHPR_MAX_REPO_BYTES or PATCHPR_MAX_CLONE_MB * 1 MiB (default 100 MB)."""
    raw_bytes = os.environ.get("PATCHPR_MAX_REPO_BYTES", "").strip()
    if raw_bytes:
        return _resolve_positive_int_env("PATCHPR_MAX_REPO_BYTES", DEFAULT_MAX_REPO_BYTES)
    raw_mb = os.environ.get("PATCHPR_MAX_CLONE_MB", "").strip()
    if raw_mb:
        return _resolve_positive_int_env("PATCHPR_MAX_CLONE_MB", DEFAULT_MAX_CLONE_MB) * 1024 * 1024
    return DEFAULT_MAX_REPO_BYTES


def get_max_file_count() -> int:
    """Returns configured PATCHPR_MAX_FILE_COUNT (default 10,000)."""
    return _resolve_positive_int_env("PATCHPR_MAX_FILE_COUNT", DEFAULT_MAX_FILE_COUNT)


def get_max_workspace_bytes() -> int:
    """Returns configured PATCHPR_MAX_WORKSPACE_BYTES (default 300 MB)."""
    return _resolve_positive_int_env("PATCHPR_MAX_WORKSPACE_BYTES", DEFAULT_MAX_WORKSPACE_BYTES)


def get_max_workspace_lifetime_seconds() -> int:
    """Returns configured PATCHPR_MAX_WORKSPACE_LIFETIME_SECONDS (default 600s)."""
    return _resolve_positive_int_env(
        "PATCHPR_MAX_WORKSPACE_LIFETIME_SECONDS",
        DEFAULT_MAX_WORKSPACE_LIFETIME_SECONDS,
    )


def enforce_workspace_quotas(
    root: Path,
    *,
    max_bytes: int,
    max_files: int,
    stage: str,
    exclude_git: bool = True,
) -> tuple[int, int]:
    """Walks root (without following symlinks) and fails immediately if byte or file limits are exceeded."""
    if max_bytes < 0 or max_files < 0:
        raise ValueError("Quota limits max_bytes and max_files must be non-negative")

    root_path = Path(root)
    if not root_path.exists():
        return 0, 0

    total_bytes = 0
    total_files = 0

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        if exclude_git:
            dirnames[:] = [d for d in dirnames if d != ".git"]
        current_dir = Path(dirpath)
        for fname in filenames:
            fpath = current_dir / fname
            total_files += 1
            if total_files > max_files:
                raise WorkspaceQuotaExceededError(
                    f"Workspace file count quota exceeded at stage '{stage}': "
                    f"{total_files} files exceeds limit of {max_files}."
                )
            try:
                st = os.lstat(fpath)
            except FileNotFoundError:
                continue
            total_bytes += st.st_size
            if total_bytes > max_bytes:
                raise WorkspaceQuotaExceededError(
                    f"Workspace disk quota exceeded at stage '{stage}': "
                    f"{total_bytes} bytes exceeds limit of {max_bytes} bytes."
                )

    return total_bytes, total_files


def _package_json_info(pkg_json: Path) -> tuple[Optional[str], list[str]]:
    """Extracts declared packageManager prefix and lifecycle build scripts from package.json."""
    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8"))
    except Exception:
        return None, []
    if not isinstance(data, dict):
        return None, []

    raw_pm = str(data.get("packageManager") or "").strip().lower()
    unsupported_pm: Optional[str] = None
    for pm_name in ("yarn", "pnpm", "bun"):
        if raw_pm == pm_name or raw_pm.startswith(f"{pm_name}@"):
            unsupported_pm = pm_name
            break

    scripts = data.get("scripts")
    build_scripts: list[str] = []
    if isinstance(scripts, dict):
        for script_name in sorted(_NODE_LIFECYCLE_BUILD_SCRIPTS):
            val = scripts.get(script_name)
            if isinstance(val, str) and val.strip():
                build_scripts.append(script_name)

    return unsupported_pm, build_scripts


def _candidate_project_dirs(repo_path: Path) -> list[Path]:
    dirs = [repo_path]
    try:
        for child in sorted(repo_path.iterdir()):
            if (
                child.is_dir()
                and not child.is_symlink()
                and not child.name.startswith(".")
                and child.name not in IGNORED_WORKSPACE_NAMES
            ):
                dirs.append(child)
    except OSError:
        pass
    return dirs


def inspect_dependency_support(repo_path: Path) -> DependencyPrepResult:
    """Evaluates whether repository dependency manifests follow the supported PatchPR policy."""
    root = Path(repo_path)
    formats: list[str] = []
    has_unprepared_manifest = False

    for proj_dir in _candidate_project_dirs(root):
        for filename, fmt in _UNSUPPORTED_DEPENDENCY_FILES:
            if (proj_dir / filename).is_file() and not _lockfile_superseded_by_pep621(proj_dir, filename):
                return DependencyPrepResult(
                    supported=False,
                    complete=False,
                    detected_format=fmt,
                    summary=(
                        f"Unsupported dependency manager '{fmt}' ({filename}) detected. "
                        "PatchPR officially supports standard Python (requirements.txt, pyproject.toml) "
                        "and Node/TypeScript (package-lock.json, package.json) layouts only."
                    ),
                )

        pkg_json = proj_dir / "package.json"
        has_lock = (proj_dir / "package-lock.json").is_file()
        if pkg_json.is_file():
            unsupported_pm, _ = _package_json_info(pkg_json)
            if unsupported_pm and not has_lock:
                return DependencyPrepResult(
                    supported=False,
                    complete=False,
                    detected_format=unsupported_pm,
                    summary=(
                        f"Unsupported packageManager '{unsupported_pm}' declared in package.json "
                        "without package-lock.json."
                    ),
                )
            fmt_label = "package-lock.json" if has_lock else "package.json"
            if fmt_label not in formats:
                formats.append(fmt_label)
            if not (proj_dir / "node_modules").exists():
                has_unprepared_manifest = True

        if (proj_dir / "requirements.txt").is_file():
            if "requirements.txt" not in formats:
                formats.append("requirements.txt")
            if not (proj_dir / ".patchpr_pydeps").exists():
                has_unprepared_manifest = True

        if (proj_dir / "pyproject.toml").is_file():
            if "pyproject.toml" not in formats:
                formats.append("pyproject.toml")
            if (
                not (proj_dir / ".patchpr_pydeps").exists()
                and python_dependency_specs(proj_dir)[0]
                and not (proj_dir / "requirements.txt").is_file()
            ):
                has_unprepared_manifest = True

    detected_format = "+".join(formats) if formats else None
    if not formats:
        return DependencyPrepResult(
            supported=True,
            complete=True,
            detected_format=None,
            summary="No external dependency manifest detected.",
        )
    if has_unprepared_manifest:
        return DependencyPrepResult(
            supported=True,
            complete=False,
            detected_format=detected_format,
            summary=(
                f"Supported dependency layout ({detected_format}) detected; "
                "workspace-local dependency preparation was not executed."
            ),
        )
    return DependencyPrepResult(
        supported=True,
        complete=True,
        detected_format=detected_format,
        summary=f"Supported dependency layout ({detected_format}) prepared.",
    )


def has_node_lifecycle_build_scripts(repo_path: Path) -> bool:
    """Returns True if any package.json in repo_path defines npm lifecycle build scripts."""
    for proj_dir in _candidate_project_dirs(Path(repo_path)):
        pkg_json = proj_dir / "package.json"
        if pkg_json.is_file():
            _, build_scripts = _package_json_info(pkg_json)
            if build_scripts:
                return True
    return False


def detect_missing_dependency_error(output: str, repo_path: Path) -> Optional[str]:
    """Identifies missing third-party Python or Node package imports in verification output."""
    if not output:
        return None
    root = Path(repo_path)
    stdlib = getattr(sys, "stdlib_module_names", frozenset())

    for mod in _PY_MISSING_MOD_RE.findall(output):
        top = mod.split(".", 1)[0]
        if not top or top in stdlib:
            continue
        if (
            (root / f"{top}.py").exists()
            or (root / top).is_dir()
            or (root / "src" / f"{top}.py").exists()
            or (root / "src" / top).is_dir()
        ):
            continue
        return top

    for mod in _JS_MISSING_MOD_RE.findall(output):
        if mod.startswith((".", "/", "node:")):
            continue
        pkg = "/".join(mod.split("/", 2)[:2]) if mod.startswith("@") else mod.split("/", 1)[0]
        if pkg in _NODE_BUILTIN_MODULES:
            continue
        return pkg

    return None


def _is_contained_relative_symlink(link_path: Path, src_resolved: Path) -> bool:
    """Returns True only when a symlink is relative and resolves inside src_resolved."""
    try:
        raw_target = os.readlink(link_path)
    except OSError:
        return False

    # Absolute host paths are invalid/unsafe inside a container mount.
    if os.path.isabs(raw_target):
        return False

    try:
        # Check both lexical relative resolution and full symlink-chain resolution.
        lexical_target = (link_path.parent / raw_target).resolve()
        chained_target = link_path.resolve()
    except OSError:
        return False

    return lexical_target.is_relative_to(src_resolved) and chained_target.is_relative_to(
        src_resolved
    )


def _ensure_container_rw_permissions(workspace_root: Path) -> None:
    """Grants read/write permissions so non-root container UID 10001 can read/write /workspace."""
    try:
        os.chmod(workspace_root, 0o777)
    except OSError:
        pass

    for dirpath, dirnames, filenames in os.walk(workspace_root, followlinks=False):
        current_dir = Path(dirpath)
        for dname in dirnames:
            dpath = current_dir / dname
            if not dpath.is_symlink():
                try:
                    os.chmod(dpath, 0o777)
                except OSError:
                    pass
        for fname in filenames:
            fpath = current_dir / fname
            if not fpath.is_symlink():
                try:
                    mode = fpath.stat().st_mode
                    extra = 0o777 if (mode & 0o111) else 0o666
                    os.chmod(fpath, stat.S_IMODE(mode) | extra)
                except OSError:
                    pass


def copy_repo_to_sandbox(src: Path, dst: Path, mode: str = "local") -> None:
    """Copies repository files into sandbox workspace with mode-appropriate symlink policy.

    In ``local`` mode, ignores VCS/caches/heavy dirs and symlinks host ``node_modules`` so
    existing local TS tooling works without duplicating packages.
    In ``docker`` mode, preserves controlled workspace-local dependencies (``node_modules``
    and ``.patchpr_pydeps``) inside ``/workspace`` while stripping any symlinks that escape
    the repository root.
    """
    normalized_mode = mode.strip().lower()
    if normalized_mode not in ("local", "docker"):
        raise ValueError(
            f"Invalid sandbox mode {mode!r}; expected 'local' or 'docker'."
        )

    src_resolved = Path(src).resolve()
    dst_resolved = Path(dst).resolve()

    def _ignore(directory: str, names: list[str]) -> set[str]:
        if normalized_mode == "docker":
            ignored_names = IGNORED_WORKSPACE_NAMES - {"node_modules"}
        else:
            ignored_names = IGNORED_WORKSPACE_NAMES
        ignored: set[str] = {n for n in names if n in ignored_names}
        if normalized_mode == "docker":
            dir_path = Path(directory)
            for name in names:
                if name in ignored:
                    continue
                entry = dir_path / name
                if entry.is_symlink() and not _is_contained_relative_symlink(
                    entry, src_resolved
                ):
                    ignored.add(name)
        return ignored

    shutil.copytree(
        src_resolved,
        dst_resolved,
        ignore=_ignore,
        symlinks=True,
        dirs_exist_ok=True,
    )

    if normalized_mode == "local":
        # Local dev/test mode symlinks node_modules so TypeScript checks avoid copying packages.
        node_modules_candidates = (
            list(src_resolved.glob("node_modules"))
            + list(src_resolved.glob("*/node_modules"))
            + list(src_resolved.glob("*/*/node_modules"))
        )
        for node_mod in node_modules_candidates:
            if node_mod.is_dir():
                rel = node_mod.relative_to(src_resolved)
                target = dst_resolved / rel
                if target.is_symlink() or target.exists():
                    try:
                        target.unlink()
                    except OSError:
                        pass
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(node_mod.resolve(), target)
                except OSError:
                    pass
    else:
        _ensure_container_rw_permissions(dst_resolved)


def remove_container_owned_files(workspace_dir: Path, image: str | None = None) -> None:
    """Uses an isolated UID-10001 container to delete files created by container UID 10001.

    Best effort: a missing Docker daemon or a failed run is ignored, and the caller's own
    removal then reports what is left.
    """
    # A failed first rmtree pass (tempfile's error handler) chmods host-owned dirs such as
    # .patchpr_pydeps to 0700, which locks UID 10001 out of its own files: reopen them first.
    _ensure_container_rw_permissions(workspace_dir)
    workspace_abs = workspace_dir.resolve()
    image = (image or os.environ.get("PATCHPR_SANDBOX_IMAGE", "").strip() or DEFAULT_DOCKER_IMAGE).strip()
    argv = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user",
        CONTAINER_UID_GID,
        "-v",
        f"{workspace_abs}:{CONTAINER_WORKSPACE}:rw",
        image,
        "sh",
        "-c",
        "rm -rf /workspace/* /workspace/.[!.]* /workspace/..?*",
    ]
    try:
        subprocess.run(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


class SandboxWorkspace:
    """Context manager creating and cleaning up an isolated disposable repository workspace."""

    def __init__(
        self,
        repo_path: Path,
        mode: str = "local",
        image: Optional[str] = None,
        max_workspace_lifetime_seconds: Optional[int] = None,
    ) -> None:
        self.repo_path = Path(repo_path).resolve()
        self.mode = mode.strip().lower()
        if self.mode not in ("local", "docker"):
            raise ValueError(
                f"Invalid sandbox mode {mode!r}; expected 'local' or 'docker'."
            )
        env_image = os.environ.get("PATCHPR_SANDBOX_IMAGE", "").strip()
        self.image = (image or env_image or DEFAULT_DOCKER_IMAGE).strip()
        self.max_workspace_lifetime_seconds = (
            max_workspace_lifetime_seconds
            if max_workspace_lifetime_seconds is not None
            else get_max_workspace_lifetime_seconds()
        )
        self._entered_at: Optional[float] = None
        self._root_dir: Optional[Path] = None
        self.workspace_path: Optional[Path] = None

    def remaining_lifetime_seconds(self) -> float:
        """Returns seconds left before workspace lifetime budget expires."""
        if self._entered_at is None:
            return float(self.max_workspace_lifetime_seconds)
        elapsed = time.monotonic() - self._entered_at
        return float(self.max_workspace_lifetime_seconds) - elapsed

    def enforce_lifetime(self, stage: str = "sandbox") -> float:
        """Raises WorkspaceQuotaExceededError if the workspace outlived its lifetime budget."""
        remaining = self.remaining_lifetime_seconds()
        if remaining <= 0:
            raise WorkspaceQuotaExceededError(
                f"Workspace lifetime quota ({self.max_workspace_lifetime_seconds}s) exceeded at stage '{stage}'."
            )
        return remaining

    def __enter__(self) -> Path:
        # Keep outer temp dir 0o700; in docker mode inner workspace dir is chmodded 0o777 for UID 10001.
        self._entered_at = time.monotonic()
        self._root_dir = Path(tempfile.mkdtemp(prefix="patchpr-sbx-"))
        try:
            workspace = (
                self._root_dir / "workspace" if self.mode == "docker" else self._root_dir
            )
            workspace.mkdir(parents=True, exist_ok=True)
            copy_repo_to_sandbox(self.repo_path, workspace, mode=self.mode)
            self.workspace_path = workspace
            return workspace
        except Exception:
            self.cleanup()
            raise

    def _cleanup_container_owned_files(self, workspace_dir: Path) -> None:
        remove_container_owned_files(workspace_dir, self.image)

    def cleanup(self) -> None:
        root_dir = self._root_dir
        workspace_dir = self.workspace_path or root_dir
        self._root_dir = None
        self.workspace_path = None
        if root_dir is None or not root_dir.exists():
            return

        try:
            shutil.rmtree(root_dir)
        except PermissionError:
            if self.mode != "docker" or workspace_dir is None or not workspace_dir.exists():
                raise
            # Container UID 10001 may have created 0o755 subdirs that host user cannot unlink directly.
            self._cleanup_container_owned_files(workspace_dir)
            shutil.rmtree(root_dir)

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()
