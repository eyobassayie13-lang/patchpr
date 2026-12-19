"""Sandboxed verification engine for applying and testing patches in isolation."""

import difflib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import Iterable
from typing import Any, Literal, Optional
import yaml

from patchpr.locator import _PY_PARSER, _TS_PARSER, _TSX_PARSER, locate_affected_targets
from patchpr.budget import TokenBudgetExceededError
from patchpr.models import (
    BASELINE_COVERAGE_CAVEAT,
    BASELINE_FAILED_BEFORE_PASSED_AFTER,
    BASELINE_PASSED_BEFORE_AND_AFTER,
    BASELINE_REGRESSED,
    BASELINE_STILL_FAILING,
    BreakingChange,
    CheckResult,
    CodeTarget,
    DependencyPrepResult,
    MigrationOutcome,
    MigrationResult,
    PatchEdit,
    ProviderAuthError,
    ProviderCredentials,
    WorkspaceQuotaExceededError,
    has_shell_metacharacters,
    validate_verification_command,
)
from patchpr.patcher import (
    _is_forbidden_or_sensitive_path,
    _is_test_file,
    apply_edits_safely,
    clip_middle,
    generate_patches,
    resolve_contained_path,
    validate_patch_policy,
)
from patchpr.sandbox.executor import (
    BLOCKED_ENV_VARS,
    SAFE_ENV_ALLOWLIST,
    LocalSubprocessExecutor,
    SandboxExecutor,
    _build_sandbox_env,
    create_executor,
    get_verify_command_timeout,
    resolve_sandbox_mode,
)
from patchpr.redaction import SecretScan, collect_secret_values, redact_for_llm, scan_repository_secrets
from patchpr.sandbox.workspace import (
    SandboxWorkspace,
    copy_repo_to_sandbox,
    detect_missing_dependency_error,
    enforce_workspace_quotas,
    get_max_file_count,
    get_max_workspace_bytes,
    has_node_lifecycle_build_scripts,
    inspect_dependency_support,
)


class InvalidVerificationProfileError(ValueError):
    """Raised when .patchpr.yaml/.patchpr.yml fails schema or command allowlist validation."""


def _copy_repo_to_sandbox(src: Path, dst: Path, mode: str = "local") -> None:
    """Copies repo files to sandbox via patchpr.sandbox.workspace."""
    copy_repo_to_sandbox(src, dst, mode=mode)


def _has_python_test_files(root: Path, exclude_roots: Optional[set[Path]] = None) -> bool:
    """Returns True if root contains Python test files outside ignored or excluded directories."""
    ignored = {
        ".git", "venv", ".venv", "__pycache__", "node_modules",
        ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build",
    }
    excluded = {p.resolve() for p in exclude_roots} if exclude_roots else set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept_dirs: list[str] = []
        for d in dirnames:
            if d in ignored or d.startswith(".git"):
                continue
            if excluded and (Path(dirpath) / d).resolve() in excluded:
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in filenames:
            if fname.endswith(".py") and (fname.startswith("test_") or fname.endswith("_test.py")):
                return True
    return False


_MISSING_TSC_MSG = (
    "TypeScript (tsc) is not installed (no ./node_modules/.bin/tsc or global tsc) "
    "and no package.json test script was found; manual review required."
)


def _has_real_npm_test(package_json: Path) -> bool:
    """Returns True if package.json defines a non-placeholder scripts.test command."""
    if not package_json.exists():
        return False
    try:
        data = json.loads(package_json.read_text(encoding="utf-8"))
        test_script = str(data.get("scripts", {}).get("test", "")).strip()
        return bool(test_script and "no test specified" not in test_script.lower())
    except Exception:
        return False


def _resolve_local_python_executable(
    sandbox_path: Path,
    repo_path: Optional[Path] = None,
) -> str:
    """Selects the target Python interpreter for local pytest execution.

    Preserves symlinks so virtualenv site-packages/pyvenv.cfg remain active.
    """
    env_python = os.environ.get("PATCHPR_TARGET_PYTHON", "").strip()
    if env_python:
        cand = Path(env_python).expanduser()
        if cand.is_file() and os.access(cand, os.X_OK):
            return shlex.quote(os.path.abspath(str(cand)))

    search_roots = [sandbox_path]
    if repo_path is not None and repo_path != sandbox_path:
        search_roots.append(repo_path)

    for root in search_roots:
        for venv_dir in (".venv", "venv"):
            cand = root / venv_dir / "bin" / "python"
            if cand.is_file() and os.access(cand, os.X_OK):
                return shlex.quote(os.path.abspath(str(cand)))

    return shlex.quote(sys.executable)


def detect_test_command(
    sandbox_path: Path,
    sandbox_mode: str = "local",
    repo_path: Optional[Path] = None,
) -> Optional[str]:
    """Auto-detects the appropriate test/typecheck command, or None if no harness is found."""
    mode = resolve_sandbox_mode(sandbox_mode)

    # 1. TypeScript / Node project indicators
    has_tsconfig = (sandbox_path / "tsconfig.json").exists()
    package_json = sandbox_path / "package.json"
    has_package_json = package_json.exists()

    if has_tsconfig or has_package_json:
        has_real_test = _has_real_npm_test(package_json)

        tsc_cmd: Optional[str] = None
        if has_tsconfig:
            local_tsc = sandbox_path / "node_modules" / ".bin" / "tsc"
            if local_tsc.exists():
                tsc_cmd = "./node_modules/.bin/tsc --noEmit"
            elif mode == "docker" or shutil.which("tsc"):
                tsc_cmd = "tsc --noEmit"

        if tsc_cmd and has_real_test:
            return f"{tsc_cmd} && npm test"
        if tsc_cmd:
            return tsc_cmd
        if has_real_test:
            return "npm test"
        if has_tsconfig:
            # Never emit bare `npx tsc --noEmit` or fall through to Python tests on TS repos
            return None

    py_bin = "python" if mode == "docker" else _resolve_local_python_executable(sandbox_path, repo_path=repo_path)

    # 2. Python project indicators
    if (
        (sandbox_path / "pytest.ini").exists()
        or (sandbox_path / "pyproject.toml").exists()
        or (sandbox_path / "tox.ini").exists()
        or (sandbox_path / "tests").is_dir()
        or (sandbox_path / "test").is_dir()
        or _has_python_test_files(sandbox_path)
    ):
        return f"{py_bin} -m pytest"

    return None


def _is_subproject_candidate(d: Path) -> bool:
    """Returns True if a directory looks like an independent sub-project."""
    ignored = {
        ".git", "venv", ".venv", "__pycache__", ".pytest_cache",
        ".mypy_cache", ".ruff_cache", "node_modules", "dist", "build",
        ".idea", ".vscode", "tests", "test", "src", "lib", "docs", "doc",
    }
    if not d.is_dir() or d.name in ignored or d.name.startswith("."):
        return False
    has_node = (d / "package.json").exists() or (d / "tsconfig.json").exists()
    has_py = (
        (d / "pyproject.toml").exists()
        or (d / "pytest.ini").exists()
        or (d / "setup.py").exists()
        or (d / "setup.cfg").exists()
        or (d / "requirements.txt").exists()
        or (d / "tests").is_dir()
        or (d / "test").is_dir()
    )
    has_test_files = bool(
        list(d.glob("test_*.py"))
        or list(d.glob("*_test.py"))
        or list(d.glob("*.test.ts"))
        or list(d.glob("*.test.js"))
    )
    return has_node or has_py or has_test_files


def _discover_subproject_dirs(
    sandbox_path: Path,
    targets: Optional[list[CodeTarget]] = None,
) -> dict[str, Path]:
    """Discovers independent sub-project directories (depth 1 and depth 2 containers) under sandbox_path."""
    subdirs: dict[str, Path] = {}
    ignored = {
        ".git", "venv", ".venv", "__pycache__", ".pytest_cache",
        ".mypy_cache", ".ruff_cache", "node_modules", "dist", "build",
        ".idea", ".vscode", "tests", "test", "src", "lib", "docs", "doc",
    }

    # 1. Inspect direct children and depth-2 container children (e.g. services/*, packages/*, apps/*)
    try:
        for entry in sorted(sandbox_path.iterdir()):
            if not entry.is_dir() or entry.is_symlink() or entry.name in ignored or entry.name.startswith("."):
                continue
            if _is_subproject_candidate(entry):
                subdirs[entry.name] = entry
                continue
            try:
                for sub in sorted(entry.iterdir()):
                    if sub.is_dir() and not sub.is_symlink() and _is_subproject_candidate(sub):
                        subdirs[f"{entry.name}/{sub.name}"] = sub
            except OSError:
                pass
    except OSError:
        pass

    # 2. Inspect candidate directories derived from target file paths (e.g. backend/..., web/...)
    if targets:
        for t in targets:
            parts = Path(t.file_path).parts
            if len(parts) > 1:
                top_dir = sandbox_path / parts[0]
                if _is_subproject_candidate(top_dir):
                    subdirs[parts[0]] = top_dir
                if len(parts) > 2:
                    sub_cand = sandbox_path / parts[0] / parts[1]
                    if _is_subproject_candidate(sub_cand):
                        rel = f"{parts[0]}/{parts[1]}"
                        subdirs[rel] = sub_cand

    return subdirs


def _dedupe_verifiers(verifiers: list[tuple[str, Path, str]]) -> list[tuple[str, Path, str]]:
    """Deduplicates verifier tuples by (resolved_cwd, command) while preserving order."""
    deduped: list[tuple[str, Path, str]] = []
    seen: set[tuple[Path, str]] = set()
    for name, cwd, cmd in verifiers:
        key = (cwd.resolve(), cmd)
        if key in seen:
            continue
        seen.add(key)
        deduped.append((name, cwd, cmd))
    return deduped


def _load_verification_profile(sandbox_path: Path) -> Optional[list[tuple[str, Path, str]]]:
    """Loads and validates .patchpr.yaml/.patchpr.yml if present in sandbox_path."""
    profile_path: Optional[Path] = None
    for candidate_name in (".patchpr.yaml", ".patchpr.yml"):
        cand = sandbox_path / candidate_name
        if cand.exists() or cand.is_symlink():
            try:
                resolved = resolve_contained_path(sandbox_path, candidate_name)
            except (ValueError, OSError) as exc:
                raise InvalidVerificationProfileError(
                    f"Unsafe verification profile path '{candidate_name}': {exc}"
                ) from exc
            if resolved.is_file():
                profile_path = resolved
                break

    if profile_path is None:
        return None

    try:
        raw_text = profile_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except Exception as exc:
        raise InvalidVerificationProfileError(
            f"Failed to parse {profile_path.name}: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise InvalidVerificationProfileError(f"{profile_path.name} must define a YAML mapping.")

    unknown_top = set(data.keys()) - {"version", "python", "typescript"}
    if unknown_top:
        raise InvalidVerificationProfileError(
            f"Unsupported top-level key(s) in {profile_path.name}: {sorted(unknown_top)}"
        )

    if "version" in data:
        ver = data["version"]
        if isinstance(ver, bool) or ver != 1:
            raise InvalidVerificationProfileError(
                f"Unsupported {profile_path.name} version {ver!r}; expected 1."
            )

    verifiers: list[tuple[str, Path, str]] = []

    py_cfg = data.get("python")
    if py_cfg is not None:
        if not isinstance(py_cfg, dict):
            raise InvalidVerificationProfileError("'python' section must be a mapping.")
        unknown_py = set(py_cfg.keys()) - {"install", "typecheck", "test"}
        if unknown_py:
            raise InvalidVerificationProfileError(
                f"Unsupported 'python' keys in {profile_path.name}: {sorted(unknown_py)}"
            )
        if "install" in py_cfg and py_cfg["install"] is not None:
            try:
                validate_verification_command(str(py_cfg["install"]), allow_install=True)
            except ValueError as exc:
                raise InvalidVerificationProfileError(
                    f"Invalid python.install command in {profile_path.name}: {exc}"
                ) from exc
        for key, label in (("typecheck", "python:typecheck"), ("test", "python")):
            if key in py_cfg and py_cfg[key] is not None:
                raw_cmd = py_cfg[key]
                if not isinstance(raw_cmd, str):
                    raise InvalidVerificationProfileError(
                        f"python.{key} in {profile_path.name} must be a string."
                    )
                try:
                    cmd = validate_verification_command(raw_cmd, allow_install=False)
                except ValueError as exc:
                    raise InvalidVerificationProfileError(
                        f"Disallowed python.{key} command in {profile_path.name}: {exc}"
                    ) from exc
                verifiers.append((label, sandbox_path, cmd))

    ts_cfg = data.get("typescript")
    if ts_cfg is not None:
        if not isinstance(ts_cfg, dict):
            raise InvalidVerificationProfileError("'typescript' section must be a mapping.")
        unknown_ts = set(ts_cfg.keys()) - {"install", "typecheck", "test"}
        if unknown_ts:
            raise InvalidVerificationProfileError(
                f"Unsupported 'typescript' keys in {profile_path.name}: {sorted(unknown_ts)}"
            )
        if "install" in ts_cfg and ts_cfg["install"] is not None:
            try:
                validate_verification_command(str(ts_cfg["install"]), allow_install=True)
            except ValueError as exc:
                raise InvalidVerificationProfileError(
                    f"Invalid typescript.install command in {profile_path.name}: {exc}"
                ) from exc
        for key, label in (("typecheck", "typescript:typecheck"), ("test", "typescript:test")):
            if key in ts_cfg and ts_cfg[key] is not None:
                raw_cmd = ts_cfg[key]
                if not isinstance(raw_cmd, str):
                    raise InvalidVerificationProfileError(
                        f"typescript.{key} in {profile_path.name} must be a string."
                    )
                try:
                    cmd = validate_verification_command(raw_cmd, allow_install=False)
                except ValueError as exc:
                    raise InvalidVerificationProfileError(
                        f"Disallowed typescript.{key} command in {profile_path.name}: {exc}"
                    ) from exc
                verifiers.append((label, sandbox_path, cmd))

    if not verifiers:
        raise InvalidVerificationProfileError(
            f"{profile_path.name} does not configure any runnable test or typecheck command."
        )

    return _dedupe_verifiers(verifiers)


def _detect_root_monorepo_command(
    sandbox_path: Path,
    subdirs: dict[str, Path],
    mode: str,
    repo_path: Optional[Path] = None,
) -> Optional[str]:
    """Detects a root-level test/typecheck command in a monorepo without descending into child subprojects."""
    has_node_root = (sandbox_path / "tsconfig.json").exists() or (sandbox_path / "package.json").exists()
    if has_node_root:
        node_cmd = detect_test_command(sandbox_path, sandbox_mode=mode, repo_path=repo_path)
        if node_cmd:
            return node_cmd

    has_py_root = (
        (sandbox_path / "pytest.ini").exists()
        or (sandbox_path / "pyproject.toml").exists()
        or (sandbox_path / "tox.ini").exists()
        or (sandbox_path / "tests").is_dir()
        or (sandbox_path / "test").is_dir()
        or _has_python_test_files(sandbox_path, exclude_roots=set(subdirs.values()))
    )
    if has_py_root:
        py_bin = "python" if mode == "docker" else _resolve_local_python_executable(sandbox_path, repo_path=repo_path)
        ignore_args = [
            f"--ignore={shlex.quote(rel)}"
            for rel in sorted(subdirs.keys())
            if not has_shell_metacharacters(rel)
        ]
        if ignore_args:
            return f"{py_bin} -m pytest {' '.join(ignore_args)}"
        return f"{py_bin} -m pytest"

    return None


def detect_verifiers(
    sandbox_path: Path,
    targets: Optional[list[CodeTarget]] = None,
    sandbox_mode: str = "local",
    repo_path: Optional[Path] = None,
) -> list[tuple[str, Path, str]]:
    """Detects verification commands from .patchpr.yaml or root + subprojects in a repository.

    Returns a deduplicated list of tuples: (subproject_or_check_name, working_dir, command).
    """
    profile_verifiers = _load_verification_profile(sandbox_path)
    if profile_verifiers is not None:
        return profile_verifiers

    mode = resolve_sandbox_mode(sandbox_mode)
    subdirs = _discover_subproject_dirs(sandbox_path, targets=targets)

    verifiers: list[tuple[str, Path, str]] = []
    if subdirs:
        root_cmd = _detect_root_monorepo_command(sandbox_path, subdirs, mode, repo_path=repo_path)
        if root_cmd:
            verifiers.append((".", sandbox_path, root_cmd))
        for k in sorted(subdirs.keys()):
            sub_repo = (repo_path / k) if repo_path is not None else None
            cmd = detect_test_command(subdirs[k], sandbox_mode=mode, repo_path=sub_repo)
            if cmd:
                verifiers.append((k, subdirs[k], cmd))
        return _dedupe_verifiers(verifiers)

    root_cmd = detect_test_command(sandbox_path, sandbox_mode=mode, repo_path=repo_path)
    return _dedupe_verifiers([(".", sandbox_path, root_cmd)] if root_cmd else [])


def _get_target_subproject(file_path: str, verifier_names: list[str]) -> str:
    """Finds which verifier sub-project a given file belongs to."""
    posix_path = Path(file_path).as_posix()
    named = [v for v in verifier_names if v != "."]
    named.sort(key=len, reverse=True)
    for name in named:
        if posix_path == name or posix_path.startswith(name + "/"):
            return name
    return "."


def _run_test(
    cmd: str,
    working_dir: Path,
    sandbox_path: Optional[Path] = None,
    executor: Optional[SandboxExecutor] = None,
) -> tuple[bool, str]:
    """Runs verification command inside sandbox using the configured SandboxExecutor."""
    active_executor = executor or LocalSubprocessExecutor()
    result = active_executor.execute(cmd, working_dir, sandbox_path=sandbox_path)
    return (result.returncode == 0 and not result.timed_out), result.output


def _compute_unified_diff(original_repo: Path, sandbox_repo: Path, edits: list[PatchEdit]) -> str:
    """Generates standard unified diff comparing original files against sandboxed files."""
    diff_chunks: list[str] = []
    unique_files = list(dict.fromkeys(e.file_path for e in edits))

    for rel_file in unique_files:
        try:
            orig_file = resolve_contained_path(original_repo, rel_file)
            sandbox_file = resolve_contained_path(sandbox_repo, rel_file)
        except (ValueError, OSError):
            continue

        if orig_file.is_file() and sandbox_file.is_file():
            orig_lines = orig_file.read_text(encoding="utf-8").splitlines(keepends=True)
            patched_lines = sandbox_file.read_text(encoding="utf-8").splitlines(keepends=True)

            diff = difflib.unified_diff(
                orig_lines,
                patched_lines,
                fromfile=f"a/{rel_file}",
                tofile=f"b/{rel_file}",
            )
            diff_chunks.extend(diff)

    return "".join(diff_chunks)


MAX_REFERENCED_FILE_CHARS = 8 * 1024
MAX_REFERENCED_TOTAL_CHARS = 32 * 1024
_SENSITIVE_NAME_RE = re.compile(
    r"secret|credential|passw|token|private[_-]?key|api[_-]?key|apikey", re.IGNORECASE
)
_SENSITIVE_FILENAMES = frozenset({"settings.py", "local_settings.py"})


def _is_sensitive_context_file(rel_posix: str) -> bool:
    """True for files that must never be sent to an AI provider as retry context."""
    if _is_forbidden_or_sensitive_path(rel_posix):
        return True
    name = Path(rel_posix).name.lower()
    return name in _SENSITIVE_FILENAMES or bool(_SENSITIVE_NAME_RE.search(name))


def _redact_context_text(text: str, known_secret_values: Iterable[str] = ()) -> str:
    """Redacts credentials by content (not filename) from file context; see patchpr.redaction."""
    return redact_for_llm(text, known_secret_values)


def _cap_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated {len(text) - limit} chars]..."


def _extract_referenced_repo_files(
    error_text: str, repo_dir: Path, known_secret_values: Iterable[str] = ()
) -> dict[str, str]:
    """Finds repo files mentioned in compiler/test/edit errors and returns bounded, redacted context.

    Sensitive files (env, keys, lockfiles, CI config, secret/credential/settings names) are skipped.
    Every other file, whatever its name or extension (config.py, appsettings.json, config.ts), is
    redacted by content, so a harmless-looking name never lets a credential through.
    Each file contributes at most MAX_REFERENCED_FILE_CHARS and the total is capped at
    MAX_REFERENCED_TOTAL_CHARS, because this text is sent to an external AI provider.
    """
    found_files: dict[str, str] = {}
    repo_resolved = repo_dir.resolve()

    # Match file paths (including file:// URIs, .mjs/.js/.ts/.py, etc.) and optional line numbers
    # e.g. file:///.../tests/client.test.mjs:53:10, src/types.ts:15:3, File "app.py", line 42, src/types.ts(15,3)
    # Longer extensions come first and the extension must end the token, so 'x.json' is never read as 'x.js'.
    pattern = re.compile(
        r"""(?:file://)?([a-zA-Z0-9_\-./\\]+\.(?:json|jsx|mjs|cjs|js|tsx|ts|py))(?![A-Za-z0-9_])(?:(?::|\(|\",\s+line\s+)(\d+))?""",
        re.IGNORECASE,
    )

    total_chars = 0
    for match in pattern.finditer(error_text):
        raw_path = match.group(1)
        line_str = match.group(2)
        line_num = int(line_str) if line_str and line_str.isdigit() else None

        p = Path(raw_path)
        try:
            if p.is_absolute():
                if raw_path.startswith("/workspace/"):
                    target = resolve_contained_path(
                        repo_dir, raw_path.removeprefix("/workspace/")
                    )
                else:
                    target = p.resolve()
                    if not target.is_relative_to(repo_resolved) or target == repo_resolved:
                        continue
            else:
                cand_clean = raw_path.lstrip("./").strip("'\"")
                target = resolve_contained_path(repo_dir, cand_clean)
        except (ValueError, OSError):
            continue

        if not target.is_file():
            continue
        try:
            rel_name = target.relative_to(repo_resolved).as_posix()
        except ValueError:
            continue
        if _is_sensitive_context_file(rel_name):
            continue

        try:
            all_lines = target.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        if line_num and 1 <= line_num <= len(all_lines):
            start_line = max(1, line_num - 15)
            end_line = min(len(all_lines), line_num + 15)
            formatted_lines = [
                f"{'>>> ' if i == line_num else '    '}{i:4d} | {all_lines[i - 1]}"
                for i in range(start_line, end_line + 1)
            ]
            content = (
                f"[Failing Line {line_num} (lines {start_line}-{end_line})]:\n"
                + "\n".join(formatted_lines)
            )
        elif rel_name not in found_files:
            content = "\n".join(all_lines)
        else:
            continue

        content = _cap_text(_redact_context_text(content, known_secret_values), MAX_REFERENCED_FILE_CHARS)
        previous = len(found_files.get(rel_name, ""))
        if total_chars - previous + len(content) > MAX_REFERENCED_TOTAL_CHARS:
            continue
        total_chars += len(content) - previous
        found_files[rel_name] = content

    return found_files


NO_EFFECTIVE_CHANGE_CHECK = "no_effective_change"
_CODE_TOKEN_PARSERS = {
    ".py": _PY_PARSER,
    ".ts": _TS_PARSER,
    ".mts": _TS_PARSER,
    ".cts": _TS_PARSER,
    ".tsx": _TSX_PARSER,
    ".js": _TSX_PARSER,
    ".jsx": _TSX_PARSER,
    ".mjs": _TSX_PARSER,
    ".cjs": _TSX_PARSER,
}


INCOMPLETE_COVERAGE_CHECK = "incomplete_change_coverage"
# Diffs consisting only of these tokens (a trailing comma, redundant parentheses, a semicolon)
# do not migrate anything.
_NEUTRAL_TOKENS = frozenset({",", ";", "(", ")"})


def _is_python_docstring(node: Any) -> bool:
    """A standalone string statement (docstring or bare string) has no effect on behaviour."""
    if node.type != "expression_statement":
        return False
    named = [c for c in node.children if c.is_named]
    return bool(named) and all(c.type in ("string", "concatenated_string") for c in named)


def _code_token_lines(text: str, suffix: str) -> list[tuple[str, int]]:
    """Returns (token, 1-based line) for the file's code tokens.

    Comments and whitespace never appear; Python docstrings/bare string statements are skipped.
    Files that cannot be parsed reliably fall back to whitespace-split tokens per line, which still
    ignores whitespace but treats comment text as code (never under-reports a change).
    """
    parser = _CODE_TOKEN_PARSERS.get(suffix.lower())
    data = text.encode("utf-8")
    tree = parser.parse(data) if parser is not None else None
    if tree is None or tree.root_node.has_error:
        return [(tok, n) for n, line in enumerate(text.splitlines(), 1) for tok in line.split()]
    is_python = parser is _PY_PARSER
    tokens: list[tuple[str, int]] = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if "comment" in node.type or (is_python and _is_python_docstring(node)):
            continue
        if node.child_count == 0:
            tokens.append((data[node.start_byte : node.end_byte].decode("utf-8", "replace"), node.start_point[0] + 1))
            continue
        stack.extend(reversed(node.children))
    return tokens


def _code_tokens(text: str, suffix: str) -> Optional[list[str]]:
    """Returns the file's code tokens (see _code_token_lines)."""
    return [tok for tok, _ in _code_token_lines(text, suffix)]


def _effective_changed_lines(
    original_root: Path, patched_root: Path, applied: list[PatchEdit]
) -> dict[str, set[int]]:
    """Maps each edited file to the ORIGINAL line numbers where code tokens actually changed.

    Comment, whitespace, docstring and punctuation-only differences produce no lines, so a file
    whose edits are purely cosmetic is absent from the result. Insertions are attributed to the
    original line at the insertion point.
    """
    changed: dict[str, set[int]] = {}
    for rel in dict.fromkeys(e.file_path for e in applied):
        try:
            before = resolve_contained_path(original_root, rel).read_text(encoding="utf-8")
            after = resolve_contained_path(patched_root, rel).read_text(encoding="utf-8")
        except (ValueError, OSError, UnicodeDecodeError):
            continue
        if before == after:
            continue
        suffix = Path(rel).suffix
        old = _code_token_lines(before, suffix)
        new = _code_token_lines(after, suffix)
        matcher = difflib.SequenceMatcher(a=[t for t, _ in old], b=[t for t, _ in new], autojunk=False)
        lines: set[int] = set()
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                continue
            diff_tokens = {t for t, _ in old[i1:i2]} | {t for t, _ in new[j1:j2]}
            if diff_tokens <= _NEUTRAL_TOKENS:
                continue
            if i2 > i1:
                lines.update(line for _, line in old[i1:i2])
            elif old:
                lines.add(old[min(i1, len(old) - 1)][1])
            else:
                lines.add(1)
        if lines:
            changed[rel] = lines
    return changed


def _has_effective_code_change(original_root: Path, patched_root: Path, applied: list[PatchEdit]) -> bool:
    """True if the applied edits change at least one file beyond comments, whitespace and docstrings."""
    return bool(_effective_changed_lines(original_root, patched_root, applied))


def _change_coverage(
    changes: list[BreakingChange],
    targets: list[CodeTarget],
    changed_lines: dict[str, set[int]],
) -> tuple[list[BreakingChange], list[BreakingChange]]:
    """Returns (uncovered, unlocated) non-review breaking changes.

    A change is covered when an effective code change falls inside the line span of a target the
    locator matched to that change. Test-file targets only count when the change has no other
    target, so editing a test cannot stand in for migrating the client code.
    unlocated changes matched no code at all; they are reported, not treated as covered.
    """
    uncovered: list[BreakingChange] = []
    unlocated: list[BreakingChange] = []
    for change in dict.fromkeys(c for c in changes if not c.requires_review):
        located = [t for t in targets if change in t.matched_changes]
        if not located:
            unlocated.append(change)
            continue
        non_test = [t for t in located if not _is_test_file(t.file_path)]
        candidates = non_test or located
        if not any(
            changed_lines.get(t.file_path, set()) & set(range(t.start_line, t.end_line + 1))
            for t in candidates
        ):
            uncovered.append(change)
    return uncovered, unlocated


def _describe_change(change: BreakingChange) -> str:
    field = f" [{change.field_path}]" if change.field_path else ""
    return f"{change.change_type.value}: {change.method} {change.path}{field}"


def _summarize_check_output(output: str, max_chars: int = 2000) -> Optional[str]:
    """Redacts, then trims and bounds check output for CheckResult summaries."""
    trimmed = redact_for_llm(output or "").strip()
    if not trimmed:
        return None
    if len(trimmed) <= max_chars:
        return trimmed
    half = (max_chars - 25) // 2
    return f"{trimmed[:half]}\n...[truncated]...\n{trimmed[-half:]}"



def _run_baseline_checks(
    resolved_repo: Path,
    mode: str,
    executor: SandboxExecutor,
    explicit_cmd: str | None,
    active_targets: list[CodeTarget] | None,
    command_timeout_cap: int,
) -> tuple[list[CheckResult], str | None]:
    """Runs the verification command(s) against the UNPATCHED repository.

    Uses its own fresh sandbox copy (never the workspace the patch is verified in, so caches or
    build output from this run cannot influence the post-patch run) and the same command
    selection as the post-patch run. The result is evidence only and never raises: if the
    baseline cannot run, verification proceeds without it. Returns (checks, error_note).
    """
    try:
        ws = SandboxWorkspace(resolved_repo, mode=mode)
        with ws as sandbox_path:
            ws.enforce_lifetime("sandbox_baseline")
            if explicit_cmd:
                verifiers = [(".", sandbox_path, explicit_cmd)]
            else:
                verifiers = detect_verifiers(
                    sandbox_path,
                    targets=active_targets,
                    sandbox_mode=mode,
                    repo_path=resolved_repo,
                )
            checks: list[CheckResult] = []
            for name, cwd, cmd in verifiers:
                remaining_s = ws.enforce_lifetime("sandbox_baseline")
                exec_timeout = max(1, min(command_timeout_cap, int(remaining_s)))
                print(f"   🧪 Running pre-patch baseline [{name}]: {cmd}...", flush=True)
                t0 = time.perf_counter()
                exec_res = executor.execute(cmd, cwd, sandbox_path=sandbox_path, timeout=exec_timeout)
                duration = round(time.perf_counter() - t0, 4)
                if exec_res.timed_out:
                    status: Literal["passed", "failed", "timed_out", "skipped"] = "timed_out"
                elif exec_res.returncode == 0:
                    status = "passed"
                else:
                    status = "failed"
                checks.append(
                    CheckResult(
                        name=name,
                        status=status,
                        command=cmd,
                        duration_seconds=duration,
                        output_summary=_summarize_check_output(exec_res.output),
                    )
                )
                print(f"   {'✅' if status == 'passed' else '❌'} Pre-patch baseline [{name}] {status.upper()}.", flush=True)
            return checks, None
    except Exception as exc:  # noqa: BLE001 - the baseline is evidence only; it never blocks verification
        note = redact_for_llm(str(exc)).strip()[:300] or type(exc).__name__
        print(f"   ⚠️  Pre-patch baseline could not run: {note}", flush=True)
        return [], f"Pre-patch baseline could not run: {note}"


def compare_baseline(
    baseline: list[CheckResult], post: list[CheckResult]
) -> tuple[str | None, str | None]:
    """Compares pre-patch and post-patch command results: (verdict, human-readable summary).

    Only checks that ran a command count; skipped checks prove nothing either way. Returns
    (None, None) when either side has no such check. The verdict describes the test commands
    only; it never changes whether the migration counts as verified.
    """
    before = [c for c in baseline if c.command and c.status != "skipped"]
    after = [c for c in post if c.command and c.status != "skipped"]
    if not before or not after:
        return None, None
    before_failed = sum(1 for c in before if c.status != "passed")
    after_failed = sum(1 for c in after if c.status != "passed")
    if after_failed == 0 and before_failed:
        return BASELINE_FAILED_BEFORE_PASSED_AFTER, (
            f"Pre-patch: {before_failed} of {len(before)} check(s) failed against the unpatched code. "
            f"Post-patch: all {len(after)} check(s) passed."
        )
    if after_failed == 0:
        return BASELINE_PASSED_BEFORE_AND_AFTER, BASELINE_COVERAGE_CAVEAT
    if before_failed == 0:
        return BASELINE_REGRESSED, (
            f"Pre-patch: all {len(before)} check(s) passed. Post-patch: {after_failed} of {len(after)} "
            "check(s) failed, so the patch introduced failures."
        )
    return BASELINE_STILL_FAILING, (
        f"Pre-patch: {before_failed} of {len(before)} check(s) already failed before PatchPR changed "
        f"anything. Post-patch: {after_failed} of {len(after)} check(s) still fail."
    )


def verify_in_sandbox(
    repo_path: Path,
    edits: list[PatchEdit],
    test_cmd: Optional[str] = None,
    client: Any = None,
    changes: Optional[list[BreakingChange]] = None,
    targets: Optional[list[CodeTarget]] = None,
    max_retries: int = 1,
    apply_to_repo: bool = False,
    sandbox_mode: Optional[str] = None,
    dependency_prep: Optional[DependencyPrepResult] = None,
    creds: Optional[ProviderCredentials] = None,
    run_baseline: bool = False,
) -> MigrationResult:
    """Verifies edits inside an isolated sandbox with automatic 1-shot retry on failure.

    With run_baseline, the same verification command(s) first run against the unpatched
    repository (in a separate sandbox), so the result records before -> after evidence. Skipped
    when there are no edits or verification cannot run (e.g. dependency preparation failed).
    """
    resolved_repo = Path(repo_path).resolve()
    mode = resolve_sandbox_mode(sandbox_mode)
    executor = create_executor(mode)
    command_timeout_cap = get_verify_command_timeout()
    current_edits = list(edits)
    explicit_cmd = test_cmd.strip() if isinstance(test_cmd, str) and test_cmd.strip() else None

    attempt = 0
    secret_scan: SecretScan | None = None
    # Credentials written into an operator-supplied verify command can be echoed by the runner.
    cmd_secret_values = frozenset(collect_secret_values(explicit_cmd or ""))
    last_output = ""
    last_passed = False
    last_applied: list[PatchEdit] = []
    last_checks: list[CheckResult] = []
    last_edit_errors: list[str] = []
    last_outcome = MigrationOutcome.VERIFICATION_FAILED
    last_effective = False
    last_changed_lines: dict[str, set[int]] = {}
    diff_str = ""
    active_targets: Optional[list[CodeTarget]] = targets
    if active_targets is None and changes:
        active_targets = locate_affected_targets(resolved_repo, changes)

    active_dep_prep = (
        dependency_prep
        if dependency_prep is not None
        else inspect_dependency_support(resolved_repo)
    )
    should_verify = True
    if explicit_cmd and has_shell_metacharacters(explicit_cmd):
        should_verify = False
        last_output = f"Disallowed shell metacharacters in verification command: {explicit_cmd!r}"
        last_outcome = MigrationOutcome.NEEDS_REVIEW
        last_checks = [
            CheckResult(
                name="invalid_verification_profile",
                status="failed",
                command=None,
                duration_seconds=0.0,
                output_summary=_summarize_check_output(last_output),
            )
        ]
    elif not active_dep_prep.supported:
        should_verify = False
        last_output = active_dep_prep.summary
        last_outcome = MigrationOutcome.NEEDS_REVIEW
        last_checks = [
            CheckResult(
                name=active_dep_prep.check_name or "dependency_preparation",
                status="skipped",
                command=None,
                duration_seconds=0.0,
                output_summary=_summarize_check_output(active_dep_prep.summary),
            )
        ]
    elif dependency_prep is not None and not dependency_prep.complete:
        should_verify = False
        last_output = dependency_prep.summary
        last_outcome = MigrationOutcome.NEEDS_REVIEW
        last_checks = [
            CheckResult(
                name=dependency_prep.check_name or "dependency_preparation",
                status="failed",
                command=None,
                duration_seconds=0.0,
                output_summary=_summarize_check_output(dependency_prep.summary),
            )
        ]

    baseline_checks: list[CheckResult] = []
    baseline_note: str | None = None
    if run_baseline and should_verify and current_edits:
        baseline_checks, baseline_note = _run_baseline_checks(
            resolved_repo, mode, executor, explicit_cmd, active_targets, command_timeout_cap
        )

    while should_verify and attempt <= max_retries:
        try:
            print(
                f"   📦 Copying repository to isolated sandbox (attempt {attempt + 1}, mode={mode})...",
                flush=True,
            )
            ws = SandboxWorkspace(resolved_repo, mode=mode)
            with ws as sandbox_path:
                ws.enforce_lifetime("sandbox_pre_verify")
                edit_errors: list[str] = []
                policy_valid_edits, policy_errors = validate_patch_policy(
                    current_edits,
                    active_targets,
                    sandbox_path,
                )
                edit_errors.extend(policy_errors)
                applied = apply_edits_safely(
                    sandbox_path,
                    policy_valid_edits,
                    errors=edit_errors,
                )
                last_applied = applied
                last_edit_errors = list(edit_errors)

                enforce_workspace_quotas(
                    sandbox_path,
                    max_bytes=get_max_workspace_bytes(),
                    max_files=get_max_file_count(),
                    stage="sandbox_pre_verify",
                )

                used_profile = False
                if explicit_cmd:
                    verifiers = [(".", sandbox_path, explicit_cmd)]
                    subdirs = {}
                else:
                    used_profile = any(
                        (sandbox_path / fname).exists() for fname in (".patchpr.yaml", ".patchpr.yml")
                    )
                    verifiers = detect_verifiers(
                        sandbox_path,
                        targets=active_targets,
                        sandbox_mode=mode,
                        repo_path=resolved_repo,
                    )
                    subdirs = (
                        {}
                        if used_profile
                        else _discover_subproject_dirs(sandbox_path, targets=active_targets)
                    )
                verifier_names = [v[0] for v in verifiers]

                verifier_results: dict[str, dict[str, Any]] = {}
                attempt_checks: list[CheckResult] = []
                all_passed = True
                any_timed_out = False
                output_parts: list[str] = []

                for name, cwd, cmd in verifiers:
                    remaining_s = ws.enforce_lifetime("sandbox_verify")
                    exec_timeout = max(1, min(command_timeout_cap, int(remaining_s)))
                    print(f"   🧪 Running sandbox verification [{name}]: {cmd}...", flush=True)
                    t0 = time.perf_counter()
                    exec_res = executor.execute(
                        cmd,
                        cwd,
                        sandbox_path=sandbox_path,
                        timeout=exec_timeout,
                    )
                    duration = round(time.perf_counter() - t0, 4)
                    v_passed = exec_res.returncode == 0 and not exec_res.timed_out
                    v_output = exec_res.output
                    if exec_res.timed_out:
                        any_timed_out = True
                        check_status: Literal["passed", "failed", "timed_out", "skipped"] = "timed_out"
                    elif v_passed:
                        check_status = "passed"
                    else:
                        check_status = "failed"
                    attempt_checks.append(
                        CheckResult(
                            name=name,
                            status=check_status,
                            command=cmd,
                            duration_seconds=duration,
                            output_summary=_summarize_check_output(v_output),
                        )
                    )
                    status_label = "PASSED" if v_passed else "FAILED"
                    print(
                        f"   {'✅' if v_passed else '❌'} Sandbox verification [{name}] {status_label}.",
                        flush=True,
                    )
                    verifier_results[name] = {"passed": v_passed, "output": v_output}
                    if not v_passed:
                        all_passed = False
                    output_parts.append(f"[{name}] {status_label}:\n{v_output}")

                enforce_workspace_quotas(
                    sandbox_path,
                    max_bytes=get_max_workspace_bytes(),
                    max_files=get_max_file_count(),
                    stage="sandbox_post_verify",
                )

                dep_incomplete_failure = False
                if not all_passed:
                    for name, vres in verifier_results.items():
                        if vres.get("passed"):
                            continue
                        missing_pkg = detect_missing_dependency_error(
                            vres.get("output", ""), resolved_repo
                        )
                        if missing_pkg and (
                            dependency_prep is None
                            or not active_dep_prep.complete
                            or has_node_lifecycle_build_scripts(resolved_repo)
                        ):
                            dep_status: Literal["failed", "skipped"] = (
                                "skipped"
                                if (
                                    dependency_prep is None
                                    and not has_node_lifecycle_build_scripts(resolved_repo)
                                )
                                else "failed"
                            )
                            dep_msg = (
                                f"Verification check '{name}' failed due to missing third-party "
                                f"package '{missing_pkg}' while dependency preparation was "
                                f"{'skipped' if dep_status == 'skipped' else 'incomplete'}."
                            )
                            attempt_checks.append(
                                CheckResult(
                                    name="dependency_preparation",
                                    status=dep_status,
                                    command=None,
                                    duration_seconds=0.0,
                                    output_summary=dep_msg,
                                )
                            )
                            output_parts.append(
                                f"[dependency_preparation] {dep_status.upper()}:\n{dep_msg}"
                            )
                            dep_incomplete_failure = True
                            break

                # Record skipped checks for TS projects/subprojects lacking tsc & npm test
                missing_ts_names = (
                    [
                        k for k in sorted(subdirs)
                        if k not in verifier_results and (subdirs[k] / "tsconfig.json").exists()
                    ]
                    if subdirs
                    else (
                        ["auto-detect"]
                        if not verifiers and not explicit_cmd and (sandbox_path / "tsconfig.json").exists()
                        else []
                    )
                )
                for name in missing_ts_names:
                    attempt_checks.append(
                        CheckResult(
                            name=name,
                            status="skipped",
                            command=None,
                            duration_seconds=0.0,
                            output_summary=_MISSING_TSC_MSG,
                        )
                    )
                    all_passed = False
                    output_parts.append(f"[{name}] SKIPPED:\n{_MISSING_TSC_MSG}")
                    print(f"   ⚠️  [{name}] {_MISSING_TSC_MSG}", flush=True)

                if not attempt_checks:
                    no_harness_msg = (
                        "No test or typecheck harness was detected in the repository; "
                        "manual review required."
                    )
                    attempt_checks.append(
                        CheckResult(
                            name="auto-detect",
                            status="skipped",
                            command=None,
                            duration_seconds=0.0,
                            output_summary=no_harness_msg,
                        )
                    )
                    all_passed = False
                    output_parts.append(f"[auto-detect] SKIPPED:\n{no_harness_msg}")
                    print(f"   ⚠️  {no_harness_msg}", flush=True)

                # A search block that matches nothing is only a warning once the applied edits turned
                # failing checks green. If the checks also passed before the patch, they cannot show
                # whether a call site was missed: needs review. Every other edit error stays fatal.
                unmatched_only = (
                    bool(edit_errors)
                    and bool(applied)
                    and all_passed
                    and all(e.startswith("Search block not found in ") for e in edit_errors)
                )
                proven = compare_baseline(baseline_checks, attempt_checks)[0] == BASELINE_FAILED_BEFORE_PASSED_AFTER
                if edit_errors:
                    all_passed = unmatched_only and proven
                    label = (
                        "Warning: unapplied edit(s), checks passed without them"
                        if unmatched_only
                        else "Unapplied Edit Errors"
                    )
                    err_summary = f"{label}:\n" + "\n".join(f"- {e}" for e in edit_errors)
                    output_parts.insert(0, err_summary)
                    for err in edit_errors:
                        for name in verifier_names:
                            if name in verifier_results:
                                if name == "." or f" in {name}/" in err or f" for {name}/" in err or f" {name}/" in err:
                                    verifier_results[name]["passed"] = False

                has_real_check = any(c.status != "skipped" for c in attempt_checks)
                has_skipped_check = any(c.status == "skipped" for c in attempt_checks)
                has_failed_check = any(c.status in ("failed", "timed_out") for c in attempt_checks)
                last_checks = attempt_checks
                last_passed = (
                    has_real_check
                    and not has_skipped_check
                    and all(c.status == "passed" for c in attempt_checks)
                    and all_passed
                )
                if dep_incomplete_failure:
                    last_outcome = MigrationOutcome.NEEDS_REVIEW
                    last_passed = False
                    last_output = "\n\n".join(output_parts)
                    diff_str = _compute_unified_diff(resolved_repo, sandbox_path, applied)
                    break

                if not has_real_check or (
                    has_skipped_check and not has_failed_check and not any_timed_out and len(edit_errors) == 0
                ):
                    last_outcome = MigrationOutcome.NEEDS_REVIEW
                elif last_passed:
                    last_outcome = MigrationOutcome.VERIFIED
                elif unmatched_only or (
                    any("[POLICY VIOLATION]" in err for err in edit_errors) and not has_failed_check and not any_timed_out
                ):
                    last_outcome = MigrationOutcome.NEEDS_REVIEW
                else:
                    last_outcome = MigrationOutcome.VERIFICATION_FAILED

                last_output = "\n\n".join(output_parts)
                diff_str = _compute_unified_diff(resolved_repo, sandbox_path, applied)
                last_changed_lines = _effective_changed_lines(resolved_repo, sandbox_path, applied)
                last_effective = bool(last_changed_lines)

                # Includes proven runs with unmatched edits: a retry regenerates whole files and could
                # break the patch that just turned the checks green.
                if last_passed or any_timed_out:
                    break
                if (not has_real_check or not has_failed_check) and not edit_errors:
                    break

                # If verification failed and retries remain, attempt self-correction
                current_attempt = attempt + 1
                attempt += 1
                if attempt <= max_retries and (changes or active_targets or client is not None):
                    affected_files: list[str] = []
                    if edit_errors:
                        affected_files = list(dict.fromkeys(e.file_path for e in current_edits if e not in applied))
                        if not affected_files:
                            for err in edit_errors:
                                m = re.search(r"(?:in|for|File not found:)\s+([^\s:\n]+)", err)
                                if m and m.group(1) not in affected_files:
                                    affected_files.append(m.group(1))
                        print(
                            f"   ⚠️  Attempt {current_attempt} had {len(edit_errors)} unapplied edit(s) despite tests; retrying affected file(s)...",
                            flush=True,
                        )
                        if affected_files:
                            print(
                                f"       Affected file(s): {', '.join(affected_files)}",
                                flush=True,
                            )

                    if active_targets and changes:
                        try:
                            # Scoped retry: identify passing and failing sub-projects
                            passing_subprojects = {
                                name for name, res in verifier_results.items() if res.get("passed")
                            }
                            failing_subprojects = {
                                name for name, res in verifier_results.items() if not res.get("passed")
                            }

                            if passing_subprojects and failing_subprojects:
                                kept_edits = [
                                    e for e in current_edits
                                    if _get_target_subproject(e.file_path, verifier_names) in passing_subprojects
                                ]
                                failing_targets = [
                                    t for t in active_targets
                                    if _get_target_subproject(t.file_path, verifier_names) in failing_subprojects
                                ]
                            else:
                                kept_edits = []
                                failing_targets = active_targets

                            # Checks passed and only some edits did not apply: regenerate just those
                            # files, each with only its own errors, not every target with the whole
                            # failure log (a mega-prompt the provider rejects with HTTP 413).
                            unapplied_targets = [t for t in active_targets if t.file_path in affected_files]
                            unapplied_only = bool(edit_errors) and not has_failed_check and bool(unapplied_targets)
                            if unapplied_only:
                                kept_edits = [e for e in current_edits if e.file_path not in affected_files]
                                failing_targets = unapplied_targets

                            if not failing_targets:
                                break

                            failing_outputs = [
                                f"[{name} FAILED]:\n{verifier_results[name]['output']}"
                                for name in failing_subprojects
                                if name in verifier_results
                            ]
                            failure_context = "\n\n".join(failing_outputs) if failing_outputs else last_output
                            if edit_errors:
                                err_summary = "Unapplied Edit Errors:\n" + "\n".join(f"- {e}" for e in edit_errors)
                                failure_context = f"{err_summary}\n\n{failure_context}" if failure_context else err_summary

                            # Literal secrets anywhere in the checkout (incl. .env/config files) are
                            # learned locally so copies echoed by the test runner are scrubbed too.
                            if secret_scan is None:
                                secret_scan = scan_repository_secrets(
                                    resolved_repo, max_files=get_max_file_count()
                                )
                            if not secret_scan.complete:
                                # Fail closed: without a complete scan, a secret printed by a test
                                # with no recognisable name or format could not be scrubbed, so no
                                # test output is sent to the provider at all.
                                skip_msg = (
                                    "[AI retry skipped: repository secret scan incomplete ("
                                    + "; ".join(secret_scan.incomplete_reasons)
                                    + "); failure output was not sent to the AI provider.]"
                                )
                                print(f"   🔒 {skip_msg}", flush=True)
                                last_output = f"{last_output}\n{skip_msg}".strip()
                                break
                            repo_secret_values = secret_scan.values | cmd_secret_values
                            base_kwargs: dict[str, Any] = {"changes": changes, "client": client}
                            if creds is not None:
                                base_kwargs["creds"] = creds
                            if unapplied_only:
                                new_edits = []
                                for fp in dict.fromkeys(t.file_path for t in failing_targets):
                                    mention = re.compile(rf"(?<![\w./-]){re.escape(fp)}(?![\w/-])")
                                    file_errors = [
                                        e for e in edit_errors if mention.search(e.split("\n", 1)[0])
                                    ] or edit_errors
                                    file_context = "Unapplied Edit Errors:\n" + "\n".join(
                                        f"- {clip_middle(e, 1500)}" for e in file_errors
                                    )
                                    new_edits += generate_patches(
                                        **base_kwargs,
                                        targets=[t for t in failing_targets if t.file_path == fp],
                                        error_context=redact_for_llm(file_context, repo_secret_values),
                                    )
                                if not new_edits:
                                    break
                                current_edits = kept_edits + list(new_edits)
                                continue
                            referenced = _extract_referenced_repo_files(
                                failure_context, sandbox_path, repo_secret_values
                            )
                            if not referenced:
                                referenced = _extract_referenced_repo_files(
                                    failure_context, resolved_repo, repo_secret_values
                                )

                            retry_context = failure_context
                            if referenced:
                                context_parts = [
                                    failure_context,
                                    "",
                                    "REFERENCED REPOSITORY SOURCE FILES (for accurate context):",
                                ]
                                for file_rel, content in referenced.items():
                                    context_parts.append(f"\n--- Content of '{file_rel}' ---")
                                    context_parts.append(content)
                                retry_context = "\n".join(context_parts)
                            retry_context = redact_for_llm(retry_context, repo_secret_values)

                            retried_edits = generate_patches(
                                **base_kwargs, targets=failing_targets, error_context=retry_context
                            )
                            if retried_edits:
                                if hasattr(retried_edits, "edits"):
                                    new_edits = retried_edits.edits
                                elif isinstance(retried_edits, list):
                                    new_edits = retried_edits
                                else:
                                    new_edits = list(retried_edits)
                                current_edits = kept_edits + list(new_edits)
                                continue
                        except ProviderAuthError:
                            raise
                        except TokenBudgetExceededError as err:
                            last_output += f"\n[AI retry skipped: {err}]"
                            break
                        except Exception as err:
                            last_output += f"\n[Patcher Retry Error: {err}]"
                            break
                break
        except InvalidVerificationProfileError as exc:
            last_passed = False
            last_outcome = MigrationOutcome.NEEDS_REVIEW
            last_output = str(exc)
            last_checks = [
                CheckResult(
                    name="invalid_verification_profile",
                    status="failed",
                    command=None,
                    duration_seconds=0.0,
                    output_summary=_summarize_check_output(last_output),
                )
            ]
            print(f"   ❌ Invalid verification profile: {last_output}", flush=True)
            break
        except WorkspaceQuotaExceededError as exc:
            last_passed = False
            last_outcome = MigrationOutcome.NEEDS_REVIEW
            last_output = str(exc)
            last_checks = [
                CheckResult(
                    name="quota_exceeded",
                    status="failed",
                    command=explicit_cmd,
                    duration_seconds=0.0,
                    output_summary=_summarize_check_output(last_output),
                )
            ]
            print(f"   ❌ Workspace quota exceeded: {last_output}", flush=True)
            break
        except subprocess.TimeoutExpired as e:
            last_passed = False
            last_outcome = MigrationOutcome.VERIFICATION_FAILED
            last_output = f"Test execution timed out after {e.timeout}s: {e}"
            if not last_checks:
                last_checks = [
                    CheckResult(
                        name="sandbox",
                        status="timed_out",
                        command=explicit_cmd,
                        duration_seconds=float(e.timeout) if e.timeout else None,
                        output_summary=_summarize_check_output(last_output),
                    )
                ]
            print(f"   ❌ Verification timed out after {e.timeout}s.", flush=True)
            break

    # Strict verification rule: never mark VERIFIED / verification_passed=True without real checks
    if any(
        c.name
        in (
            "quota_exceeded",
            "dependency_preparation",
            "dependency_prep_incomplete",
            "invalid_verification_profile",
        )
        and c.status in ("failed", "skipped")
        for c in last_checks
    ):
        last_passed = False
        last_outcome = MigrationOutcome.NEEDS_REVIEW
    elif not last_checks or all(c.status == "skipped" for c in last_checks):
        last_passed = False
        last_outcome = MigrationOutcome.NEEDS_REVIEW
    elif any(c.status == "skipped" for c in last_checks):
        last_passed = False
        if not any(c.status in ("failed", "timed_out") for c in last_checks):
            last_outcome = MigrationOutcome.NEEDS_REVIEW

    # Passing tests only prove the API migration if the patch actually changed code that
    # the breaking changes affect. Zero edits, or comment/whitespace-only edits, are not proof.
    if last_outcome == MigrationOutcome.VERIFIED and active_targets and not last_effective:
        reason = (
            "Checks passed, but no edit changed code (zero edits, or comment/whitespace-only "
            f"edits) for {len(active_targets)} affected target(s); the migration is unproven."
        )
        last_passed = False
        last_outcome = MigrationOutcome.NEEDS_REVIEW
        last_checks = [
            *last_checks,
            CheckResult(
                name=NO_EFFECTIVE_CHANGE_CHECK,
                status="skipped",
                command=None,
                duration_seconds=0.0,
                output_summary=reason,
            ),
        ]
        last_output = f"{last_output}\n\n{reason}".strip()

    # Every breaking change the locator tied to code must be addressed by an effective edit inside
    # one of its targets; passing tests after a partial migration prove nothing about the rest.
    if last_outcome == MigrationOutcome.VERIFIED and active_targets and changes:
        uncovered, unlocated = _change_coverage(changes, active_targets, last_changed_lines)
        if uncovered:
            reason = (
                f"Checks passed, but {len(uncovered)} breaking change(s) located in the code have no "
                "effective edit in any of their affected targets; the migration is incomplete:\n"
                + "\n".join(f"- {_describe_change(c)}" for c in uncovered)
            )
            last_passed = False
            last_outcome = MigrationOutcome.NEEDS_REVIEW
            last_checks = [
                *last_checks,
                CheckResult(
                    name=INCOMPLETE_COVERAGE_CHECK,
                    status="skipped",
                    command=None,
                    duration_seconds=0.0,
                    output_summary=_summarize_check_output(reason),
                ),
            ]
            last_output = f"{last_output}\n\n{reason}".strip()
        elif unlocated:
            last_output = (
                f"{last_output}\n\nNote: {len(unlocated)} breaking change(s) matched no code in this "
                "repository and were not migrated:\n"
                + "\n".join(f"- {_describe_change(c)}" for c in unlocated)
            ).strip()

    # If verification succeeded and user requested --apply, write to real repo
    if last_passed and apply_to_repo:
        apply_errors: list[str] = []
        try:
            real_valid_edits, real_policy_errors = validate_patch_policy(
                last_applied,
                active_targets,
                resolved_repo,
            )
            apply_errors.extend(real_policy_errors)
            # All-or-nothing: the customer's repository is never left partially patched.
            real_applied = (
                []
                if real_policy_errors
                else apply_edits_safely(
                    resolved_repo, real_valid_edits, errors=apply_errors, atomic=True
                )
            )
        except Exception as exc:
            apply_errors.append(str(exc))
            real_applied = []
        if apply_errors or len(real_applied) != len(last_applied):
            last_edit_errors.extend(apply_errors)
            last_outcome = MigrationOutcome.APPLY_FAILED
            apply_err_summary = "Apply to repository failed:\n" + "\n".join(
                f"- {e}" for e in apply_errors
            )
            last_output = f"{last_output}\n\n{apply_err_summary}".strip()

    targets_count = len(active_targets) if active_targets is not None else 0

    # Everything below is persisted (job records, API), printed (CLI, Action logs) or shown in
    # step summaries. Content redaction already ran on sandbox output; values learned from the
    # repository also scrub nameless echoes (e.g. a password printed by a failing assertion).
    if last_output or last_checks or diff_str or last_edit_errors:
        if secret_scan is None:
            secret_scan = scan_repository_secrets(resolved_repo, max_files=get_max_file_count())
        known = secret_scan.values | cmd_secret_values
        last_output = redact_for_llm(last_output, known)
        diff_str = redact_for_llm(diff_str, known)
        last_edit_errors = [redact_for_llm(e, known) for e in last_edit_errors]
        last_checks = [
            c.model_copy(update={"output_summary": redact_for_llm(c.output_summary, known)})
            if c.output_summary
            else c
            for c in last_checks
        ]
    if baseline_checks:
        if secret_scan is None:
            secret_scan = scan_repository_secrets(resolved_repo, max_files=get_max_file_count())
        known = secret_scan.values | cmd_secret_values
        baseline_checks = [
            c.model_copy(update={"output_summary": redact_for_llm(c.output_summary, known)})
            if c.output_summary
            else c
            for c in baseline_checks
        ]
    baseline_verdict, baseline_summary = compare_baseline(baseline_checks, last_checks)
    if baseline_summary is None and baseline_note:
        baseline_summary = baseline_note

    return MigrationResult(
        changes=changes or [],
        targets_found=targets_count,
        edits_applied=last_applied,
        verification_passed=last_passed,
        verification_output=last_output,
        unified_diff=diff_str,
        outcome=last_outcome,
        checks=last_checks,
        unapplied_errors=last_edit_errors,
        baseline_checks=baseline_checks,
        baseline_verdict=baseline_verdict,
        baseline_summary=baseline_summary,
    )
