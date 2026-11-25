"""Sandboxed verification engine for applying and testing patches in isolation."""

import difflib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Optional

from patchpr.locator import locate_affected_targets
from patchpr.models import BreakingChange, CodeTarget, MigrationResult, PatchEdit
from patchpr.patcher import apply_edits_safely, generate_patches, resolve_contained_path

SAFE_ENV_ALLOWLIST = frozenset({
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "VIRTUAL_ENV",
    "PYTHONPATH",
    "NODE_PATH",
    "CI",
})

BLOCKED_ENV_VARS = frozenset({
    "GROQ_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GITHUB_APP_PRIVATE_KEY",
    "DATABASE_URL",
    "OPENAI_API_KEY",
})


def _build_sandbox_env(
    working_dir: Path,
    sandbox_path: Optional[Path] = None,
    base_env: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Builds a minimal, sanitized environment dictionary for verification subprocesses.

    Only forwards safe runtime variables from base_env (or os.environ), explicitly stripping
    any API keys, database credentials, or ambient host secrets.
    """
    source_env = base_env if base_env is not None else os.environ
    root_path = sandbox_path or working_dir

    env: dict[str, str] = {}
    for key in SAFE_ENV_ALLOWLIST:
        if key in source_env and key not in BLOCKED_ENV_VARS:
            env[key] = source_env[key]

    py_path = f"{working_dir}{os.pathsep}{root_path}"
    if "PYTHONPATH" in env and env["PYTHONPATH"]:
        env["PYTHONPATH"] = f"{py_path}{os.pathsep}{env['PYTHONPATH']}"
    else:
        env["PYTHONPATH"] = py_path

    return env


def _copy_repo_to_sandbox(src: Path, dst: Path) -> None:
    """Copies repo files to sandbox while ignoring VCS, caches, and heavy environments."""
    ignored_names = {
        ".git",
        "venv",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
    }

    def _ignore(directory: str, names: list[str]) -> set[str]:
        return {n for n in names if n in ignored_names}

    shutil.copytree(src, dst, ignore=_ignore, symlinks=True, dirs_exist_ok=True)

    # Symlink node_modules (at root and subprojects) if present so TypeScript/JavaScript tools can resolve packages
    node_modules_candidates = (
        list(src.glob("node_modules"))
        + list(src.glob("*/node_modules"))
        + list(src.glob("*/*/node_modules"))
    )
    for node_mod in node_modules_candidates:
        if node_mod.is_dir():
            rel = node_mod.relative_to(src)
            target = dst / rel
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


def detect_test_command(sandbox_path: Path) -> str:
    """Auto-detects the appropriate test/typecheck command for the sandbox repository."""
    # 1. TypeScript / Node project indicators
    has_tsconfig = (sandbox_path / "tsconfig.json").exists()
    package_json = sandbox_path / "package.json"
    has_package_json = package_json.exists()

    if has_tsconfig or has_package_json:
        has_real_test = False
        if has_package_json:
            try:
                data = json.loads(package_json.read_text(encoding="utf-8"))
                test_script = str(data.get("scripts", {}).get("test", "")).strip()
                if test_script and "no test specified" not in test_script.lower():
                    has_real_test = True
            except Exception:
                pass

        # Determine tsc invocation: prefer local ./node_modules/.bin/tsc
        local_tsc = sandbox_path / "node_modules" / ".bin" / "tsc"
        if local_tsc.exists():
            tsc_cmd = "./node_modules/.bin/tsc --noEmit"
        elif shutil.which("tsc"):
            tsc_cmd = "tsc --noEmit"
        elif shutil.which("npx"):
            tsc_cmd = "npx tsc --noEmit"
        else:
            tsc_cmd = "./node_modules/.bin/tsc --noEmit"

        if has_tsconfig and has_real_test:
            return f"{tsc_cmd} && npm test"
        if has_tsconfig:
            return tsc_cmd
        if has_real_test:
            return "npm test"

    # 2. Python project indicators
    if (
        (sandbox_path / "pytest.ini").exists()
        or (sandbox_path / "pyproject.toml").exists()
        or (sandbox_path / "tests").is_dir()
    ):
        return f"{sys.executable} -m pytest"

    # Fallback to pytest if python files are present
    if list(sandbox_path.glob("**/*.py")):
        return f"{sys.executable} -m pytest"

    return f"{sys.executable} -m pytest"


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


def detect_verifiers(
    sandbox_path: Path,
    targets: Optional[list[CodeTarget]] = None,
) -> list[tuple[str, Path, str]]:
    """Detects verification commands for root or sub-projects in a repository.

    Returns a list of tuples: (subproject_name, working_dir, command).
    """
    subdirs: dict[str, Path] = {}

    # 1. Inspect direct child directories of the sandbox root
    try:
        for entry in sandbox_path.iterdir():
            if _is_subproject_candidate(entry):
                rel_name = entry.relative_to(sandbox_path).as_posix()
                subdirs[rel_name] = entry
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

    if subdirs:
        sorted_keys = sorted(subdirs.keys())
        return [(k, subdirs[k], detect_test_command(subdirs[k])) for k in sorted_keys]

    return [(".", sandbox_path, detect_test_command(sandbox_path))]


def _get_target_subproject(file_path: str, verifier_names: list[str]) -> str:
    """Finds which verifier sub-project a given file belongs to."""
    posix_path = Path(file_path).as_posix()
    named = [v for v in verifier_names if v != "."]
    named.sort(key=len, reverse=True)
    for name in named:
        if posix_path == name or posix_path.startswith(name + "/"):
            return name
    return "."


def _run_test(cmd: str, working_dir: Path, sandbox_path: Optional[Path] = None) -> tuple[bool, str]:
    """Runs verification command inside sandbox with sandboxed PYTHONPATH and isolated environment."""
    env = _build_sandbox_env(working_dir=working_dir, sandbox_path=sandbox_path)

    try:
        proc = subprocess.run(
            cmd,
            shell=True,
            cwd=working_dir,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )
        output = proc.stdout or ""
        if proc.stderr:
            output += ("\n" if output else "") + proc.stderr
        return (proc.returncode == 0), output
    except subprocess.TimeoutExpired as e:
        return False, f"Test execution timed out after {e.timeout}s"
    except Exception as e:
        return False, f"Test execution command failed: {e}"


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


def _extract_referenced_repo_files(error_text: str, repo_dir: Path) -> dict[str, str]:
    """Finds repo files mentioned in compiler/test/edit errors and reads their content/failing snippet."""
    found_files: dict[str, str] = {}
    repo_resolved = repo_dir.resolve()

    # Match file paths (including file:// URIs, .mjs/.js/.ts/.py, etc.) and optional line numbers
    # e.g. file:///.../tests/client.test.mjs:53:10, src/types.ts:15:3, File "app.py", line 42, src/types.ts(15,3)
    pattern = re.compile(
        r"""(?:file://)?([a-zA-Z0-9_\-./\\]+\.(?:ts|tsx|js|jsx|mjs|cjs|py|json))(?:(?::|\(|\",\s+line\s+)(\d+))?""",
        re.IGNORECASE,
    )

    for match in pattern.finditer(error_text):
        raw_path = match.group(1)
        line_str = match.group(2)
        line_num = int(line_str) if line_str and line_str.isdigit() else None

        p = Path(raw_path)
        try:
            if p.is_absolute():
                target = p.resolve()
                if not target.is_relative_to(repo_resolved) or target == repo_resolved:
                    continue
            else:
                cand_clean = raw_path.lstrip("./").strip("'\"")
                target = resolve_contained_path(repo_dir, cand_clean)
        except (ValueError, OSError):
            continue

        if target.is_file():
            try:
                rel_name = target.relative_to(repo_resolved).as_posix()
            except ValueError:
                continue

            try:
                all_lines = target.read_text(encoding="utf-8").splitlines()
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
                    found_files[rel_name] = content
                elif rel_name not in found_files:
                    found_files[rel_name] = target.read_text(encoding="utf-8")
            except OSError:
                pass

    return found_files


def verify_in_sandbox(
    repo_path: Path,
    edits: list[PatchEdit],
    test_cmd: Optional[str] = None,
    client: Any = None,
    changes: Optional[list[BreakingChange]] = None,
    targets: Optional[list[CodeTarget]] = None,
    max_retries: int = 1,
    apply_to_repo: bool = False,
) -> MigrationResult:
    """Verifies edits inside an isolated temp sandbox with automatic 1-shot retry on failure."""
    resolved_repo = Path(repo_path).resolve()
    current_edits = list(edits)

    attempt = 0
    last_output = ""
    last_passed = False
    last_applied: list[PatchEdit] = []
    diff_str = ""

    while attempt <= max_retries:
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                sandbox_path = Path(temp_dir)
                print(f"   📦 Copying repository to isolated sandbox (attempt {attempt + 1})...", flush=True)
                _copy_repo_to_sandbox(resolved_repo, sandbox_path)
                edit_errors: list[str] = []
                applied = apply_edits_safely(sandbox_path, current_edits, errors=edit_errors)
                last_applied = applied

                active_targets = targets
                if not active_targets and changes:
                    active_targets = locate_affected_targets(resolved_repo, changes)

                verifiers = (
                    [(".", sandbox_path, test_cmd)]
                    if test_cmd
                    else detect_verifiers(sandbox_path, targets=active_targets)
                )
                verifier_names = [v[0] for v in verifiers]

                verifier_results: dict[str, dict[str, Any]] = {}
                all_passed = True
                output_parts: list[str] = []

                for name, cwd, cmd in verifiers:
                    print(f"   🧪 Running sandbox verification [{name}]: {cmd}...", flush=True)
                    v_passed, v_output = _run_test(cmd, cwd, sandbox_path)
                    status = "PASSED" if v_passed else "FAILED"
                    print(f"   {'✅' if v_passed else '❌'} Sandbox verification [{name}] {status}.", flush=True)
                    verifier_results[name] = {"passed": v_passed, "output": v_output}
                    if not v_passed:
                        all_passed = False
                    output_parts.append(f"[{name}] {status}:\n{v_output}")

                if edit_errors:
                    all_passed = False
                    err_summary = "Unapplied Edit Errors:\n" + "\n".join(f"- {e}" for e in edit_errors)
                    output_parts.insert(0, err_summary)
                    for err in edit_errors:
                        for name in verifier_names:
                            if name in verifier_results:
                                if name == "." or f" in {name}/" in err or f" for {name}/" in err or f" {name}/" in err:
                                    verifier_results[name]["passed"] = False

                last_passed = all_passed and (len(edit_errors) == 0)
                last_output = "\n\n".join(output_parts)
                diff_str = _compute_unified_diff(resolved_repo, sandbox_path, applied)

                if last_passed:
                    break

                # If verification failed and retries remain, attempt self-correction
                current_attempt = attempt + 1
                attempt += 1
                if attempt <= max_retries and (changes or active_targets or client is not None):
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

                            referenced = _extract_referenced_repo_files(failure_context, sandbox_path)
                            if not referenced:
                                referenced = _extract_referenced_repo_files(failure_context, resolved_repo)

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

                            retried_edits = generate_patches(
                                changes=changes,
                                targets=failing_targets,
                                client=client,
                                error_context=retry_context,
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
                        except Exception as err:
                            last_output += f"\n[Patcher Retry Error: {err}]"
                            break
                break
        except subprocess.TimeoutExpired as e:
            last_passed = False
            last_output = f"Test execution timed out after {e.timeout}s: {e}"
            print(f"   ❌ Verification timed out after {e.timeout}s.", flush=True)
            break

    # If verification succeeded and user requested --apply, write to real repo
    if last_passed and apply_to_repo:
        apply_edits_safely(resolved_repo, last_applied)

    targets_count = len(targets) if targets is not None else (
        len(locate_affected_targets(resolved_repo, changes)) if changes else 0
    )

    return MigrationResult(
        changes=changes or [],
        targets_found=targets_count,
        edits_applied=last_applied,
        verification_passed=last_passed,
        verification_output=last_output,
        unified_diff=diff_str,
    )
