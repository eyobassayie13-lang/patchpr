"""Sandboxed verification engine for applying and testing patches in isolation."""

import difflib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Optional

from patchpr.locator import locate_affected_targets
from patchpr.models import BreakingChange, CodeTarget, MigrationResult, PatchEdit
from patchpr.patcher import apply_edits_safely, generate_patches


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

    # Symlink node_modules if present so TypeScript/JavaScript tools can resolve packages
    node_modules = src / "node_modules"
    if node_modules.is_dir():
        try:
            os.symlink(node_modules.resolve(), dst / "node_modules")
        except OSError:
            pass


def detect_test_command(sandbox_path: Path) -> str:
    """Auto-detects the appropriate test/typecheck command for the sandbox repository."""
    # 1. Python project indicators
    if (
        (sandbox_path / "pytest.ini").exists()
        or (sandbox_path / "pyproject.toml").exists()
        or (sandbox_path / "tests").is_dir()
    ):
        return f"{sys.executable} -m pytest"

    # 2. TypeScript / Node project indicators
    if (sandbox_path / "tsconfig.json").exists() and shutil.which("npx"):
        package_json = sandbox_path / "package.json"
        if package_json.exists():
            try:
                data = json.loads(package_json.read_text(encoding="utf-8"))
                if "scripts" in data and "test" in data["scripts"]:
                    return "npm test"
            except Exception:
                pass
        return "npx tsc --noEmit"

    # Fallback to pytest if python files are present
    if list(sandbox_path.glob("**/*.py")):
        return f"{sys.executable} -m pytest"

    return f"{sys.executable} -m pytest"


def _run_test(cmd: str, sandbox_path: Path) -> tuple[bool, str]:
    """Runs verification command inside sandbox with sandboxed PYTHONPATH."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(sandbox_path) + (os.pathsep + env["PYTHONPATH"] if "PYTHONPATH" in env else "")

    try:
        proc = subprocess.run(
            cmd,
            shell=True,
            cwd=sandbox_path,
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
        orig_file = (original_repo / rel_file).resolve()
        sandbox_file = (sandbox_repo / rel_file).resolve()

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

                cmd = test_cmd or detect_test_command(sandbox_path)
                print(f"   🧪 Running sandbox verification: {cmd}...", flush=True)
                passed, output = _run_test(cmd, sandbox_path)
                status = "PASSED" if passed else "FAILED"
                print(f"   {'✅' if passed else '❌'} Sandbox verification {status}.", flush=True)

                last_passed = passed and (len(edit_errors) == 0)
                last_output = output
                if edit_errors:
                    err_summary = "Unapplied Edit Errors:\n" + "\n".join(f"- {e}" for e in edit_errors)
                    last_output = f"{err_summary}\n\n{last_output}" if last_output else err_summary

                diff_str = _compute_unified_diff(resolved_repo, sandbox_path, applied)

                if last_passed:
                    break

                # If verification failed and retries remain, attempt self-correction
                attempt += 1
                if attempt <= max_retries and (changes or targets or client is not None):
                    active_targets = targets
                    if not active_targets and changes:
                        active_targets = locate_affected_targets(resolved_repo, changes)

                    if active_targets and changes:
                        try:
                            retried_edits = generate_patches(
                                changes=changes,
                                targets=active_targets,
                                client=client,
                                error_context=last_output,
                            )
                            if retried_edits:
                                current_edits = retried_edits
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
