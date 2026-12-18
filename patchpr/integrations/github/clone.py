"""Repository cloning and isolated workspace setup for GitHub integration."""

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Iterator, Optional

from patchpr.integrations.github.client import redact_secret, secrets_for_redaction
from patchpr.models import DependencyPrepResult, WorkspaceQuotaExceededError, validate_repo_slug
from patchpr.patcher import resolve_contained_path
from patchpr.sandbox.executor import DockerSandboxExecutor, resolve_sandbox_mode
from patchpr.sandbox.workspace import (
    _ensure_container_rw_permissions,
    enforce_workspace_quotas,
    get_max_file_count,
    get_max_repo_bytes,
    get_max_workspace_bytes,
    get_max_workspace_lifetime_seconds,
    inspect_dependency_support,
    python_dependency_specs,
    python_test_dependency_specs,
    remove_container_owned_files,
    validate_dependency_manifests,
)

DEPENDENCY_PREP_FILENAME = "dependency_prep.json"


class _CloneTempDir(tempfile.TemporaryDirectory):
    """Clone workspace whose cleanup survives files owned by the sandbox container UID (10001).

    Docker-mode dependency prep writes `.patchpr_pydeps` / `node_modules` as UID 10001, and a worker
    running as another UID cannot unlink them: those are removed by an ephemeral UID-10001
    container (no network, read-only, all capabilities dropped), then cleanup is retried.
    """

    def cleanup(self) -> None:
        try:
            super().cleanup()
        except PermissionError:
            repo = Path(self.name) / "repo"
            if not repo.is_dir():
                raise
            remove_container_owned_files(repo)
            super().cleanup()

# Validated PyPI specs are written here (never passed through a shell); .patchpr_pydeps is never committed.
_PY_REQUIREMENTS_NAME = "patchpr-requirements.txt"
_PY_TEST_REQUIREMENTS_NAME = "patchpr-test-requirements.txt"
_TEST_REQS_FAILED_NOTE = (
    " Test requirements could not be installed alongside the runtime ones; installed runtime"
    " requirements only."
)
_PIP_SUMMARY = "pip install --only-binary=:all: (wheels only, dependencies resolved from PyPI)"
_DEFAULT_SUBPROCESS_RUN = subprocess.run

_DEP_SAFE_ENV_KEYS = frozenset({
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
})


def _build_git_env() -> dict[str, str]:
    """Builds a sanitized, non-interactive environment dictionary for git subprocesses."""
    safe_keys = {
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_SSL_CAINFO",
    }
    env = {k: v for k, v in os.environ.items() if k in safe_keys}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _build_dep_install_env() -> dict[str, str]:
    """Builds a secret-stripped environment for opt-in dependency preparation."""
    env = {k: v for k, v in os.environ.items() if k in _DEP_SAFE_ENV_KEYS}
    env["npm_config_ignore_scripts"] = "true"
    env["PIP_NO_INPUT"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return env


def load_workspace_dependency_prep(workspace_parent: Path) -> Optional[DependencyPrepResult]:
    """Loads persisted DependencyPrepResult saved alongside a cloned repo, if present."""
    meta_path = Path(workspace_parent) / DEPENDENCY_PREP_FILENAME
    if not meta_path.is_file():
        return None
    try:
        return DependencyPrepResult.model_validate_json(meta_path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _install_controlled_dependencies(
    repo_path: Path,
    sandbox_mode: str = "local",
) -> DependencyPrepResult:
    """Installs workspace-local JS/Python dependencies under strict ADR-002 lockfile & isolation policy."""
    manifest_issue = validate_dependency_manifests(repo_path)
    if manifest_issue is not None:
        return manifest_issue

    support = inspect_dependency_support(repo_path)
    if not support.supported:
        return support

    mode = resolve_sandbox_mode(sandbox_mode)
    needs_node = (repo_path / "package.json").is_file() and not (repo_path / "node_modules").exists()
    for manifest in ("requirements.txt", "pyproject.toml"):
        if (repo_path / manifest).exists():
            resolve_contained_path(repo_path, manifest)  # symlinks out of the repo are refused
    pydeps_ready = (repo_path / ".patchpr_pydeps").exists()
    py_specs, py_skipped, py_sources = python_dependency_specs(repo_path) if not pydeps_ready else ([], [], [])
    test_specs, test_skipped, test_sources = (
        python_test_dependency_specs(repo_path) if not pydeps_ready else ([], [], [])
    )
    test_specs = [spec for spec in test_specs if spec not in py_specs]
    py_skipped += test_skipped
    py_sources += test_sources if test_specs else []
    needs_py = bool(py_specs or test_specs)
    py_fmt = "+".join(py_sources)
    skipped_note = (
        f" Skipped non-PyPI Python dependencies: {', '.join(py_skipped)}." if py_skipped else ""
    )

    if needs_node:
        resolve_contained_path(repo_path, "package.json")
        resolve_contained_path(repo_path, "package-lock.json")
    if needs_py:
        pydeps_dir = repo_path / ".patchpr_pydeps"
        pydeps_dir.mkdir(parents=True, exist_ok=True)
        (pydeps_dir / _PY_REQUIREMENTS_NAME).write_text("\n".join(py_specs) + "\n", encoding="utf-8")
        if test_specs:
            (pydeps_dir / _PY_TEST_REQUIREMENTS_NAME).write_text("\n".join(test_specs) + "\n", encoding="utf-8")

    installed_formats: list[str] = []

    if mode == "docker":
        container_cmds: list[str] = []
        if needs_node:
            container_cmds.append("npm ci --ignore-scripts --no-audit --no-fund")
            installed_formats.append("package-lock.json")
        if needs_py:
            pip = (
                "python -m pip install --no-input --disable-pip-version-check "
                "--only-binary=:all: --target /workspace/.patchpr_pydeps "
                f"-r /workspace/.patchpr_pydeps/{_PY_REQUIREMENTS_NAME}"
            )
            if test_specs:
                # pip --target moves files in only on success, so a failed combined install leaves
                # nothing behind and the runtime-only install starts clean.
                pip = (
                    f"{{ {pip} -r /workspace/.patchpr_pydeps/{_PY_TEST_REQUIREMENTS_NAME} || "
                    f"{{ echo PATCHPR_TEST_REQS_FAILED; {pip if py_specs else 'true'}; }}; }}"
                )
            container_cmds.append(pip)
            installed_formats.append(py_fmt)

        if container_cmds:
            fmt_summary = "+".join(installed_formats)
            _ensure_container_rw_permissions(repo_path)
            timeout_s = min(180, get_max_workspace_lifetime_seconds())
            print(
                f"   📦 Fetching validated dependencies inside ephemeral Docker container ({fmt_summary})...",
                flush=True,
            )
            try:
                exec_res = DockerSandboxExecutor().run_dependency_fetch(
                    " && ".join(container_cmds),
                    workspace_root=repo_path,
                    timeout=timeout_s,
                )
            except Exception as exc:
                err = redact_secret(str(exc))
                return DependencyPrepResult(
                    supported=True,
                    complete=False,
                    detected_format=fmt_summary,
                    check_name="dependency_preparation",
                    summary=f"Containerized dependency preparation failed: {err}",
                )
            if exec_res.returncode != 0 or exec_res.timed_out:
                err = redact_secret(exec_res.output)
                return DependencyPrepResult(
                    supported=True,
                    complete=False,
                    detected_format=fmt_summary,
                    check_name="dependency_preparation",
                    summary=(
                        f"Containerized dependency preparation failed "
                        f"(exit code {exec_res.returncode}): {err}"
                    ),
                )
            test_note = _TEST_REQS_FAILED_NOTE if "PATCHPR_TEST_REQS_FAILED" in exec_res.output else ""
            return DependencyPrepResult(
                supported=True,
                complete=True,
                detected_format=fmt_summary,
                summary=(
                    f"Containerized dependency preparation succeeded ({fmt_summary}).{skipped_note}{test_note}"
                ),
            )
        return DependencyPrepResult(
            supported=True,
            complete=True,
            detected_format=support.detected_format,
            summary=support.summary,
        )

    dep_env = _build_dep_install_env()

    if needs_node:
        npm_cmd = ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
        fmt = "package-lock.json"
        print(f"   📦 Installing JS dependencies via {' '.join(npm_cmd)}...", flush=True)
        try:
            proc = subprocess.run(
                npm_cmd,
                cwd=repo_path,
                env=dep_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            err = redact_secret(str(exc))
            return DependencyPrepResult(
                supported=True,
                complete=False,
                detected_format=fmt,
                summary=f"Controlled npm dependency preparation ({' '.join(npm_cmd)}) failed: {err}",
            )
        if proc.returncode != 0:
            err = redact_secret(proc.stderr or proc.stdout)
            return DependencyPrepResult(
                supported=True,
                complete=False,
                detected_format=fmt,
                summary=(
                    f"Controlled npm dependency preparation ({' '.join(npm_cmd)}) failed "
                    f"(exit code {proc.returncode}): {err}"
                ),
            )
        installed_formats.append(fmt)

    if needs_py:
        pip_cmd = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-input",
            "--disable-pip-version-check",
            "--only-binary=:all:",
            "--target",
            str(pydeps_dir),
            "-r",
            str(pydeps_dir / _PY_REQUIREMENTS_NAME),
        ]
        print("   📦 Installing Python wheel dependencies into .patchpr_pydeps...", flush=True)
        run_kwargs: dict = {
            "cwd": repo_path,
            "env": dep_env,
            "stdin": subprocess.DEVNULL,
            "capture_output": True,
            "text": True,
            "timeout": 180,
        }
        try:
            proc = None
            if test_specs:
                proc = subprocess.run([*pip_cmd, "-r", str(pydeps_dir / _PY_TEST_REQUIREMENTS_NAME)], check=False, **run_kwargs)
                if proc.returncode != 0:
                    skipped_note += _TEST_REQS_FAILED_NOTE
                    proc = None
            if proc is None and py_specs:
                proc = subprocess.run(pip_cmd, check=False, **run_kwargs)
        except (OSError, subprocess.SubprocessError) as exc:
            err = redact_secret(str(exc))
            return DependencyPrepResult(
                supported=True,
                complete=False,
                detected_format=py_fmt,
                summary=f"Controlled Python wheel preparation ({_PIP_SUMMARY}) failed: {err}",
            )
        if proc is not None and proc.returncode != 0:
            err = redact_secret(proc.stderr or proc.stdout)
            return DependencyPrepResult(
                supported=True,
                complete=False,
                detected_format=py_fmt,
                summary=(
                    f"Controlled Python wheel preparation ({_PIP_SUMMARY}) "
                    f"failed (exit code {proc.returncode}): {err}"
                ),
            )
        installed_formats.append(py_fmt)

    if installed_formats:
        fmt_summary = "+".join(installed_formats)
        return DependencyPrepResult(
            supported=True,
            complete=True,
            detected_format=fmt_summary,
            summary=f"Controlled dependency preparation succeeded ({fmt_summary}).{skipped_note}",
        )
    return DependencyPrepResult(
        supported=True,
        complete=True,
        detected_format=support.detected_format,
        summary=support.summary,
    )


@contextmanager
def git_askpass_env(
    base_env: dict[str, str],
    token: Optional[str],
) -> Iterator[tuple[dict[str, str], list[Optional[str]]]]:
    """Provides an ephemeral GIT_ASKPASS script + env var for a single git command.

    Keeps tokens out of process argv and cleans up the temp script immediately.
    """
    env = dict(base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    if not token:
        yield env, []
        return

    askpass_dir = tempfile.TemporaryDirectory(prefix="patchpr-askpass-")
    try:
        os.chmod(askpass_dir.name, 0o700)
        script_path = Path(askpass_dir.name) / "git-askpass.sh"
        script_path.write_text(
            "#!/bin/sh\n"
            'case "$1" in\n'
            '  Username*|username*) printf "%s\\n" "x-access-token" ;;\n'
            '  *) printf "%s\\n" "${PATCHPR_GIT_TOKEN:-}" ;;\n'
            "esac\n",
            encoding="utf-8",
        )
        os.chmod(script_path, 0o700)
        env["GIT_ASKPASS"] = str(script_path)
        env["PATCHPR_GIT_TOKEN"] = token
        yield env, secrets_for_redaction(token)
    finally:
        env.pop("PATCHPR_GIT_TOKEN", None)
        env.pop("GIT_ASKPASS", None)
        askpass_dir.cleanup()


def clone_workspace(
    repo_slug: str,
    base_branch: Optional[str] = None,
    token: Optional[str] = None,
    clone_url_override: Optional[str] = None,
    allow_dependency_install: bool = False,
    sandbox_mode: Optional[str] = None,
) -> tuple[tempfile.TemporaryDirectory, str, str]:
    """Clones a remote repository into a disposable TemporaryDirectory.

    Returns:
        (temp_dir, resolved_base_branch, base_commit_sha)
    """
    validate_repo_slug(repo_slug)
    if base_branch is not None and (
        not base_branch.strip()
        or base_branch.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in base_branch)
    ):
        raise ValueError(f"Invalid base_branch: '{base_branch}'")

    temp_dir = _CloneTempDir(prefix="patchpr-gh-")
    repo_path = Path(temp_dir.name) / "repo"

    clean_url = clone_url_override if clone_url_override else f"https://github.com/{repo_slug}.git"
    git_env = _build_git_env()

    cmd = ["git", "clone", "-4", "--depth", "1", "--single-branch", "--no-tags"]
    if base_branch:
        cmd.extend(["--branch", base_branch])
    cmd.extend(["--", clean_url, str(repo_path)])

    max_clone_bytes = get_max_repo_bytes()
    max_files = get_max_file_count()
    max_workspace_bytes = get_max_workspace_bytes()
    max_lifetime = get_max_workspace_lifetime_seconds()
    clone_timeout = min(180, max_lifetime)

    secrets_to_redact = secrets_for_redaction(token)
    try:
        with git_askpass_env(git_env, token) as (clone_env, secrets_to_redact):
            if subprocess.run is not _DEFAULT_SUBPROCESS_RUN:
                proc = subprocess.run(
                    cmd,
                    env=clone_env,
                    capture_output=True,
                    text=True,
                    timeout=clone_timeout,
                )
                if proc.returncode != 0:
                    err_msg = redact_secret(proc.stderr or proc.stdout, secrets_to_redact)
                    raise RuntimeError(f"git clone failed (exit code {proc.returncode}): {err_msg}")
            else:
                started = time.monotonic()
                popen = subprocess.Popen(
                    cmd,
                    env=clone_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                while popen.poll() is None:
                    elapsed = time.monotonic() - started
                    if elapsed > clone_timeout:
                        popen.kill()
                        popen.wait()
                        raise WorkspaceQuotaExceededError(
                            f"Clone timed out after {clone_timeout}s (workspace lifetime quota)."
                        )
                    try:
                        enforce_workspace_quotas(
                            repo_path,
                            max_bytes=max_clone_bytes,
                            max_files=max(max_files * 4, max_files + 2000),
                            stage="clone_active",
                            exclude_git=False,
                        )
                    except WorkspaceQuotaExceededError:
                        popen.kill()
                        popen.wait()
                        raise
                    time.sleep(0.1)

                stdout, stderr = popen.communicate()
                if popen.returncode != 0:
                    err_msg = redact_secret(stderr or stdout, secrets_to_redact)
                    raise RuntimeError(f"git clone failed (exit code {popen.returncode}): {err_msg}")

        enforce_workspace_quotas(
            repo_path,
            max_bytes=max_clone_bytes,
            max_files=max_files,
            stage="clone",
            exclude_git=True,
        )
        enforce_workspace_quotas(
            repo_path,
            max_bytes=max_workspace_bytes,
            max_files=max(max_files * 4, max_files + 2000),
            stage="clone_total",
            exclude_git=False,
        )

        # Resolve base branch if not provided
        resolved_branch = base_branch
        if not resolved_branch:
            res = subprocess.run(
                ["git", "-C", str(repo_path), "rev-parse", "--abbrev-ref", "HEAD"],
                env=git_env,
                capture_output=True,
                text=True,
                check=True,
            )
            resolved_branch = res.stdout.strip()

        # Record exact base commit SHA
        res_sha = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        )
        base_commit_sha = res_sha.stdout.strip()

        # Optional dependency install per ADR-002 + explicit support policy
        if allow_dependency_install:
            dep_mode = resolve_sandbox_mode(
                sandbox_mode if sandbox_mode is not None else os.environ.get("PATCHPR_SANDBOX_MODE", "local")
            )
            dep_result = _install_controlled_dependencies(repo_path, sandbox_mode=dep_mode)
            enforce_workspace_quotas(
                repo_path,
                max_bytes=max_workspace_bytes,
                max_files=max_files,
                stage="dependency_preparation",
            )
            (Path(temp_dir.name) / DEPENDENCY_PREP_FILENAME).write_text(
                dep_result.model_dump_json(),
                encoding="utf-8",
            )
    except Exception as exc:
        temp_dir.cleanup()
        if isinstance(exc, RuntimeError):
            raise
        err_msg = redact_secret(str(exc), secrets_to_redact)
        raise RuntimeError(f"git clone error: {err_msg}") from exc

    return temp_dir, resolved_branch, base_commit_sha
