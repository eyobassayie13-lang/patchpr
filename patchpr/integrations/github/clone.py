"""Repository cloning and isolated workspace setup for GitHub integration."""

import os
from pathlib import Path
import subprocess
import tempfile
from typing import Optional

from patchpr.integrations.github.client import github_basic_auth_b64, redact_secret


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


def _build_git_auth_args(token: Optional[str]) -> tuple[list[str], list[Optional[str]]]:
    """Returns scoped GitHub Smart HTTP extraheader `-c` args and secrets to redact."""
    if not token:
        return [], []
    token_b64 = github_basic_auth_b64(token)
    return (
        ["-c", f"http.https://github.com/.extraheader=AUTHORIZATION: basic {token_b64}"],
        [token, token_b64],
    )


def clone_workspace(
    repo_slug: str,
    base_branch: Optional[str] = None,
    token: Optional[str] = None,
    clone_url_override: Optional[str] = None,
    allow_dependency_install: bool = False,
) -> tuple[tempfile.TemporaryDirectory, str, str]:
    """Clones a remote repository into a disposable TemporaryDirectory.

    Returns:
        (temp_dir, resolved_base_branch, base_commit_sha)
    """
    temp_dir = tempfile.TemporaryDirectory(prefix="patchpr-gh-")
    repo_path = Path(temp_dir.name) / "repo"

    clean_url = clone_url_override if clone_url_override else f"https://github.com/{repo_slug}.git"
    git_env = _build_git_env()

    auth_args, secrets_to_redact = _build_git_auth_args(token)
    cmd = ["git", *auth_args, "clone", "-4"]
    if base_branch:
        cmd.extend(["--branch", base_branch])
    cmd.extend([clean_url, str(repo_path)])
    try:
        proc = subprocess.run(
            cmd,
            env=git_env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode != 0:
            err_msg = redact_secret(proc.stderr or proc.stdout, secrets_to_redact)
            temp_dir.cleanup()
            raise RuntimeError(f"git clone failed (exit code {proc.returncode}): {err_msg}")
    except Exception as exc:
        temp_dir.cleanup()
        if isinstance(exc, RuntimeError):
            raise
        err_msg = redact_secret(str(exc), secrets_to_redact)
        raise RuntimeError(f"git clone error: {err_msg}") from exc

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

    # Optional dependency install per ADR-002
    if (repo_path / "package.json").is_file() and not (repo_path / "node_modules").is_dir():
        if allow_dependency_install:
            print("   📦 Installing dependencies via npm install --ignore-scripts --no-audit --no-fund...", flush=True)
            subprocess.run(
                ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund"],
                cwd=repo_path,
                env=git_env,
                capture_output=True,
                timeout=180,
                check=False,
            )

    return temp_dir, resolved_branch, base_commit_sha
