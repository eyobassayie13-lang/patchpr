"""Repository cloning and isolated workspace setup for GitHub integration."""

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Iterator, Optional

from patchpr.integrations.github.client import redact_secret, secrets_for_redaction
from patchpr.models import validate_repo_slug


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

    temp_dir = tempfile.TemporaryDirectory(prefix="patchpr-gh-")
    repo_path = Path(temp_dir.name) / "repo"

    clean_url = clone_url_override if clone_url_override else f"https://github.com/{repo_slug}.git"
    git_env = _build_git_env()

    cmd = ["git", "clone", "-4"]
    if base_branch:
        cmd.extend(["--branch", base_branch])
    cmd.extend(["--", clean_url, str(repo_path)])

    secrets_to_redact = secrets_for_redaction(token)
    try:
        with git_askpass_env(git_env, token) as (clone_env, secrets_to_redact):
            proc = subprocess.run(
                cmd,
                env=clone_env,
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
