"""Branch preparation, authoring, and remote pushing for PatchPR."""

from pathlib import Path
import subprocess
from typing import Optional
import uuid

from patchpr.integrations.github.client import redact_secret
from patchpr.integrations.github.clone import _build_git_auth_args, _build_git_env
from patchpr.models import PatchEdit
from patchpr.patcher import apply_edits_safely


def prepare_and_push_migration_branch(
    workspace_path: Path,
    base_commit_sha: str,
    edits: list[PatchEdit],
    repo_slug: str,
    token: Optional[str] = None,
    branch_name_override: Optional[str] = None,
    remote_name: str = "origin",
) -> str:
    """Creates a PatchPR migration branch, commits verified edits, and pushes using ephemeral auth.

    Returns the created migration branch name.
    """
    migration_branch = branch_name_override or f"patchpr/api-migration-{uuid.uuid4().hex[:8]}"
    git_env = _build_git_env()

    # Create new branch from base_commit_sha (preserving customer's base branch untouched)
    subprocess.run(
        ["git", "-C", str(workspace_path), "checkout", "-b", migration_branch, base_commit_sha],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )

    # Apply verified edits safely
    apply_edits_safely(workspace_path, edits, strict=True)

    # Configure repo-local author identity
    subprocess.run(
        ["git", "-C", str(workspace_path), "config", "user.name", "PatchPR Bot"],
        env=git_env,
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(workspace_path), "config", "user.email", "bot@patchpr.dev"],
        env=git_env,
        check=True,
    )

    # Stage changes
    subprocess.run(
        ["git", "-C", str(workspace_path), "add", "-A"],
        env=git_env,
        check=True,
    )

    # Check for staged diff
    diff_check = subprocess.run(
        ["git", "-C", str(workspace_path), "diff", "--cached", "--quiet"],
        env=git_env,
        capture_output=True,
    )
    if diff_check.returncode == 0:
        raise ValueError("No changes were staged for migration commit")

    # Commit
    subprocess.run(
        [
            "git",
            "-C",
            str(workspace_path),
            "commit",
            "-m",
            "fix(api): automated migration for breaking changes [patchpr]",
        ],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )

    # Push to remote using ephemeral auth header
    auth_args, secrets_to_redact = _build_git_auth_args(token)
    cmd = ["git", "-C", str(workspace_path), *auth_args, "push", "-4", remote_name, migration_branch]

    try:
        proc = subprocess.run(
            cmd,
            env=git_env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if proc.returncode != 0:
            err_msg = redact_secret(proc.stderr or proc.stdout, secrets_to_redact)
            raise RuntimeError(f"git push failed (exit code {proc.returncode}): {err_msg}")
    except Exception as exc:
        if isinstance(exc, RuntimeError):
            raise
        err_msg = redact_secret(str(exc), secrets_to_redact)
        raise RuntimeError(f"git push error: {err_msg}") from exc

    return migration_branch
