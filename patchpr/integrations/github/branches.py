"""Branch preparation, authoring, and remote pushing for PatchPR."""

from pathlib import Path
import subprocess
from typing import Optional
import uuid

from patchpr.integrations.github.client import redact_secret, secrets_for_redaction
from patchpr.integrations.github.clone import _build_git_env, git_askpass_env
from patchpr.models import PatchEdit, validate_repo_slug
from patchpr.patcher import apply_edits_safely, resolve_contained_path


def _git_status_entries(workspace_path: Path, git_env: dict[str, str]) -> dict[str, str]:
    """Returns a mapping of repo-relative paths to two-char git porcelain status codes."""
    res = subprocess.run(
        ["git", "-C", str(workspace_path), "status", "--porcelain", "-uall"],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )
    entries: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if len(line) < 4:
            continue
        code = line[:2]
        path_part = line[3:]
        if " -> " in path_part:
            path_part = path_part.split(" -> ", 1)[1]
        if path_part.startswith('"') and path_part.endswith('"'):
            path_part = path_part[1:-1]
        entries[path_part] = code
    return entries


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
    validate_repo_slug(repo_slug)
    if not edits:
        raise ValueError("No edits provided for migration commit")
    if base_commit_sha.startswith("-") or any(ch.isspace() for ch in base_commit_sha):
        raise ValueError(f"Invalid base_commit_sha: '{base_commit_sha}'")
    if branch_name_override is not None and (
        not branch_name_override.strip()
        or branch_name_override.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in branch_name_override)
    ):
        raise ValueError(f"Invalid branch_name_override: '{branch_name_override}'")

    workspace_root = Path(workspace_path).resolve()
    approved_files = sorted(
        {
            resolve_contained_path(workspace_root, edit.file_path)
            .relative_to(workspace_root)
            .as_posix()
            for edit in edits
        }
    )
    approved_set = set(approved_files)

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

    # Capture initial clean/dirty state before applying edits
    initial_status = _git_status_entries(workspace_path, git_env)
    dirty_before = sorted(
        p
        for p in initial_status
        if p != "node_modules" and not p.startswith("node_modules/")
    )
    if dirty_before:
        raise ValueError(
            f"Workspace contains unexpected pre-existing changes before edit application: {', '.join(dirty_before)}"
        )

    # Apply ONLY the verified edits
    apply_edits_safely(workspace_path, edits, strict=True)

    # Verify no unexpected or unapproved files were modified or created
    post_status = _git_status_entries(workspace_path, git_env)
    unexpected = sorted(
        path
        for path, code in post_status.items()
        if initial_status.get(path) != code and path not in approved_set
    )
    if unexpected:
        raise ValueError(
            f"Unexpected files modified or created during edit application: {', '.join(unexpected)}"
        )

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

    # Stage ONLY explicitly approved paths
    subprocess.run(
        ["git", "-C", str(workspace_path), "add", "--", *approved_files],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )

    # Verify staged diff is non-empty and matches ONLY approved files
    staged_names_proc = subprocess.run(
        ["git", "-C", str(workspace_path), "diff", "--cached", "--name-only"],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )
    staged_files = [line for line in staged_names_proc.stdout.splitlines() if line]
    if not staged_files:
        raise ValueError("No changes were staged for migration commit")
    unexpected_staged = sorted(set(staged_files) - approved_set)
    if unexpected_staged:
        raise ValueError(f"Unexpected staged files detected: {', '.join(unexpected_staged)}")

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

    # Push to remote using ephemeral GIT_ASKPASS (never passing tokens in argv)
    cmd = ["git", "-C", str(workspace_path), "push", "-4", "--", remote_name, migration_branch]
    secrets_to_redact = secrets_for_redaction(token)
    try:
        with git_askpass_env(git_env, token) as (push_env, secrets_to_redact):
            proc = subprocess.run(
                cmd,
                env=push_env,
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
