"""Branch preparation, authoring, and remote pushing for PatchPR."""

from pathlib import Path, PurePosixPath
import subprocess
from typing import Callable, Optional
import uuid

from patchpr.integrations.github.client import redact_secret, secrets_for_redaction
from patchpr.integrations.github.clone import _build_git_env, git_askpass_env
from patchpr.models import LeaseLostError, PatchEdit, StaleBaseCommitError, validate_repo_slug
from patchpr.patcher import apply_edits_safely, resolve_contained_path

_CONTROLLED_DEP_DIRS = frozenset({"node_modules", ".patchpr_pydeps"})


def _is_controlled_dep_path(rel_path: str) -> bool:
    """Returns True if rel_path lies inside node_modules or .patchpr_pydeps."""
    parts = PurePosixPath(rel_path.replace("\\", "/")).parts
    return any(part in _CONTROLLED_DEP_DIRS for part in parts)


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


def verify_remote_base_commit(
    workspace_path: Path,
    base_branch: str,
    expected_base_sha: str,
    token: Optional[str] = None,
    remote_name: str = "origin",
    remote_env: Optional[dict[str, str]] = None,
) -> None:
    """Verifies remote base branch HEAD still matches expected_base_sha before push or PR creation."""
    if not base_branch or base_branch == "HEAD":
        return
    if base_branch.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in base_branch):
        raise ValueError(f"Invalid base_branch: '{base_branch}'")

    base_ref = f"refs/heads/{base_branch}"
    ls_cmd = ["git", "-C", str(workspace_path), "ls-remote", "--heads", "--", remote_name, base_ref]
    git_env = _build_git_env()

    def _run_ls(env: dict[str, str], secrets_list: list[Optional[str]]) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            ls_cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            err_msg = redact_secret(proc.stderr or proc.stdout, secrets_list)
            raise RuntimeError(f"git ls-remote failed for base branch '{base_branch}' (exit code {proc.returncode}): {err_msg}")
        return proc

    if remote_env is not None:
        ls_proc = _run_ls(remote_env, secrets_for_redaction(token))
    else:
        with git_askpass_env(git_env, token) as (scoped_env, secrets_list):
            ls_proc = _run_ls(scoped_env, secrets_list)

    remote_sha: Optional[str] = None
    for line in ls_proc.stdout.splitlines():
        if "\t" not in line:
            continue
        sha_part, ref_part = line.split("\t", 1)
        if ref_part.strip() == base_ref:
            remote_sha = sha_part.strip()
            break

    if remote_sha is None:
        raise StaleBaseCommitError(
            f"Base branch '{base_branch}' was not found on remote '{remote_name}' "
            f"(expected SHA {expected_base_sha}); aborting publication."
        )
    if remote_sha != expected_base_sha:
        raise StaleBaseCommitError(
            f"Base branch '{base_branch}' advanced from {expected_base_sha} to {remote_sha} "
            "since clone; aborting publication."
        )


def prepare_and_push_migration_branch(
    workspace_path: Path,
    base_commit_sha: str,
    edits: list[PatchEdit],
    repo_slug: str,
    token: Optional[str] = None,
    branch_name_override: Optional[str] = None,
    remote_name: str = "origin",
    lease_check: Optional[Callable[[], bool]] = None,
    base_branch: Optional[str] = None,
    run_id: Optional[str] = None,
) -> str:
    """Creates a PatchPR migration branch, commits verified edits, and pushes idempotently.

    Checks remote heads before pushing: if the branch already exists remotely with an
    identical verified file tree, skips pushing; if it exists with conflicting content,
    fails safely without force-pushing.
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

    if run_id is not None and (
        not run_id.strip()
        or run_id.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in run_id)
    ):
        raise ValueError(f"Invalid run_id: '{run_id}'")

    workspace_root = Path(workspace_path).resolve()
    approved_files = sorted(
        {
            resolve_contained_path(workspace_root, edit.file_path)
            .relative_to(workspace_root)
            .as_posix()
            for edit in edits
        }
    )
    for rel_file in approved_files:
        if _is_controlled_dep_path(rel_file) or ".git" in PurePosixPath(rel_file).parts:
            raise ValueError(f"Cannot stage protected directory path: '{rel_file}'")
    approved_set = set(approved_files)

    migration_branch = (
        branch_name_override
        or (f"patchpr/api-migration-{run_id[:8]}" if run_id else None)
        or f"patchpr/api-migration-{uuid.uuid4().hex[:8]}"
    )
    git_env = _build_git_env()

    # Create new branch from base_commit_sha (preserving customer's base branch untouched)
    subprocess.run(
        ["git", "-C", str(workspace_path), "checkout", "-b", migration_branch, base_commit_sha],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )

    # Capture initial clean/dirty state before applying edits (excluding controlled dep dirs)
    initial_status = _git_status_entries(workspace_path, git_env)
    dirty_before = sorted(
        p for p in initial_status if not _is_controlled_dep_path(p)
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
    if any(_is_controlled_dep_path(p) for p in staged_files):
        raise ValueError("Controlled dependency directories must never be staged")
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

    # Check remote branch idempotently and push using ephemeral GIT_ASKPASS (never passing tokens in argv)
    remote_ref = f"refs/heads/{migration_branch}"
    ls_cmd = ["git", "-C", str(workspace_path), "ls-remote", "--heads", "--", remote_name, remote_ref]
    push_cmd = ["git", "-C", str(workspace_path), "push", "-4", "--", remote_name, migration_branch]
    secrets_to_redact = secrets_for_redaction(token)
    try:
        with git_askpass_env(git_env, token) as (remote_env, secrets_to_redact):
            ls_proc = subprocess.run(
                ls_cmd,
                env=remote_env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if ls_proc.returncode != 0:
                err_msg = redact_secret(ls_proc.stderr or ls_proc.stdout, secrets_to_redact)
                raise RuntimeError(f"git ls-remote failed (exit code {ls_proc.returncode}): {err_msg}")

            remote_exists = any(
                "\t" in line and line.split("\t", 1)[1].strip() == remote_ref
                for line in ls_proc.stdout.splitlines()
            )
            if remote_exists:
                tracking_ref = f"refs/remotes/{remote_name}/{migration_branch}"
                fetch_cmd = [
                    "git",
                    "-C",
                    str(workspace_path),
                    "fetch",
                    "-4",
                    "--",
                    remote_name,
                    f"{remote_ref}:{tracking_ref}",
                ]
                fetch_proc = subprocess.run(
                    fetch_cmd,
                    env=remote_env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if fetch_proc.returncode != 0:
                    err_msg = redact_secret(fetch_proc.stderr or fetch_proc.stdout, secrets_to_redact)
                    raise RuntimeError(f"git fetch failed (exit code {fetch_proc.returncode}): {err_msg}")

                local_tree = subprocess.run(
                    ["git", "-C", str(workspace_path), "rev-parse", "HEAD^{tree}"],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                remote_tree = subprocess.run(
                    ["git", "-C", str(workspace_path), "rev-parse", f"{tracking_ref}^{{tree}}"],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                if remote_tree != local_tree:
                    raise RuntimeError(
                        f"Remote branch '{migration_branch}' already exists with conflicting content; refusing to force-push."
                    )
                return migration_branch

            if lease_check is not None and not lease_check():
                raise LeaseLostError("Worker lease lost before git push; aborting.")

            if base_branch:
                verify_remote_base_commit(
                    workspace_path=workspace_path,
                    base_branch=base_branch,
                    expected_base_sha=base_commit_sha,
                    token=token,
                    remote_name=remote_name,
                    remote_env=remote_env,
                )

            proc = subprocess.run(
                push_cmd,
                env=remote_env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode != 0:
                err_msg = redact_secret(proc.stderr or proc.stdout, secrets_to_redact)
                raise RuntimeError(f"git push failed (exit code {proc.returncode}): {err_msg}")
    except Exception as exc:
        if isinstance(exc, (LeaseLostError, StaleBaseCommitError, RuntimeError)):
            raise
        err_msg = redact_secret(str(exc), secrets_to_redact)
        raise RuntimeError(f"git push error: {err_msg}") from exc

    return migration_branch
