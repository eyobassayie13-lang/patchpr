"""Orchestration runner for GitHub PR Automator (Milestone 2B)."""

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from patchpr.budget import TokenBudgetExceededError
from patchpr.differ import compute_spec_sha256, diff_openapi_specs, load_spec_with_sha256
from patchpr.integrations.github.branches import (
    prepare_and_push_migration_branch,
    verify_remote_base_commit,
)
from patchpr.integrations.github.client import (
    GitHubClient,
    redact_secret,
    resolve_github_token,
    secrets_for_redaction,
)
from patchpr.integrations.github.clone import (
    clone_workspace,
    load_workspace_dependency_prep,
)
from patchpr.integrations.github.pull_requests import create_or_find_pull_request
from patchpr.models import (
    GitHubMigrationResult,
    GitHubRunStatus,
    LeaseLostError,
    MigrationOutcome,
    MigrationResult,
    ProviderAuthError,
    ProviderCredentials,
    SandboxUnavailableError,
    SpecProvenanceMismatchError,
    StaleBaseCommitError,
    WorkspaceQuotaExceededError,
    validate_verification_command,
)
from patchpr.pipeline import run_pipeline
from patchpr.sandbox.executor import (
    create_executor,
    get_verify_command_timeout,
    resolve_sandbox_mode,
)


def _ensure_lease(lease_check: Optional[Callable[[], bool]], action: str) -> None:
    if lease_check is not None and not lease_check():
        raise LeaseLostError(f"Worker lease lost before {action}; aborting.")



REVIEW_ONLY_MESSAGE = (
    "Checks passed, but detected changes include requires_review=True items that need human "
    "sign-off before this migration can be trusted."
)
# NEEDS_REVIEW stages where the edits are a real, effective migration attempt worth a draft PR.
_DRAFT_STAGES = {"verification", "incomplete_change_coverage", "requires_review"}


def _needs_review_only_for_flagged_changes(result: MigrationResult) -> bool:
    """True when every check passed and only requires_review changes kept this from VERIFIED."""
    return (
        result.outcome == MigrationOutcome.NEEDS_REVIEW
        and any(c.requires_review for c in result.changes)
        and bool(result.checks)
        and all(c.status == "passed" for c in result.checks)
        and bool(result.edits_applied)
    )


def _draft_eligible(result: MigrationResult, stage: str) -> bool:
    """A draft PR is only for an attempted migration with at least one applied edit."""
    return (
        bool(result.edits_applied)
        and result.outcome in (MigrationOutcome.NEEDS_REVIEW, MigrationOutcome.VERIFICATION_FAILED)
        and stage in _DRAFT_STAGES
    )


def _open_draft_pull_request(
    review: GitHubMigrationResult,
    *,
    gh_client: GitHubClient,
    repo_path: Path,
    resolved_token: str | None,
    secrets_to_redact: list[str | None],
    lease_check: Callable[[], bool] | None,
    run_id: str | None,
    test_cmd: str | None,
) -> GitHubMigrationResult:
    """Pushes unverified edits to patchpr/draft-* and opens a GitHub draft PR.

    The status stays NEEDS_REVIEW either way. A failure here never fails the run: it is
    recorded as draft_pr_error (redacted) and the work stays reviewable in the job.
    """
    mr = review.migration_result
    assert mr is not None and review.base_commit_sha is not None
    draft_branch = f"patchpr/draft-{(run_id or uuid.uuid4().hex)[:8]}"
    pushed_branch: str | None = None
    try:
        _ensure_lease(lease_check, "git push")
        pushed_branch = prepare_and_push_migration_branch(
            workspace_path=repo_path,
            base_commit_sha=review.base_commit_sha,
            edits=mr.edits_applied,
            repo_slug=review.repo_slug,
            token=resolved_token,
            branch_name_override=draft_branch,
            lease_check=lease_check,
            base_branch=review.base_branch,
            run_id=run_id,
        )
        _ensure_lease(lease_check, "pull request creation")
        verify_remote_base_commit(
            workspace_path=repo_path,
            base_branch=review.base_branch,
            expected_base_sha=review.base_commit_sha,
            token=resolved_token,
        )
        pr_number, pr_url = create_or_find_pull_request(
            client=gh_client,
            repo_slug=review.repo_slug,
            migration_branch=pushed_branch,
            base_branch=review.base_branch,
            changes=mr.changes,
            edits=mr.edits_applied,
            test_cmd=test_cmd,
            migration_result=mr,
            draft=True,
            secrets_to_redact=secrets_to_redact,
        )
    except LeaseLostError:
        raise
    except Exception as exc:  # noqa: BLE001 - a draft PR is best-effort; the job stays needs_review
        return review.model_copy(
            update={
                "migration_branch": pushed_branch,
                "draft_pr_error": redact_secret(str(exc), secrets_to_redact)[:500],
            }
        )
    return review.model_copy(
        update={
            "migration_branch": pushed_branch,
            "pr_url": pr_url,
            "pr_number": pr_number,
            "is_draft": True,
        }
    )


def run_github_pr_migration(
    old_spec_source: str,
    new_spec_source: str,
    repo_slug: str,
    token: Optional[str] = None,
    base_branch: Optional[str] = None,
    test_cmd: Optional[str] = None,
    dry_run: bool = False,
    allow_dependency_install: bool = False,
    clone_url_override: Optional[str] = None,
    client: Optional[GitHubClient] = None,
    patcher_client: Any = None,
    branch_name_override: Optional[str] = None,
    allow_local_files: bool = False,
    sandbox_mode: str = "docker",
    lease_check: Optional[Callable[[], bool]] = None,
    on_specs_fetched: Optional[Callable[..., None]] = None,
    expected_old_spec_sha256: Optional[str] = None,
    expected_new_spec_sha256: Optional[str] = None,
    old_spec_content: Optional[str] = None,
    new_spec_content: Optional[str] = None,
    run_id: Optional[str] = None,
    creds: Optional[ProviderCredentials] = None,
    installation_id: Optional[str] = None,
    require_installation: bool = False,
    open_draft_prs: bool = True,
) -> GitHubMigrationResult:
    """Executes the full GitHub PR Automator lifecycle:

    1. Fetch & diff specs (if 0 changes, returns NO_CHANGES without cloning).
    2. Clone repository into a disposable workspace.
    3. Run PatchPR engine via programmatic pipeline (run_pipeline).
    4. Enforce strict verification gate (NEEDS_REVIEW if failed).
    5. Push migration branch (VERIFIED_PUSH_FAILED on push error).
    6. Open pull request (PUSHED_PR_FAILED on PR API error).
    7. Return PR_CREATED.

    Unverified work (NEEDS_REVIEW with at least one applied edit) is pushed to its own
    `patchpr/draft-*` branch and opened as a GitHub *draft* PR when open_draft_prs is set; the
    status stays NEEDS_REVIEW (is_draft=True). Zero-edit, failed and no-impact runs open nothing.
    """
    resolved_test_cmd: Optional[str] = None
    if test_cmd is not None and test_cmd.strip():
        try:
            resolved_test_cmd = validate_verification_command(test_cmd)
        except ValueError as exc:
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=base_branch or "HEAD",
                status=GitHubRunStatus.NEEDS_REVIEW,
                error_stage="invalid_test_cmd",
                error_message=redact_secret(str(exc)),
            )

    try:
        resolved_sandbox_mode = resolve_sandbox_mode(sandbox_mode)
    except Exception as exc:
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.FAILED,
            error_stage="sandbox",
            error_message=redact_secret(str(exc)),
        )

    explicit_installation = (
        str(installation_id).strip() if installation_id is not None else ""
    )
    strict_installation = require_installation or bool(explicit_installation)

    # In strict mode the token is always minted for exactly this installation;
    # caller-supplied or ambient platform tokens are never trusted.
    resolved_token = None if strict_installation else token
    if not strict_installation and not resolved_token and client is not None and client.token:
        resolved_token = client.token

    if not resolved_token:
        try:
            resolved_token, auth_source = resolve_github_token(
                allow_missing=False,
                installation_id=explicit_installation or None,
                strict_installation=strict_installation,
            )
            if auth_source == "github_app":
                print("🔑 Authenticated via GitHub App installation", flush=True)
        except Exception as exc:
            err_msg = redact_secret(str(exc))
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=base_branch or "HEAD",
                status=GitHubRunStatus.FAILED,
                error_stage="auth",
                error_message=err_msg,
            )

    secrets_to_redact = secrets_for_redaction(resolved_token)
    if creds is not None:
        secrets_to_redact.extend(creds.secrets())
    if strict_installation:
        # A caller-supplied client may carry other credentials in its default headers.
        client = None
    owns_client = client is None
    if client is not None and not getattr(client, "token", None) and resolved_token:
        client.token = resolved_token
    gh_client = client or GitHubClient(token=resolved_token)
    try:
        return _execute_github_pr_migration(
            gh_client=gh_client,
            old_spec_source=old_spec_source,
            new_spec_source=new_spec_source,
            repo_slug=repo_slug,
            resolved_token=resolved_token,
            secrets_to_redact=secrets_to_redact,
            base_branch=base_branch,
            test_cmd=resolved_test_cmd,
            dry_run=dry_run,
            allow_dependency_install=allow_dependency_install,
            clone_url_override=clone_url_override,
            patcher_client=patcher_client,
            branch_name_override=branch_name_override,
            allow_local_files=allow_local_files,
            sandbox_mode=resolved_sandbox_mode,
            lease_check=lease_check,
            on_specs_fetched=on_specs_fetched,
            expected_old_spec_sha256=expected_old_spec_sha256,
            expected_new_spec_sha256=expected_new_spec_sha256,
            old_spec_content=old_spec_content,
            new_spec_content=new_spec_content,
            run_id=run_id,
            creds=creds,
            open_draft_prs=open_draft_prs,
        )
    finally:
        if owns_client:
            gh_client.close()


class _SpecFetchError(RuntimeError):
    """A spec could not be retrieved (network, auth, size, or SSRF policy)."""


def _verify_spec_sha256(
    spec_text: str,
    expected_sha256: Optional[str],
    *,
    label: str,
    from_snapshot: bool,
) -> str:
    actual_sha256 = compute_spec_sha256(spec_text)
    if expected_sha256 is not None and actual_sha256 != expected_sha256:
        if from_snapshot:
            raise SpecProvenanceMismatchError(
                f"Stored {label} spec snapshot hash mismatch "
                f"(expected {expected_sha256}, got {actual_sha256}); exact retry is impossible."
            )
        raise SpecProvenanceMismatchError(
            f"Remote {label} spec changed since original attempt "
            f"(expected {expected_sha256}, got {actual_sha256}) and no snapshot was stored; "
            "exact retry is impossible."
        )
    return actual_sha256


def _execute_github_pr_migration(
    gh_client: GitHubClient,
    old_spec_source: str,
    new_spec_source: str,
    repo_slug: str,
    resolved_token: Optional[str],
    secrets_to_redact: list[Optional[str]],
    base_branch: Optional[str],
    test_cmd: Optional[str],
    dry_run: bool,
    allow_dependency_install: bool,
    clone_url_override: Optional[str],
    patcher_client: Any,
    branch_name_override: Optional[str],
    allow_local_files: bool = False,
    sandbox_mode: str = "docker",
    lease_check: Optional[Callable[[], bool]] = None,
    on_specs_fetched: Optional[Callable[..., None]] = None,
    expected_old_spec_sha256: Optional[str] = None,
    expected_new_spec_sha256: Optional[str] = None,
    old_spec_content: Optional[str] = None,
    new_spec_content: Optional[str] = None,
    run_id: Optional[str] = None,
    creds: Optional[ProviderCredentials] = None,
    installation_id: Optional[str] = None,
    open_draft_prs: bool = True,
) -> GitHubMigrationResult:
    """Runs spec fetch/diff, clone, pipeline verification, push, and PR creation."""

    def _fetch(source: str) -> str:
        try:
            return gh_client.fetch_spec(source, allow_local_files=allow_local_files)
        except Exception as exc:
            raise _SpecFetchError(str(exc)) from exc

    try:
        # Step 1: Resolve specs (immutable snapshot replay or remote fetch) & verify provenance
        if old_spec_content is not None:
            old_spec_text = old_spec_content
        else:
            old_spec_text = _fetch(old_spec_source)
        _verify_spec_sha256(
            old_spec_text,
            expected_old_spec_sha256,
            label="old",
            from_snapshot=old_spec_content is not None,
        )

        if new_spec_content is not None:
            new_spec_text = new_spec_content
        else:
            new_spec_text = _fetch(new_spec_source)
        _verify_spec_sha256(
            new_spec_text,
            expected_new_spec_sha256,
            label="new",
            from_snapshot=new_spec_content is not None,
        )

        old_spec, old_spec_sha256 = load_spec_with_sha256(
            old_spec_text, allow_local_files=False
        )
        new_spec, new_spec_sha256 = load_spec_with_sha256(
            new_spec_text, allow_local_files=False
        )
        spec_retrieved_at = datetime.now(timezone.utc)
        if on_specs_fetched is not None:
            on_specs_fetched(
                old_spec_text=old_spec_text,
                new_spec_text=new_spec_text,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                retrieved_at=spec_retrieved_at,
            )
        changes = diff_openapi_specs(old_spec, new_spec)
    except SpecProvenanceMismatchError as exc:
        err_msg = redact_secret(str(exc), secrets_to_redact)
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.NEEDS_REVIEW,
            error_stage="spec_provenance",
            error_message=err_msg,
            old_spec_sha256=expected_old_spec_sha256,
            new_spec_sha256=expected_new_spec_sha256,
        )
    except _SpecFetchError as exc:
        # Infrastructure: the spec could not be retrieved, so nothing about the API was learned.
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.FAILED,
            error_stage="spec_fetch",
            error_message=redact_secret(str(exc), secrets_to_redact),
        )
    except Exception as exc:
        err_msg = redact_secret(str(exc), secrets_to_redact)
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.NEEDS_REVIEW,
            error_stage="spec_diff",
            error_message=err_msg,
        )

    if not changes:
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.NO_CHANGES,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
            migration_result=MigrationResult(
                changes=[],
                targets_found=0,
                verification_passed=False,
                outcome=MigrationOutcome.NO_CHANGES,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
            ),
        )

    # Preflight sandbox backend (fail-closed if Docker is selected but unavailable) and limits
    try:
        create_executor(sandbox_mode)
        get_verify_command_timeout()
    except Exception as exc:
        err_msg = redact_secret(str(exc), secrets_to_redact)
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.FAILED,
            error_stage="sandbox",
            error_message=err_msg,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
        )

    # Step 2: Clone repository into disposable workspace
    try:
        temp_dir, resolved_base_branch, base_commit_sha = clone_workspace(
            repo_slug=repo_slug,
            base_branch=base_branch,
            token=resolved_token,
            clone_url_override=clone_url_override,
            allow_dependency_install=allow_dependency_install,
            sandbox_mode=sandbox_mode,
        )
    except WorkspaceQuotaExceededError as exc:
        err_msg = redact_secret(str(exc), secrets_to_redact)
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.NEEDS_REVIEW,
            error_stage="quota_exceeded",
            error_message=err_msg,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
        )
    except Exception as exc:
        err_msg = redact_secret(str(exc), secrets_to_redact)
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "HEAD",
            status=GitHubRunStatus.FAILED,
            error_stage="clone",
            error_message=err_msg,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
        )

    with temp_dir:
        repo_path = Path(temp_dir.name) / "repo"
        dep_prep = load_workspace_dependency_prep(Path(temp_dir.name))

        # Step 3: Run programmatic migration pipeline in workspace
        try:
            pipeline_kwargs: dict[str, Any] = {
                "old_spec_source": old_spec,
                "new_spec_source": new_spec,
                "repo_path": repo_path,
                "test_cmd": test_cmd,
                "apply": False,
                "client": patcher_client,
                "sandbox_mode": sandbox_mode,
            }
            if dep_prep is not None:
                pipeline_kwargs["dependency_prep"] = dep_prep
            if creds is not None:
                pipeline_kwargs["creds"] = creds
            migration_res = run_pipeline(**pipeline_kwargs).model_copy(
                update={
                    "old_spec_sha256": old_spec_sha256,
                    "new_spec_sha256": new_spec_sha256,
                }
            )
        except (SandboxUnavailableError, ProviderAuthError):
            raise
        except Exception as exc:
            err_msg = redact_secret(str(exc), secrets_to_redact)
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                status=GitHubRunStatus.NEEDS_REVIEW,
                error_stage="token_budget" if isinstance(exc, TokenBudgetExceededError) else "migration",
                error_message=err_msg,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )

        if migration_res.outcome == MigrationOutcome.NO_IMPACT:
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                status=GitHubRunStatus.NO_IMPACT,
                migration_result=migration_res,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )

        # Step 4: Strict safety gate (ADR-002 & ADR-003)
        if not migration_res.verification_passed or not migration_res.edits_applied:
            failure_stage = "verification"
            failure_message = "Verification failed or no edits were applied."
            for check in migration_res.checks:
                if check.name in (
                    "quota_exceeded",
                    "dependency_preparation",
                    "dependency_prep_incomplete",
                    "invalid_verification_profile",
                    "no_effective_change",
                    "incomplete_change_coverage",
                ) and check.status in (
                    "failed",
                    "skipped",
                ):
                    failure_stage = check.name
                    failure_message = check.output_summary or failure_message
                    break
            else:
                if _needs_review_only_for_flagged_changes(migration_res):
                    failure_stage = "requires_review"
                    failure_message = REVIEW_ONLY_MESSAGE
                elif (
                    migration_res.edits_applied
                    and migration_res.unapplied_errors
                    and migration_res.checks
                    and all(c.status == "passed" for c in migration_res.checks)
                ):
                    failure_message = (
                        "Checks passed, but some proposed edits could not be applied and the checks do not "
                        "prove the migration is complete."
                    )
                elif migration_res.baseline_summary and migration_res.edits_applied:
                    failure_message = f"{failure_message} {migration_res.baseline_summary}"
            review_result = GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                status=GitHubRunStatus.NEEDS_REVIEW,
                migration_result=migration_res,
                error_stage=failure_stage,
                error_message=failure_message,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )
            if not (open_draft_prs and not dry_run and _draft_eligible(migration_res, failure_stage)):
                return review_result
            return _open_draft_pull_request(
                review_result,
                gh_client=gh_client,
                repo_path=repo_path,
                resolved_token=resolved_token,
                secrets_to_redact=secrets_to_redact,
                lease_check=lease_check,
                run_id=run_id,
                test_cmd=test_cmd,
            )

        # Step 5: Dry-run check
        if dry_run:
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                status=GitHubRunStatus.VERIFIED_DRY_RUN,
                migration_result=migration_res,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )

        # Step 6: Commit and push migration branch (guarded by lease_check and base SHA check)
        _ensure_lease(lease_check, "git push")
        effective_branch = (
            branch_name_override
            or (f"patchpr/api-migration-{run_id[:8]}" if run_id else None)
        )
        try:
            migration_branch = prepare_and_push_migration_branch(
                workspace_path=repo_path,
                base_commit_sha=base_commit_sha,
                edits=migration_res.edits_applied,
                repo_slug=repo_slug,
                token=resolved_token,
                branch_name_override=effective_branch,
                lease_check=lease_check,
                base_branch=resolved_base_branch,
                run_id=run_id,
            )
        except LeaseLostError:
            raise
        except StaleBaseCommitError as exc:
            err_msg = redact_secret(str(exc), secrets_to_redact)
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                status=GitHubRunStatus.NEEDS_REVIEW,
                migration_result=migration_res,
                error_stage="stale_base_commit",
                error_message=err_msg,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )
        except Exception as exc:
            err_msg = redact_secret(str(exc), secrets_to_redact)
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                status=GitHubRunStatus.VERIFIED_PUSH_FAILED,
                migration_result=migration_res,
                error_stage="push",
                error_message=err_msg,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )

        # Step 7: Create pull request on GitHub (guarded by lease_check and base SHA check)
        _ensure_lease(lease_check, "pull request creation")
        try:
            verify_remote_base_commit(
                workspace_path=repo_path,
                base_branch=resolved_base_branch,
                expected_base_sha=base_commit_sha,
                token=resolved_token,
            )
            pr_number, pr_url = create_or_find_pull_request(
                client=gh_client,
                repo_slug=repo_slug,
                migration_branch=migration_branch,
                base_branch=resolved_base_branch,
                changes=migration_res.changes,
                edits=migration_res.edits_applied,
                test_cmd=test_cmd,
                migration_result=migration_res,
                secrets_to_redact=secrets_to_redact,
            )
        except LeaseLostError:
            raise
        except StaleBaseCommitError as exc:
            err_msg = redact_secret(str(exc), secrets_to_redact)
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                migration_branch=migration_branch,
                status=GitHubRunStatus.NEEDS_REVIEW,
                migration_result=migration_res,
                error_stage="stale_base_commit",
                error_message=err_msg,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )
        except Exception as exc:
            err_msg = redact_secret(str(exc), secrets_to_redact)
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=resolved_base_branch,
                base_commit_sha=base_commit_sha,
                migration_branch=migration_branch,
                status=GitHubRunStatus.PUSHED_PR_FAILED,
                migration_result=migration_res,
                error_stage="pull_request",
                error_message=err_msg,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
                spec_retrieved_at=spec_retrieved_at,
            )

        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=resolved_base_branch,
            base_commit_sha=base_commit_sha,
            migration_branch=migration_branch,
            status=GitHubRunStatus.PR_CREATED,
            pr_url=pr_url,
            pr_number=pr_number,
            migration_result=migration_res,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
        )
