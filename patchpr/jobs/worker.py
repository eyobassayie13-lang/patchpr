"""Independently executable background migration worker (Milestone 2C)."""

from pathlib import Path
import dataclasses
import argparse
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import ExitStack
from datetime import datetime
import inspect
import logging
import os
import signal
import socket
import sys
import threading
import time
from typing import Any, Callable, Optional
import uuid

from patchpr.differ import compute_spec_sha256
from patchpr.env import load_entrypoint_dotenv
from patchpr.integrations.github import client as _gh_client
from patchpr.integrations.github import pull_requests as _gh_pull_requests
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.budget import MIN_OUTPUT_TOKENS, TokenBudget
from patchpr.observability import METRICS, configure_logging
from patchpr.observability.server import start_metrics_server
from patchpr.jobs.queue import resolve_max_job_attempts
from patchpr.jobs.token_ledger import JobTokenLedger
from patchpr.jobs.hosted_poller import poll_due_hosted_sources
from patchpr.jobs.repo_verification import RepositoryOwnershipVerifier
from patchpr.models import (
    BreakingChange,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobEvent,
    LeaseLostError,
    MigrationJob,
    PatchEdit,
    ProviderAuthError,
    ProviderCredentials,
    TENANT_PROVIDERS,
    SandboxUnavailableError,
    SpecProvenanceMismatchError,
)
from patchpr.sandbox.executor import resolve_sandbox_mode
from patchpr.security.vault import KeyVault
from patchpr.spec_snapshots import is_snapshot_source, parse_snapshot_source
from patchpr.storage.database import Database
from patchpr.storage.repositories import (
    JobRepository,
    sanitize_text,
    scoped_redacted_secrets,
)

logger = logging.getLogger(__name__)

RunnerFn = Callable[..., GitHubMigrationResult]
DEFAULT_WORKER_CONCURRENCY = 1


def worker_allows_dependency_install(sandbox_mode: str) -> bool:
    """Opt-in hardened dependency prep for worker jobs: PATCHPR_ALLOW_DEPENDENCY_INSTALL=true, and
    only in the Docker sandbox (a `--sandbox local` worker would run npm/pip on its own host).
    Off by default; see docs/security/dependency_installation.md (finding 10)."""
    flag = os.environ.get("PATCHPR_ALLOW_DEPENDENCY_INSTALL", "").strip().lower() in ("1", "true", "yes", "on")
    return flag and sandbox_mode == "docker"


WORKER_DEPENDENCY_INSTALL_DISABLED_NOTE = (
    " Dependency installation is disabled for automated worker jobs, so checks needing "
    "third-party packages cannot run; review the patch manually."
)
TENANT_DOCKER_SANDBOX_REQUIRED_MSG = (
    "Tenant jobs run only in the Docker sandbox; this worker is configured with --sandbox local, "
    "which executes repository code directly on the worker host."
)
TENANT_INSTALLATION_REQUIRED_MSG = (
    "Tenant job has no GitHub App installation; platform credentials are never used for tenant jobs."
)
TOKEN_BUDGET_SPENT_MSG = (
    "AI token budget already spent by earlier attempts of this job ({used} of {limit} tokens, "
    "tenant max_tokens_per_job); the job was not run again."
)
TENANT_OWNERSHIP_LOST_MSG = (
    "Tenant no longer owns this job's repository through this GitHub App installation "
    "(repository not verified, removed, or installation changed); the job was not run."
)


def resolve_worker_concurrency(concurrency: Optional[int] = None) -> int:
    """Validates and resolves bounded worker concurrency (PATCHPR_WORKER_CONCURRENCY, default 1)."""
    if concurrency is not None:
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency < 1:
            raise ValueError(f"concurrency must be a positive integer, got {concurrency!r}")
        return concurrency

    raw = os.environ.get("PATCHPR_WORKER_CONCURRENCY", "").strip()
    if not raw:
        return DEFAULT_WORKER_CONCURRENCY
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"PATCHPR_WORKER_CONCURRENCY must be a positive integer, got {raw!r}"
        ) from exc
    if parsed < 1:
        raise ValueError(
            f"PATCHPR_WORKER_CONCURRENCY must be a positive integer, got {raw!r}"
        )
    return parsed


def _default_worker_id() -> str:
    return f"worker-{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"


class MigrationWorker:
    """Claims queued migration jobs and dispatches them through the GitHub runner."""

    def __init__(
        self,
        queue: JobQueue,
        manager: Optional[JobManager] = None,
        runner: Optional[RunnerFn] = None,
        worker_id: Optional[str] = None,
        lease_seconds: int = 300,
        poll_interval: float = 2.0,
        sandbox_mode: str = "docker",
        heartbeat_interval: Optional[float] = None,
        concurrency: Optional[int] = None,
        vault: Optional[KeyVault] = None,
        repository_verifier: RepositoryOwnershipVerifier | None = None,
        hosted_source_poller: Callable[[], dict[str, int]] | None = None,
        hosted_poll_check_seconds: float = 30.0,
        max_attempts: int | None = None,
    ) -> None:
        if lease_seconds < 0:
            raise ValueError("lease_seconds must be non-negative")
        if poll_interval < 0:
            raise ValueError("poll_interval must be non-negative")
        if heartbeat_interval is not None and heartbeat_interval <= 0:
            raise ValueError("heartbeat_interval must be positive")
        self.queue = queue
        self.manager = manager or JobManager(queue.repository)
        self.runner: RunnerFn = runner or run_github_pr_migration
        self.worker_id = worker_id or _default_worker_id()
        self.lease_seconds = lease_seconds
        self.poll_interval = poll_interval
        self.sandbox_mode = resolve_sandbox_mode(sandbox_mode)
        self.heartbeat_interval = heartbeat_interval
        self.concurrency = resolve_worker_concurrency(concurrency)
        self.vault = vault
        self.repository_verifier = repository_verifier
        self.hosted_source_poller = hosted_source_poller
        self.hosted_poll_check_seconds = hosted_poll_check_seconds
        self._last_hosted_poll_check: float | None = None
        self.max_attempts = resolve_max_job_attempts(max_attempts)
        self._job_metrics = threading.local()

    def _resolve_spec_replay(
        self, recorded_sha: Optional[str], label: str
    ) -> tuple[Optional[str], Optional[str]]:
        """Loads and verifies an immutable stored spec snapshot for replay, if present."""
        if not recorded_sha:
            return None, None
        snap_text = self.manager.get_spec_snapshot_text(recorded_sha)
        if snap_text is None:
            return None, recorded_sha
        actual_sha = compute_spec_sha256(snap_text)
        if actual_sha != recorded_sha:
            raise SpecProvenanceMismatchError(
                f"Stored {label} spec snapshot hash mismatch "
                f"(expected {recorded_sha}, got {actual_sha}); exact retry is impossible."
            )
        return snap_text, recorded_sha

    def _resolve_job_spec(
        self, source: str, recorded_sha: str | None, label: str
    ) -> tuple[str | None, str | None]:
        """Like _resolve_spec_replay, but a snapshot:// source must load from spec_snapshots.

        Such a source is never handed to the runner's fetcher: a missing snapshot, or one whose
        hash differs from the job's recorded hash, fails the job instead of fetching anything.
        """
        if not is_snapshot_source(source):
            return self._resolve_spec_replay(recorded_sha, label)
        try:
            sha = parse_snapshot_source(source)
        except ValueError as exc:
            raise SpecProvenanceMismatchError(f"Invalid {label} spec source: {exc}") from exc
        if recorded_sha and recorded_sha.lower() != sha:
            raise SpecProvenanceMismatchError(
                f"The {label} snapshot:// source does not match the job's recorded spec hash."
            )
        content, expected = self._resolve_spec_replay(sha, label)
        if content is None:
            raise SpecProvenanceMismatchError(
                f"Stored {label} spec snapshot {sha[:12]} is missing; it cannot be re-fetched."
            )
        return content, expected

    def _invoke_runner(
        self,
        job: MigrationJob,
        lease_check: Optional[Callable[[], bool]] = None,
        claim_now: Optional[datetime] = None,
        creds: Optional[ProviderCredentials] = None,
    ) -> GitHubMigrationResult:
        old_content, expected_old_sha = self._resolve_job_spec(
            job.old_spec_source, job.old_spec_sha256, "old"
        )
        new_content, expected_new_sha = self._resolve_job_spec(
            job.new_spec_source, job.new_spec_sha256, "new"
        )
        kwargs: dict[str, Any] = {
            "old_spec_source": job.old_spec_source,
            "new_spec_source": job.new_spec_source,
            "repo_slug": job.repo_slug,
            "base_branch": job.base_branch,
        }
        sig = inspect.signature(self.runner)
        accepts_var_kw = any(
            param.kind == inspect.Parameter.VAR_KEYWORD
            for param in sig.parameters.values()
        )
        if old_content is not None:
            if accepts_var_kw or "old_spec_content" in sig.parameters:
                kwargs["old_spec_content"] = old_content
            else:
                kwargs["old_spec_source"] = old_content
        if new_content is not None:
            if accepts_var_kw or "new_spec_content" in sig.parameters:
                kwargs["new_spec_content"] = new_content
            else:
                kwargs["new_spec_source"] = new_content
        if expected_old_sha is not None and (
            accepts_var_kw or "expected_old_spec_sha256" in sig.parameters
        ):
            kwargs["expected_old_spec_sha256"] = expected_old_sha
        if expected_new_sha is not None and (
            accepts_var_kw or "expected_new_spec_sha256" in sig.parameters
        ):
            kwargs["expected_new_spec_sha256"] = expected_new_sha
        if accepts_var_kw or "run_id" in sig.parameters:
            kwargs["run_id"] = job.id
        if accepts_var_kw or "branch_name_override" in sig.parameters:
            kwargs["branch_name_override"] = (
                job.migration_branch or f"patchpr/api-migration-{job.id[:8]}"
            )
        if accepts_var_kw or "allow_local_files" in sig.parameters:
            kwargs["allow_local_files"] = False
        if accepts_var_kw or "sandbox_mode" in sig.parameters:
            kwargs["sandbox_mode"] = self.sandbox_mode
        if job.test_cmd is not None and (accepts_var_kw or "test_cmd" in sig.parameters):
            kwargs["test_cmd"] = job.test_cmd
        if creds is not None and (accepts_var_kw or "creds" in sig.parameters):
            kwargs["creds"] = creds
        if job.installation_id is not None and (
            accepts_var_kw or "installation_id" in sig.parameters
        ):
            kwargs["installation_id"] = job.installation_id
        if accepts_var_kw or "allow_dependency_install" in sig.parameters:
            kwargs["allow_dependency_install"] = worker_allows_dependency_install(self.sandbox_mode)
        if job.tenant_id:
            if not (accepts_var_kw or "require_installation" in sig.parameters):
                raise RuntimeError("Runner cannot enforce tenant installation scoping")
            kwargs["require_installation"] = True
        if lease_check is not None and (accepts_var_kw or "lease_check" in sig.parameters):
            kwargs["lease_check"] = lease_check
        if accepts_var_kw or "on_specs_fetched" in sig.parameters:
            def _on_specs_fetched(
                *,
                old_spec_text: str,
                new_spec_text: str,
                old_spec_sha256: str,
                new_spec_sha256: str,
                retrieved_at: datetime,
            ) -> None:
                self.manager.record_spec_provenance(
                    job_id=job.id,
                    old_spec_sha256=old_spec_sha256,
                    new_spec_sha256=new_spec_sha256,
                    old_spec_text=old_spec_text,
                    new_spec_text=new_spec_text,
                    old_spec_source=job.old_spec_source,
                    new_spec_source=job.new_spec_source,
                    retrieved_at=retrieved_at,
                    expected_claimed_by=self.worker_id,
                    expected_claim_token=job.claim_token,
                    now=claim_now,
                )

            kwargs["on_specs_fetched"] = _on_specs_fetched
        return self.runner(**kwargs)

    def _verification_details(self, result: GitHubMigrationResult) -> dict[str, Any]:
        details: dict[str, Any] = {}
        if result.base_commit_sha:
            details["base_commit_sha"] = result.base_commit_sha
        if result.base_branch:
            details["base_branch"] = result.base_branch
        if result.migration_branch:
            details["migration_branch"] = result.migration_branch
        if result.old_spec_sha256:
            details["old_spec_sha256"] = result.old_spec_sha256
        if result.new_spec_sha256:
            details["new_spec_sha256"] = result.new_spec_sha256
        if result.migration_result is not None:
            mr = result.migration_result
            details.update(
                {
                    "outcome": mr.outcome.value,
                    "checks": [c.model_dump(mode="json") for c in mr.checks],
                    "changes_count": len(mr.changes),
                    "changes": [c.model_dump(mode="json") for c in mr.changes],
                    "targets_found": mr.targets_found,
                    "edits_applied_count": len(mr.edits_applied),
                    "verification_passed": mr.verification_passed,
                    "modified_files": list(
                        dict.fromkeys(edit.file_path for edit in mr.edits_applied)
                    ),
                }
            )
            if mr.baseline_checks:
                details["baseline_checks"] = [c.model_dump(mode="json") for c in mr.baseline_checks]
            if mr.baseline_verdict:
                details["baseline_verdict"] = mr.baseline_verdict
            if mr.baseline_summary:
                details["baseline_summary"] = mr.baseline_summary
            if mr.old_spec_sha256:
                details["old_spec_sha256"] = mr.old_spec_sha256
            if mr.new_spec_sha256:
                details["new_spec_sha256"] = mr.new_spec_sha256
        return details

    def _tenant_still_owns_job(self, job: MigrationJob) -> bool:
        """Re-checks tenant ownership when the job is claimed, before any credential is loaded (F-1).

        The API checked ownership when it queued the job, but the repository can be rejected, removed
        from the installation or the installation deleted before a worker claims it. A tenant job runs
        only if the tenant still exists, still has the job's installation, and has a verified
        repository matching the job's repository.
        """
        repository = self.manager.repository
        tenant = repository.get_tenant(job.tenant_id)
        if tenant is None:
            return False
        tenant_installation = str(tenant.get("github_installation_id") or "").strip()
        if not tenant_installation or tenant_installation != str(job.installation_id or "").strip():
            return False
        return repository.find_tenant_repository(
            str(tenant["id"]), job.repo_slug, include_target_repo=True, verified_only=True
        ) is not None

    def _tenant_token_limit(self, job: MigrationJob) -> int:
        tenant = self.manager.repository.get_tenant(job.tenant_id) if job.tenant_id else None
        return int(tenant["max_tokens_per_job"]) if tenant and tenant.get("max_tokens_per_job") else 0

    def _with_token_budget(self, job: MigrationJob, creds: ProviderCredentials) -> ProviderCredentials:
        """Attaches the tenant's max_tokens_per_job budget, shared by every AI call of this job.

        The budget continues from the job's persisted usage (earlier attempts included) and
        reserves every call in the database, fenced by this claim, so retries and crash recoveries
        cannot reset or exceed it (F-4)."""
        limit = self._tenant_token_limit(job)
        if limit <= 0:
            return creds
        ledger = JobTokenLedger(self.manager.repository, job.id, job.claim_token) if job.claim_token else None
        budget = TokenBudget(limit, used=job.tokens_used, ledger=ledger)
        self._job_metrics.budget = budget  # read back by _process_claimed_job for metrics
        return dataclasses.replace(creds, token_budget=budget)

    def _can_resume_pr_only(
        self, job: MigrationJob, events: list[JobEvent]
    ) -> bool:
        return (
            job.error_stage in ("pr_creation", "pull_request")
            and bool(job.migration_branch and job.migration_branch.strip())
            and any(event.event_type == "job_verified" for event in events)
        )

    def _resume_pr_creation(
        self,
        job: MigrationJob,
        events: list[JobEvent],
        lease_check: Callable[[], bool],
        claim_now: Optional[datetime] = None,
    ) -> MigrationJob:
        """Resumes a previously verified, pushed job directly at PR creation."""
        assert job.migration_branch is not None
        verified_details: dict[str, Any] = {}
        for event in reversed(events):
            if event.event_type == "job_verified":
                verified_details = event.details or {}
                break

        changes: list[BreakingChange] = []
        raw_changes = verified_details.get("changes")
        if isinstance(raw_changes, list):
            for item in raw_changes:
                try:
                    changes.append(BreakingChange.model_validate(item))
                except Exception:
                    pass

        edits: list[PatchEdit] = []
        raw_files = verified_details.get("modified_files")
        if isinstance(raw_files, list):
            for file_path in raw_files:
                if isinstance(file_path, str) and file_path.strip():
                    edits.append(
                        PatchEdit(
                            file_path=file_path,
                            search_block="",
                            replace_block="",
                        )
                    )

        base_branch = job.base_branch or str(verified_details.get("base_branch") or "main")

        if not lease_check():
            raise LeaseLostError("Worker lease lost before pull request creation; aborting.")

        if job.installation_id or job.tenant_id:
            token, _ = _gh_client.resolve_github_token(
                allow_missing=False,
                installation_id=job.installation_id,
                strict_installation=True,
            )
        else:
            token, _ = _gh_client.resolve_github_token(allow_missing=True)
        secrets_to_redact = _gh_client.secrets_for_redaction(token)
        try:
            with _gh_client.GitHubClient(token=token) as gh_client:
                if not lease_check():
                    raise LeaseLostError(
                        "Worker lease lost before pull request creation; aborting."
                    )
                pr_number, pr_url = _gh_pull_requests.create_or_find_pull_request(
                    client=gh_client,
                    repo_slug=job.repo_slug,
                    migration_branch=job.migration_branch,
                    base_branch=base_branch,
                    changes=changes,
                    edits=edits,
                    test_cmd=job.test_cmd,
                )
        except LeaseLostError:
            raise
        except Exception as exc:
            err_msg = _gh_client.redact_secret(str(exc), secrets_to_redact)
            return self.manager.mark_failed(
                job.id,
                stage=job.error_stage or "pr_creation",
                error_message=err_msg,
                commit_sha=job.commit_sha,
                migration_branch=job.migration_branch,
                details={"migration_branch": job.migration_branch},
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
            )

        if not lease_check():
            raise LeaseLostError("Worker lease lost before final DB transition; aborting.")
        self.manager.mark_verified(
            job.id,
            commit_sha=job.commit_sha,
            migration_branch=job.migration_branch,
            details={
                "resumed_pr_only": True,
                "migration_branch": job.migration_branch,
            },
            expected_claimed_by=self.worker_id,
            expected_claim_token=job.claim_token,
            now=claim_now,
        )
        return self.manager.mark_pr_created(
            job.id,
            pr_url=pr_url,
            pr_number=pr_number,
            branch_name=job.migration_branch,
            migration_branch=job.migration_branch,
            expected_claimed_by=self.worker_id,
            expected_claim_token=job.claim_token,
            now=claim_now,
        )

    def _handle_result(
        self,
        job: MigrationJob,
        result: GitHubMigrationResult,
        lease_check: Optional[Callable[[], bool]] = None,
        claim_now: Optional[datetime] = None,
    ) -> MigrationJob:
        if lease_check is not None and not lease_check():
            raise LeaseLostError("Worker lease lost before final DB state transition; aborting.")
        details = self._verification_details(result)
        mr = result.migration_result
        old_sha = result.old_spec_sha256 or (mr.old_spec_sha256 if mr else None)
        new_sha = result.new_spec_sha256 or (mr.new_spec_sha256 if mr else None)
        retrieved_at = result.spec_retrieved_at

        if result.status == GitHubRunStatus.PR_CREATED:
            if not result.pr_url or not result.migration_branch:
                raise ValueError(
                    "GitHubMigrationResult with status PR_CREATED is missing pr_url or migration_branch"
                )
            self.manager.mark_verified(
                job.id,
                commit_sha=result.base_commit_sha,
                migration_branch=result.migration_branch,
                details=details,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
                old_spec_sha256=old_sha,
                new_spec_sha256=new_sha,
                spec_retrieved_at=retrieved_at,
            )
            return self.manager.mark_pr_created(
                job.id,
                pr_url=result.pr_url,
                pr_number=result.pr_number,
                branch_name=result.migration_branch,
                migration_branch=result.migration_branch,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
            )

        if result.status in (
            GitHubRunStatus.VERIFIED_PUSH_FAILED,
            GitHubRunStatus.PUSHED_PR_FAILED,
        ):
            self.manager.mark_verified(
                job.id,
                commit_sha=result.base_commit_sha,
                migration_branch=result.migration_branch,
                details=details,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
                old_spec_sha256=old_sha,
                new_spec_sha256=new_sha,
                spec_retrieved_at=retrieved_at,
            )
            default_stage = (
                "push"
                if result.status == GitHubRunStatus.VERIFIED_PUSH_FAILED
                else "pull_request"
            )
            stage = result.error_stage or default_stage
            err_msg = result.error_message or f"GitHub step failed at stage '{stage}'"
            fail_details = (
                {"migration_branch": result.migration_branch}
                if result.migration_branch
                else None
            )
            return self.manager.mark_failed(
                job.id,
                stage=stage,
                error_message=err_msg,
                commit_sha=result.base_commit_sha,
                migration_branch=result.migration_branch,
                details=fail_details,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
            )

        if result.status in (GitHubRunStatus.NO_CHANGES, GitHubRunStatus.NO_IMPACT):
            mark = (
                self.manager.mark_no_changes
                if result.status == GitHubRunStatus.NO_CHANGES
                else self.manager.mark_no_impact
            )
            details["outcome"] = (
                "no_changes" if result.status == GitHubRunStatus.NO_CHANGES else "no_impact"
            )
            return mark(
                job.id,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
                old_spec_sha256=old_sha,
                new_spec_sha256=new_sha,
                spec_retrieved_at=retrieved_at,
            )

        if result.status == GitHubRunStatus.VERIFIED_DRY_RUN:
            details["outcome"] = "verified_dry_run"
            return self.manager.mark_verified(
                job.id,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
                old_spec_sha256=old_sha,
                new_spec_sha256=new_sha,
                spec_retrieved_at=retrieved_at,
            )

        if result.status == GitHubRunStatus.FAILED:
            stage = result.error_stage or "runner"
            return self.manager.mark_failed(
                job.id,
                stage=stage,
                error_message=result.error_message or f"Run failed at stage '{stage}'",
                commit_sha=result.base_commit_sha,
                details=details or None,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
            )

        if result.status == GitHubRunStatus.NEEDS_REVIEW:
            reason = (
                result.error_message
                or "Safe automatic migration could not be established."
            )
            if (result.error_stage or "").startswith("dependency_prep"):
                if worker_allows_dependency_install(self.sandbox_mode):
                    details["dependency_install"] = "enabled"
                else:
                    reason = f"{reason}{WORKER_DEPENDENCY_INSTALL_DISABLED_NOTE}"
                    details["dependency_install"] = "disabled"
            draft: dict[str, Any] | None = None
            if result.is_draft and result.pr_url and result.migration_branch:
                draft = {
                    "branch_name": result.migration_branch,
                    "github_pr_url": result.pr_url,
                    "pr_number": result.pr_number,
                }
            elif result.draft_pr_error:
                details["draft_pr_error"] = result.draft_pr_error
            return self.manager.mark_needs_review(
                job.id,
                reason=reason,
                stage=result.error_stage,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
                expected_claim_token=job.claim_token,
                now=claim_now,
                old_spec_sha256=old_sha,
                new_spec_sha256=new_sha,
                spec_retrieved_at=retrieved_at,
                migration_branch=result.migration_branch if draft else None,
                draft_pull_request=draft,
            )

        raise ValueError(f"Unsupported GitHubRunStatus: {result.status}")

    def process_once(self, now: Optional[datetime] = None) -> Optional[MigrationJob]:
        """Claims and processes at most one job with background lease heartbeat."""
        job = self.queue.claim_next_job(
            self.worker_id,
            lease_seconds=self.lease_seconds,
            now=now,
            max_attempts=self.max_attempts,
        )
        if job is None:
            return None
        return self._process_claimed_job(job, claim_now=now)

    def _process_claimed_job(
        self,
        job: MigrationJob,
        claim_now: datetime | None = None,
    ) -> MigrationJob | None:
        """Processes one claimed job and records metrics (duration, final status, AI tokens)."""
        self._job_metrics.budget = None
        METRICS.jobs_in_progress.add(1)
        started = time.monotonic()
        final_status = "error"
        try:
            done = self._process_claimed_job_inner(job, claim_now=claim_now)
            final_status = done.status.value if done is not None else "abandoned"
            return done
        finally:
            METRICS.jobs_in_progress.add(-1)
            tenant = job.tenant_id or "platform"
            METRICS.jobs_finished.inc(status=final_status, tenant=tenant)
            METRICS.job_duration.observe(time.monotonic() - started, status=final_status)
            budget = getattr(self._job_metrics, "budget", None)
            if budget is not None and budget.used > budget.initial_used:
                # Only what this claim spent; earlier attempts were counted when they ran.
                METRICS.ai_tokens.inc(budget.used - budget.initial_used, tenant=tenant)

    def _process_claimed_job_inner(
        self,
        job: MigrationJob,
        claim_now: Optional[datetime] = None,
    ) -> Optional[MigrationJob]:
        """Executes a previously claimed job with per-claim fencing token and lease heartbeat."""
        claim_token = job.claim_token or ""
        refusal: tuple[str, str] | None = None
        if job.tenant_id and not (job.installation_id or "").strip():
            # Tenant jobs must never fall back to platform-wide GitHub credentials.
            refusal = ("auth", TENANT_INSTALLATION_REQUIRED_MSG)
        elif job.tenant_id and self.sandbox_mode != "docker":
            # Customer code must never run on the worker host itself (ADR-002).
            refusal = ("sandbox", TENANT_DOCKER_SANDBOX_REQUIRED_MSG)
        elif job.tenant_id:
            try:
                owned = self._tenant_still_owns_job(job)
            except Exception as exc:  # noqa: BLE001 - cannot confirm ownership: do not run (fail closed)
                logger.warning(
                    "Worker %s could not confirm ownership for job %s; leaving it for lease recovery: %s",
                    self.worker_id, job.id, sanitize_text(str(exc)) or type(exc).__name__,
                )
                return None
            if not owned:
                refusal = ("ownership", TENANT_OWNERSHIP_LOST_MSG)
            else:
                limit = self._tenant_token_limit(job)
                if limit and job.tokens_used + MIN_OUTPUT_TOKENS > limit:
                    # Spent by earlier attempts: nothing useful can run; end it now (F-4).
                    refusal = ("token_budget", TOKEN_BUDGET_SPENT_MSG.format(used=job.tokens_used, limit=limit))
        if refusal is not None:
            stage, message = refusal
            logger.warning("Worker %s refused tenant job %s at %s: %s", self.worker_id, job.id, stage, message)
            try:
                return self.manager.mark_failed(
                    job.id,
                    stage=stage,
                    error_message=message,
                    expected_claimed_by=self.worker_id,
                    expected_claim_token=claim_token,
                    now=claim_now,
                )
            except Exception:
                return None
        hb_stop = threading.Event()
        lease_lost = threading.Event()
        interval = (
            self.heartbeat_interval
            if self.heartbeat_interval is not None
            else float(max(10, self.lease_seconds // 3))
        )

        def _heartbeat_loop() -> None:
            while not hb_stop.wait(interval):
                try:
                    renewed = self.manager.renew_job_lease(
                        job.id,
                        self.worker_id,
                        claim_token,
                        lease_seconds=self.lease_seconds,
                    )
                    if not renewed:
                        lease_lost.set()
                        break
                except Exception as hb_exc:
                    safe_hb_err = sanitize_text(str(hb_exc)) or type(hb_exc).__name__
                    logger.warning(
                        "Worker %s heartbeat error for job %s: %s",
                        self.worker_id,
                        job.id,
                        safe_hb_err,
                    )

        def _lease_check() -> bool:
            if lease_lost.is_set():
                return False
            return self.manager.verify_lease_ownership(
                job.id,
                self.worker_id,
                claim_token,
                now=claim_now,
            )

        hb_thread = threading.Thread(
            target=_heartbeat_loop,
            name=f"patchpr-hb-{job.id[:8]}",
            daemon=True,
        )
        hb_thread.start()
        creds: Optional[ProviderCredentials] = None
        with ExitStack() as secret_stack:
            try:
                if job.tenant_id:
                    vault = self.vault or KeyVault()
                    creds = self.manager.repository.load_tenant_credentials(
                        job.tenant_id, vault
                    )
                    creds = self._with_token_budget(job, creds)
                    secret_stack.enter_context(scoped_redacted_secrets(creds.secrets()))
                events = self.manager.get_job_events(job.id)
                if self._can_resume_pr_only(job, events):
                    return self._resume_pr_creation(
                        job,
                        events,
                        lease_check=_lease_check,
                        claim_now=claim_now,
                    )
                result = self._invoke_runner(
                    job,
                    lease_check=_lease_check,
                    claim_now=claim_now,
                    creds=creds,
                )
                return self._handle_result(
                    job,
                    result,
                    lease_check=_lease_check,
                    claim_now=claim_now,
                )
            except ProviderAuthError as exc:
                job_secrets = creds.secrets() if creds is not None else None
                safe_error = (
                    sanitize_text(str(exc), extra_secrets=job_secrets)
                    or "Provider authentication failed"
                )
                logger.warning(
                    "Worker %s provider auth failed for job %s (%s): %s",
                    self.worker_id,
                    job.id,
                    exc.provider or "unknown",
                    safe_error,
                )
                if job.tenant_id and exc.provider in TENANT_PROVIDERS and exc.key_invalid:
                    try:
                        self.manager.repository.mark_tenant_key_status(
                            job.tenant_id, exc.provider, "invalid"
                        )
                    except Exception:
                        pass
                if not self.manager.verify_lease_ownership(
                    job.id,
                    self.worker_id,
                    claim_token,
                    now=claim_now,
                ):
                    return None
                try:
                    return self.manager.mark_failed(
                        job.id,
                        stage="provider_auth",
                        error_message=safe_error,
                        expected_claimed_by=self.worker_id,
                        expected_claim_token=claim_token,
                        now=claim_now,
                    )
                except Exception:
                    return None
            except LeaseLostError as exc:
                safe_error = (
                    sanitize_text(
                        str(exc),
                        extra_secrets=creds.secrets() if creds is not None else None,
                    )
                    or type(exc).__name__
                )
                logger.warning("Worker %s aborted job %s: %s", self.worker_id, job.id, safe_error)
                if not self.manager.verify_lease_ownership(
                    job.id,
                    self.worker_id,
                    claim_token,
                    now=claim_now,
                ):
                    return None
                try:
                    return self.manager.mark_failed(
                        job.id,
                        stage="lease",
                        error_message=safe_error,
                        expected_claimed_by=self.worker_id,
                        expected_claim_token=claim_token,
                        now=claim_now,
                    )
                except Exception:
                    return None
            except SpecProvenanceMismatchError as exc:
                safe_error = (
                    sanitize_text(
                        str(exc),
                        extra_secrets=creds.secrets() if creds is not None else None,
                    )
                    or type(exc).__name__
                )
                logger.warning("Worker %s provenance mismatch for job %s: %s", self.worker_id, job.id, safe_error)
                if not self.manager.verify_lease_ownership(
                    job.id,
                    self.worker_id,
                    claim_token,
                    now=claim_now,
                ):
                    return None
                try:
                    return self.manager.mark_needs_review(
                        job.id,
                        reason=safe_error,
                        stage="spec_provenance",
                        expected_claimed_by=self.worker_id,
                        expected_claim_token=claim_token,
                        now=claim_now,
                    )
                except Exception:
                    return None
            except SandboxUnavailableError as exc:
                safe_error = (
                    sanitize_text(
                        str(exc),
                        extra_secrets=creds.secrets() if creds is not None else None,
                    )
                    or type(exc).__name__
                )
                logger.error("Worker %s sandbox unavailable for job %s: %s", self.worker_id, job.id, safe_error)
                if not self.manager.verify_lease_ownership(
                    job.id,
                    self.worker_id,
                    claim_token,
                    now=claim_now,
                ):
                    return None
                try:
                    return self.manager.mark_failed(
                        job.id,
                        stage="sandbox",
                        error_message=safe_error,
                        expected_claimed_by=self.worker_id,
                        expected_claim_token=claim_token,
                        now=claim_now,
                    )
                except Exception:
                    return None
            except Exception as exc:
                safe_error = (
                    sanitize_text(
                        str(exc),
                        extra_secrets=creds.secrets() if creds is not None else None,
                    )
                    or type(exc).__name__
                )
                logger.error("Worker %s failed job %s: %s", self.worker_id, job.id, safe_error)
                try:
                    return self.manager.mark_failed(
                        job.id,
                        stage="worker",
                        error_message=safe_error,
                        expected_claimed_by=self.worker_id,
                        expected_claim_token=claim_token,
                        now=claim_now,
                    )
                except Exception as persist_exc:
                    safe_persist_err = sanitize_text(str(persist_exc)) or type(persist_exc).__name__
                    logger.error(
                        "Worker %s failed to mark job %s as failed: %s",
                        self.worker_id,
                        job.id,
                        safe_persist_err,
                    )
                    return None
            finally:
                hb_stop.set()
                hb_thread.join(timeout=5.0)

    def verify_pending_repositories(self) -> None:
        """Runs one batch of tenant repository ownership checks (never raises)."""
        if self.repository_verifier is None:
            return
        try:
            counts = self.repository_verifier.run_once()
            for result, n in counts.items():
                if n:
                    METRICS.repo_verifications.inc(n, result=result)
            if any(counts.values()):
                logger.info("Worker %s repository verification: %s", self.worker_id, counts)
        except Exception as exc:  # noqa: BLE001 - must never stop the job loop; logged, retried next poll
            safe_err = sanitize_text(str(exc)) or type(exc).__name__
            logger.error("Worker %s repository verification error: %s", self.worker_id, safe_err)

    def poll_hosted_sources(self, force: bool = False) -> None:
        """Polls due hosted-URL API sources, at most every hosted_poll_check_seconds (never raises)."""
        if self.hosted_source_poller is None:
            return
        now = time.monotonic()
        if (
            not force
            and self._last_hosted_poll_check is not None
            and now - self._last_hosted_poll_check < self.hosted_poll_check_seconds
        ):
            return
        self._last_hosted_poll_check = now
        try:
            counts = self.hosted_source_poller()
            if counts.get("polled"):
                logger.info("Worker %s hosted spec polling: %s", self.worker_id, counts)
        except Exception as exc:  # noqa: BLE001 - must never stop the job loop
            safe_err = sanitize_text(str(exc)) or type(exc).__name__
            logger.error("Worker %s hosted spec polling error: %s", self.worker_id, safe_err)

    def run_forever(self, stop_event: Optional[threading.Event] = None) -> None:
        """Continuously polls the DB queue until stop_event is set."""
        if self.concurrency == 1:
            while not (stop_event and stop_event.is_set()):
                self.verify_pending_repositories()
                self.poll_hosted_sources()
                try:
                    processed = self.process_once()
                except Exception as exc:
                    safe_err = sanitize_text(str(exc)) or type(exc).__name__
                    logger.error("Worker %s poll error: %s", self.worker_id, safe_err)
                    processed = None

                if processed is None:
                    if stop_event is not None:
                        stop_event.wait(self.poll_interval)
                    else:
                        time.sleep(self.poll_interval)
            return

        in_flight: set[Future[Optional[MigrationJob]]] = set()
        with ThreadPoolExecutor(
            max_workers=self.concurrency,
            thread_name_prefix=f"patchpr-worker-{self.worker_id}",
        ) as pool:
            while not (stop_event and stop_event.is_set()):
                self.verify_pending_repositories()
                self.poll_hosted_sources()
                done = {f for f in in_flight if f.done()}
                for fut in done:
                    in_flight.discard(fut)
                    try:
                        fut.result()
                    except Exception as exc:
                        safe_err = sanitize_text(str(exc)) or type(exc).__name__
                        logger.error("Worker %s task error: %s", self.worker_id, safe_err)

                claimed_any = False
                while len(in_flight) < self.concurrency and not (
                    stop_event and stop_event.is_set()
                ):
                    try:
                        job = self.queue.claim_next_job(
                            self.worker_id,
                            lease_seconds=self.lease_seconds,
                            max_attempts=self.max_attempts,
                        )
                    except Exception as exc:
                        safe_err = sanitize_text(str(exc)) or type(exc).__name__
                        logger.error("Worker %s poll error: %s", self.worker_id, safe_err)
                        job = None
                    if job is None:
                        break
                    claimed_any = True
                    in_flight.add(pool.submit(self._process_claimed_job, job))

                if len(in_flight) >= self.concurrency:
                    wait(in_flight, timeout=self.poll_interval or 0.1, return_when=FIRST_COMPLETED)
                elif not claimed_any:
                    if stop_event is not None:
                        stop_event.wait(self.poll_interval)
                    else:
                        time.sleep(self.poll_interval)

            if in_flight:
                wait(in_flight)


def build_parser() -> argparse.ArgumentParser:
    """Builds CLI argument parser for the standalone worker process."""
    parser = argparse.ArgumentParser(
        prog="python -m patchpr.jobs.worker",
        description="PatchPR database-backed background migration worker.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Claim and process at most one queued job, then exit.",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds to sleep between empty queue polls (default: 2.0).",
    )
    parser.add_argument(
        "--lease-seconds",
        type=int,
        default=300,
        help="Worker claim lease duration in seconds (default: 300).",
    )
    parser.add_argument(
        "--worker-id",
        default=None,
        help="Explicit worker identifier (default: auto-generated hostname/PID ID).",
    )
    parser.add_argument(
        "--db-path",
        default=None,
        help="Optional SQLite database file path override.",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Trusted environment file to load (also PATCHPR_ENV_FILE); default ./.env in the working directory.",
    )
    parser.add_argument(
        "--sandbox",
        choices=["local", "docker"],
        default="docker",
        help="Verification sandbox backend (default: 'docker').",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=None,
        help="Maximum concurrent jobs per worker process (default: PATCHPR_WORKER_CONCURRENCY or 1).",
    )
    parser.add_argument(
        "--metrics-port",
        type=int,
        default=int(os.environ.get("PATCHPR_WORKER_METRICS_PORT", "0") or 0),
        help="Serve Prometheus /metrics on this port (requires PATCHPR_METRICS_TOKEN; default off).",
    )
    return parser


def check_docker_workspace_dir(sandbox_mode: str) -> str | None:
    """Returns an error message when Docker-mode workspaces would be invisible to the daemon.

    The daemon resolves `docker run -v <path>` on its own host. Inside a container, workspaces must
    therefore live in a directory mounted at the identical path on the host, named by TMPDIR.
    Python's tempfile silently falls back to /tmp when TMPDIR is not writable, which would make
    every sandbox run see an empty or wrong workspace, so this is checked up front.
    """
    if sandbox_mode != "docker":
        return None
    configured = os.environ.get("TMPDIR", "").strip()
    if configured:
        # tempfile falls back to /tmp exactly when TMPDIR is not a writable, searchable directory.
        if not (os.path.isdir(configured) and os.access(configured, os.W_OK | os.X_OK)):
            return (
                f"TMPDIR={configured!r} is not usable by this process (uid {os.getuid()}); temporary "
                "files would silently go to /tmp, which the Docker daemon cannot see. Make TMPDIR "
                "a directory writable by the worker user."
            )
        return None
    if Path("/.dockerenv").exists():
        return (
            "Running inside a container with --sandbox docker but TMPDIR is unset: set TMPDIR to a "
            "directory mounted at the same path on the Docker host (see docs/deployment.md)."
        )
    return None


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entrypoint for running the PatchPR background worker."""
    args = build_parser().parse_args(argv)
    # Service entry point: an explicit --env-file / PATCHPR_ENV_FILE, else ./.env from the
    # operator's deployment directory (never parent directories).
    load_entrypoint_dotenv(mode="service", env_file=args.env_file)
    configure_logging()
    workspace_error = check_docker_workspace_dir(resolve_sandbox_mode(args.sandbox))
    if workspace_error is not None:
        logger.error("Worker refused to start: %s", workspace_error)
        print(f"patchpr-worker: error: {workspace_error}", file=sys.stderr)
        return 2
    metrics_server = start_metrics_server(args.metrics_port) if args.metrics_port else None
    db = Database(db_path=args.db_path) if args.db_path else Database.from_env()
    try:
        repo = JobRepository(db)
        repo.init_schema()
        worker = MigrationWorker(
            queue=JobQueue(repo),
            manager=JobManager(repo),
            worker_id=args.worker_id,
            lease_seconds=args.lease_seconds,
            poll_interval=args.poll_interval,
            sandbox_mode=args.sandbox,
            concurrency=args.concurrency,
            repository_verifier=RepositoryOwnershipVerifier(repo),
            hosted_source_poller=lambda: poll_due_hosted_sources(repo),
        )
        if args.once:
            worker.verify_pending_repositories()
            worker.poll_hosted_sources(force=True)
            worker.process_once()
            return 0

        stop_event = threading.Event()

        def _request_stop(_signum: int, _frame: Any) -> None:
            stop_event.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _request_stop)
            except ValueError:
                pass

        worker.run_forever(stop_event=stop_event)
        return 0
    finally:
        if metrics_server is not None:
            metrics_server.shutdown()
        db.close()


if __name__ == "__main__":
    sys.exit(main())
