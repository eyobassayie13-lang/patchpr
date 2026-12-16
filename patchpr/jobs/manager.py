"""Job lifecycle manager enforcing ADR-004 state transitions and audit history."""

from datetime import datetime
from typing import Any, Optional

from patchpr.models import (
    JobEvent,
    JobStatus,
    MigrationJob,
    PullRequestRecord,
    SpecSnapshot,
)
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository, resolve_repository


class JobManager:
    """Manages job creation, lookup, and explicit ADR-004 state transitions."""

    def __init__(self, repository: JobRepository | Database) -> None:
        self.repository = resolve_repository(repository)

    def enqueue_job(
        self,
        repo_slug: str,
        old_spec_source: str,
        new_spec_source: str,
        base_branch: Optional[str] = None,
        commit_sha: Optional[str] = None,
        old_commit_sha: Optional[str] = None,
        old_spec_sha256: Optional[str] = None,
        new_spec_sha256: Optional[str] = None,
        spec_retrieved_at: Optional[datetime] = None,
        delivery_id: Optional[str] = None,
        event_type: str = "push",
        payload_summary: str | dict[str, Any] = "",
        outcome: str = "accepted",
        record_delivery: bool = True,
        test_cmd: Optional[str] = None,
        tenant_id: Optional[str] = None,
        installation_id: Optional[str] = None,
    ) -> tuple[MigrationJob, bool]:
        """Creates and enqueues a job with optional webhook delivery deduplication."""
        return self.repository.enqueue_job(
            repo_slug=repo_slug,
            old_spec_source=old_spec_source,
            new_spec_source=new_spec_source,
            base_branch=base_branch,
            commit_sha=commit_sha,
            old_commit_sha=old_commit_sha,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
            delivery_id=delivery_id,
            event_type=event_type,
            payload_summary=payload_summary,
            outcome=outcome,
            record_delivery=record_delivery,
            test_cmd=test_cmd,
            tenant_id=tenant_id,
            installation_id=installation_id,
        )

    def get_job(self, job_id: str) -> Optional[MigrationJob]:
        """Fetches a migration job by UUID."""
        return self.repository.get_job(job_id)

    def get_job_by_delivery_id(self, delivery_id: str) -> Optional[MigrationJob]:
        """Fetches a migration job by webhook delivery ID."""
        return self.repository.get_job_by_delivery_id(delivery_id)

    def list_jobs(
        self,
        status: Optional[JobStatus] = None,
        limit: int = 100,
        tenant_id: Optional[str] = None,
    ) -> list[MigrationJob]:
        """Lists migration jobs, optionally filtered by status and tenant_id."""
        return self.repository.list_jobs(status=status, limit=limit, tenant_id=tenant_id)

    def list_jobs_page(
        self,
        status: Optional[JobStatus] = None,
        limit: int = 50,
        cursor: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> tuple[list[MigrationJob], Optional[str]]:
        """Lists a cursor-paginated page of migration jobs."""
        return self.repository.list_jobs_page(
            status=status, limit=limit, cursor=cursor, tenant_id=tenant_id
        )

    def delete_job(self, job_id: str) -> bool:
        """Permanently purges a migration job, its events, PR record, and orphaned snapshots."""
        return self.repository.delete_job(job_id)

    def get_job_events(self, job_id: str) -> list[JobEvent]:
        """Returns chronological append-only job events."""
        return self.repository.list_job_events(job_id)

    def get_pull_request(self, job_id: str) -> Optional[PullRequestRecord]:
        """Returns the persisted pull request record for a job, if any."""
        return self.repository.get_pull_request_by_job_id(job_id)

    def save_spec_snapshot(
        self,
        content_text: str,
        source_url: Optional[str] = None,
        sha256: Optional[str] = None,
        retrieved_at: Optional[datetime] = None,
    ) -> SpecSnapshot:
        """Persists a content-addressed OpenAPI spec snapshot."""
        return self.repository.save_spec_snapshot(
            content_text=content_text,
            source_url=source_url,
            sha256=sha256,
            retrieved_at=retrieved_at,
        )

    def get_spec_snapshot(self, sha256: str) -> Optional[SpecSnapshot]:
        """Fetches a content-addressed OpenAPI spec snapshot by SHA-256."""
        return self.repository.get_spec_snapshot(sha256)

    def get_spec_snapshot_text(self, sha256: str) -> Optional[str]:
        """Returns stored OpenAPI spec content_text for sha256, or None if unavailable."""
        return self.repository.get_spec_snapshot_text(sha256)

    def record_spec_provenance(
        self,
        job_id: str,
        old_spec_sha256: str,
        new_spec_sha256: str,
        old_spec_text: Optional[str] = None,
        new_spec_text: Optional[str] = None,
        old_spec_source: Optional[str] = None,
        new_spec_source: Optional[str] = None,
        retrieved_at: Optional[datetime] = None,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Optional[MigrationJob]:
        """Persists fetched spec snapshots and updates job provenance."""
        return self.repository.record_spec_provenance(
            job_id=job_id,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            old_spec_text=old_spec_text,
            new_spec_text=new_spec_text,
            old_spec_source=old_spec_source,
            new_spec_source=new_spec_source,
            retrieved_at=retrieved_at,
            expected_claimed_by=expected_claimed_by,
            expected_claim_token=expected_claim_token,
            now=now,
        )

    def renew_job_lease(
        self,
        job_id: str,
        worker_id: str,
        claim_token: str,
        lease_seconds: int = 300,
        now: Optional[datetime] = None,
    ) -> bool:
        """Atomically extends a running job's lease only if unexpired and owned by (worker_id, claim_token)."""
        return self.repository.renew_job_lease(
            job_id=job_id,
            worker_id=worker_id,
            claim_token=claim_token,
            lease_seconds=lease_seconds,
            now=now,
        )

    def verify_lease_ownership(
        self,
        job_id: str,
        worker_id: str,
        claim_token: str,
        now: Optional[datetime] = None,
    ) -> bool:
        """Returns True iff job_id is running, unexpired, and owned by (worker_id, claim_token)."""
        return self.repository.verify_lease_ownership(
            job_id=job_id,
            worker_id=worker_id,
            claim_token=claim_token,
            now=now,
        )

    def requeue_job(self, job_id: str, max_attempts: int | None = None) -> MigrationJob:
        """Requeues a failed or needs_review job back to queued (bounded by max_attempts)."""
        return self.repository.requeue_job(job_id, max_attempts=max_attempts)

    def mark_verified(
        self,
        job_id: str,
        commit_sha: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
        migration_branch: Optional[str] = None,
        old_spec_sha256: Optional[str] = None,
        new_spec_sha256: Optional[str] = None,
        spec_retrieved_at: Optional[datetime] = None,
    ) -> MigrationJob:
        """Transitions a running job to verified and appends an audit event."""
        return self.repository.transition_job(
            job_id=job_id,
            target_status=JobStatus.VERIFIED,
            allowed_from={JobStatus.RUNNING},
            event_type="job_verified",
            event_details=details,
            commit_sha=commit_sha,
            migration_branch=migration_branch,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
            expected_claimed_by=expected_claimed_by,
            expected_claim_token=expected_claim_token,
            now=now,
        )

    def _mark_terminal_outcome(
        self,
        job_id: str,
        target_status: JobStatus,
        event_type: str,
        details: Optional[dict[str, Any]],
        commit_sha: Optional[str],
        expected_claimed_by: Optional[str],
        expected_claim_token: Optional[str],
        now: Optional[datetime],
        old_spec_sha256: Optional[str],
        new_spec_sha256: Optional[str],
        spec_retrieved_at: Optional[datetime],
    ) -> MigrationJob:
        return self.repository.transition_job(
            job_id=job_id,
            target_status=target_status,
            allowed_from={JobStatus.RUNNING},
            event_type=event_type,
            event_details=details,
            commit_sha=commit_sha,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
            expected_claimed_by=expected_claimed_by,
            expected_claim_token=expected_claim_token,
            now=now,
        )

    def mark_no_changes(
        self,
        job_id: str,
        commit_sha: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
        old_spec_sha256: Optional[str] = None,
        new_spec_sha256: Optional[str] = None,
        spec_retrieved_at: Optional[datetime] = None,
    ) -> MigrationJob:
        """Running -> no_changes: the specs did not differ; nothing was verified or patched."""
        return self._mark_terminal_outcome(
            job_id, JobStatus.NO_CHANGES, "job_no_changes", details, commit_sha,
            expected_claimed_by, expected_claim_token, now,
            old_spec_sha256, new_spec_sha256, spec_retrieved_at,
        )

    def mark_no_impact(
        self,
        job_id: str,
        commit_sha: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
        old_spec_sha256: Optional[str] = None,
        new_spec_sha256: Optional[str] = None,
        spec_retrieved_at: Optional[datetime] = None,
    ) -> MigrationJob:
        """Running -> no_impact: the API changed but no affected code was located."""
        return self._mark_terminal_outcome(
            job_id, JobStatus.NO_IMPACT, "job_no_impact", details, commit_sha,
            expected_claimed_by, expected_claim_token, now,
            old_spec_sha256, new_spec_sha256, spec_retrieved_at,
        )

    def mark_pr_created(
        self,
        job_id: str,
        pr_url: str,
        pr_number: Optional[int],
        branch_name: str,
        details: Optional[dict[str, Any]] = None,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
        migration_branch: Optional[str] = None,
    ) -> MigrationJob:
        """Records pull request metadata and transitions a verified job to pr_created."""
        if not pr_url or not pr_url.strip():
            raise ValueError("pr_url must be a non-empty string")
        if not branch_name or not branch_name.strip():
            raise ValueError("branch_name must be a non-empty string")

        merged_details = dict(details or {})
        merged_details.update(
            {
                "github_pr_url": pr_url,
                "pr_number": pr_number,
                "branch_name": branch_name,
            }
        )
        return self.repository.transition_job(
            job_id=job_id,
            target_status=JobStatus.PR_CREATED,
            allowed_from={JobStatus.VERIFIED},
            event_type="pr_created",
            event_details=merged_details,
            migration_branch=migration_branch or branch_name,
            pull_request={
                "branch_name": branch_name,
                "github_pr_url": pr_url,
                "pr_number": pr_number,
                "status": "open",
            },
            expected_claimed_by=expected_claimed_by,
            expected_claim_token=expected_claim_token,
            now=now,
        )

    def mark_needs_review(
        self,
        job_id: str,
        reason: str,
        stage: Optional[str] = None,
        commit_sha: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
        migration_branch: Optional[str] = None,
        old_spec_sha256: Optional[str] = None,
        new_spec_sha256: Optional[str] = None,
        spec_retrieved_at: Optional[datetime] = None,
        draft_pull_request: dict[str, Any] | None = None,
    ) -> MigrationJob:
        """Transitions a job to needs_review.

        draft_pull_request ({branch_name, github_pr_url, pr_number}) records a GitHub *draft* PR
        opened for the unverified work; it is stored with status 'draft' and the job stays
        needs_review (never pr_created).
        """
        merged_details = dict(details or {})
        merged_details["reason"] = reason
        if stage:
            merged_details["stage"] = stage
        pull_request = None
        if draft_pull_request is not None:
            if not draft_pull_request.get("github_pr_url") or not draft_pull_request.get("branch_name"):
                raise ValueError("draft_pull_request needs github_pr_url and branch_name")
            pull_request = {
                "branch_name": draft_pull_request["branch_name"],
                "github_pr_url": draft_pull_request["github_pr_url"],
                "pr_number": draft_pull_request.get("pr_number"),
                "status": "draft",
            }
            merged_details.update(
                {
                    "draft_pr_url": draft_pull_request["github_pr_url"],
                    "draft_pr_number": draft_pull_request.get("pr_number"),
                    "branch_name": draft_pull_request["branch_name"],
                }
            )

        return self.repository.transition_job(
            job_id=job_id,
            target_status=JobStatus.NEEDS_REVIEW,
            allowed_from={JobStatus.RUNNING, JobStatus.VERIFIED},
            event_type="job_needs_review",
            event_details=merged_details,
            error_stage=stage,
            error_message=reason,
            commit_sha=commit_sha,
            migration_branch=migration_branch,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
            spec_retrieved_at=spec_retrieved_at,
            pull_request=pull_request,
            expected_claimed_by=expected_claimed_by,
            expected_claim_token=expected_claim_token,
            now=now,
        )

    def cancel_job(self, job_id: str, reason: str = "Cancelled by request") -> MigrationJob:
        """Cancels a job that no worker has claimed yet (pending or queued), atomically.

        Raises InvalidJobTransitionError for any other state: a running job belongs to its worker
        and finished jobs are history. The job can still be retried later (attempt limit applies).
        """
        return self.repository.transition_job(
            job_id=job_id,
            target_status=JobStatus.CANCELLED,
            allowed_from={JobStatus.PENDING, JobStatus.QUEUED},
            event_type="job_cancelled",
            event_details={"reason": reason},
        )

    def mark_failed(
        self,
        job_id: str,
        stage: str,
        error_message: str,
        commit_sha: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
        migration_branch: Optional[str] = None,
    ) -> MigrationJob:
        """Transitions a job to failed while preserving prior append-only events."""
        merged_details = dict(details or {})
        merged_details.update(
            {
                "error_stage": stage,
                "error_message": error_message,
            }
        )
        return self.repository.transition_job(
            job_id=job_id,
            target_status=JobStatus.FAILED,
            allowed_from={
                JobStatus.PENDING,
                JobStatus.QUEUED,
                JobStatus.RUNNING,
                JobStatus.VERIFIED,
            },
            event_type="job_failed",
            event_details=merged_details,
            error_stage=stage,
            error_message=error_message,
            commit_sha=commit_sha,
            migration_branch=migration_branch,
            expected_claimed_by=expected_claimed_by,
            expected_claim_token=expected_claim_token,
            now=now,
        )
