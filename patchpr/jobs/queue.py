"""Database-backed job queue for PatchPR (Milestone 2C)."""

from datetime import datetime
from typing import Any, Optional

from patchpr.models import MigrationJob
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository, resolve_repository


class JobQueue:
    """Atomic database-backed queue for enqueuing and claiming migration jobs."""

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
        """Enqueues a migration job atomically with delivery_id idempotency."""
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

    def claim_next_job(
        self,
        worker_id: str,
        lease_seconds: int = 300,
        now: Optional[datetime] = None,
    ) -> Optional[MigrationJob]:
        """Atomically claims the oldest queued job or recovers an expired lease."""
        return self.repository.claim_next_job(
            worker_id=worker_id,
            lease_seconds=lease_seconds,
            now=now,
        )
