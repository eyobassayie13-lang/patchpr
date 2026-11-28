"""Independently executable background migration worker (Milestone 2C)."""

import argparse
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

from dotenv import find_dotenv, load_dotenv

from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.models import GitHubMigrationResult, GitHubRunStatus, MigrationJob
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository, sanitize_text

logger = logging.getLogger(__name__)

RunnerFn = Callable[..., GitHubMigrationResult]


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
    ) -> None:
        if lease_seconds < 0:
            raise ValueError("lease_seconds must be non-negative")
        if poll_interval < 0:
            raise ValueError("poll_interval must be non-negative")
        self.queue = queue
        self.manager = manager or JobManager(queue.repository)
        self.runner: RunnerFn = runner or run_github_pr_migration
        self.worker_id = worker_id or _default_worker_id()
        self.lease_seconds = lease_seconds
        self.poll_interval = poll_interval

    def _invoke_runner(self, job: MigrationJob) -> GitHubMigrationResult:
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
        if accepts_var_kw or "branch_name_override" in sig.parameters:
            kwargs["branch_name_override"] = f"patchpr/api-migration-{job.id[:8]}"
        if accepts_var_kw or "allow_local_files" in sig.parameters:
            kwargs["allow_local_files"] = False
        return self.runner(**kwargs)

    def _verification_details(self, result: GitHubMigrationResult) -> dict[str, Any]:
        details: dict[str, Any] = {}
        if result.base_commit_sha:
            details["base_commit_sha"] = result.base_commit_sha
        if result.migration_result is not None:
            mr = result.migration_result
            details.update(
                {
                    "changes_count": len(mr.changes),
                    "targets_found": mr.targets_found,
                    "edits_applied_count": len(mr.edits_applied),
                    "verification_passed": mr.verification_passed,
                    "modified_files": list(
                        dict.fromkeys(edit.file_path for edit in mr.edits_applied)
                    ),
                }
            )
        return details

    def _handle_result(
        self, job: MigrationJob, result: GitHubMigrationResult
    ) -> MigrationJob:
        details = self._verification_details(result)

        if result.status == GitHubRunStatus.PR_CREATED:
            if not result.pr_url or not result.migration_branch:
                raise ValueError(
                    "GitHubMigrationResult with status PR_CREATED is missing pr_url or migration_branch"
                )
            self.manager.mark_verified(
                job.id,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
            )
            return self.manager.mark_pr_created(
                job.id,
                pr_url=result.pr_url,
                pr_number=result.pr_number,
                branch_name=result.migration_branch,
                expected_claimed_by=self.worker_id,
            )

        if result.status in (
            GitHubRunStatus.VERIFIED_PUSH_FAILED,
            GitHubRunStatus.PUSHED_PR_FAILED,
        ):
            self.manager.mark_verified(
                job.id,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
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
                details=fail_details,
                expected_claimed_by=self.worker_id,
            )

        if result.status == GitHubRunStatus.NO_CHANGES:
            details["outcome"] = "no_changes"
            return self.manager.mark_verified(
                job.id,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
            )

        if result.status == GitHubRunStatus.VERIFIED_DRY_RUN:
            details["outcome"] = "verified_dry_run"
            return self.manager.mark_verified(
                job.id,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
            )

        if result.status == GitHubRunStatus.NEEDS_REVIEW:
            reason = (
                result.error_message
                or "Safe automatic migration could not be established."
            )
            return self.manager.mark_needs_review(
                job.id,
                reason=reason,
                stage=result.error_stage,
                commit_sha=result.base_commit_sha,
                details=details,
                expected_claimed_by=self.worker_id,
            )

        raise ValueError(f"Unsupported GitHubRunStatus: {result.status}")

    def process_once(self, now: Optional[datetime] = None) -> Optional[MigrationJob]:
        """Claims and processes at most one job, returning the updated job or None."""
        job = self.queue.claim_next_job(
            self.worker_id,
            lease_seconds=self.lease_seconds,
            now=now,
        )
        if job is None:
            return None

        try:
            result = self._invoke_runner(job)
            return self._handle_result(job, result)
        except Exception as exc:
            safe_error = sanitize_text(str(exc)) or type(exc).__name__
            logger.error("Worker %s failed job %s: %s", self.worker_id, job.id, safe_error)
            try:
                return self.manager.mark_failed(
                    job.id,
                    stage="worker",
                    error_message=safe_error,
                    expected_claimed_by=self.worker_id,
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

    def run_forever(self, stop_event: Optional[threading.Event] = None) -> None:
        """Continuously polls the DB queue until stop_event is set."""
        while not (stop_event and stop_event.is_set()):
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
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """CLI entrypoint for running the PatchPR background worker."""
    cwd_dotenv = find_dotenv(usecwd=True)
    if cwd_dotenv:
        load_dotenv(cwd_dotenv)
    else:
        load_dotenv()

    args = build_parser().parse_args(argv)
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
        )
        if args.once:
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
        db.close()


if __name__ == "__main__":
    sys.exit(main())
