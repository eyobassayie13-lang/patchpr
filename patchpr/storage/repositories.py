"""Persistent repositories and ADR-004 schema for PatchPR jobs, events, and PRs."""

from datetime import datetime, timedelta, timezone
import json
import os
import re
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit
import uuid

from patchpr.integrations.github.client import redact_secret
from patchpr.models import (
    JobEvent,
    JobStatus,
    MigrationJob,
    PullRequestRecord,
    validate_repo_slug,
)
from patchpr.storage.database import Database, Transaction

_EXTRA_SECRET_PATTERNS = [
    re.compile(r"gsk_[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"gh[opsu]_[A-Za-z0-9_]{20,}"),
    re.compile(r"x-access-token:[^\s@\"']+"),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
    ),
    re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:)([^@\s/]+)(@)"),
]

_SENSITIVE_ENV_VARS = (
    "GITHUB_TOKEN",
    "GITHUB_APP_PRIVATE_KEY",
    "GITHUB_WEBHOOK_SECRET",
    "PATCHPR_WEBHOOK_SECRET",
    "GROQ_API_KEY",
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
)

_SENSITIVE_KEY_TOKENS = (
    "token",
    "secret",
    "password",
    "private_key",
    "api_key",
    "authorization",
)


def _runtime_secrets(extra_secrets: Optional[Iterable[Optional[str]]] = None) -> list[str]:
    secrets: list[str] = []
    for var in _SENSITIVE_ENV_VARS:
        val = os.environ.get(var, "").strip()
        if len(val) >= 8:
            secrets.append(val)
            if "\\n" in val:
                secrets.append(val.replace("\\n", "\n"))

    db_url = os.environ.get("DATABASE_URL", "").strip()
    if "://" in db_url:
        parsed = urlsplit(db_url)
        if parsed.password and len(parsed.password) >= 8:
            secrets.append(parsed.password)

    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 3:
                secrets.append(secret)
    return secrets


def sanitize_text(
    text: Optional[str],
    extra_secrets: Optional[Iterable[Optional[str]]] = None,
) -> Optional[str]:
    """Redacts tokens, private keys, API keys, and URL passwords from text."""
    if text is None:
        return None
    if not text:
        return ""

    redacted = redact_secret(text, _runtime_secrets(extra_secrets))
    for idx, pattern in enumerate(_EXTRA_SECRET_PATTERNS):
        if idx == len(_EXTRA_SECRET_PATTERNS) - 1:
            redacted = pattern.sub(r"\1[REDACTED]\3", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def sanitize_details(
    value: Any,
    extra_secrets: Optional[Iterable[Optional[str]]] = None,
) -> Any:
    """Recursively redacts sensitive keys and secret patterns in event JSON payloads."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lowered = key_str.lower()
            if any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = sanitize_details(v, extra_secrets)
        return cleaned
    if isinstance(value, list):
        return [sanitize_details(item, extra_secrets) for item in value]
    if isinstance(value, str):
        return sanitize_text(value, extra_secrets)
    return value


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_ts(dt: datetime) -> str:
    aware = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return aware.isoformat(timespec="microseconds")


def _from_ts(val: Optional[str | datetime]) -> Optional[datetime]:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
    parsed = datetime.fromisoformat(val)
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


class JobNotFoundError(ValueError):
    """Raised when a requested migration job ID does not exist."""


class InvalidJobTransitionError(ValueError):
    """Raised when a job state transition is invalid for its current status."""


class JobRepository:
    """Database repository for webhook deliveries, migration jobs, events, and PRs."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def init_schema(self) -> None:
        """Creates the Milestone 2C tables and indexes if they do not exist."""
        ts_type = "TIMESTAMPTZ" if self.db.backend == "postgres" else "TEXT"
        statements = [
            f"""
            CREATE TABLE IF NOT EXISTS webhook_deliveries (
                delivery_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                payload_summary TEXT NOT NULL,
                outcome TEXT NOT NULL,
                received_at {ts_type} NOT NULL
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS migration_jobs (
                id TEXT PRIMARY KEY,
                delivery_id TEXT UNIQUE,
                repo_slug TEXT NOT NULL,
                base_branch TEXT,
                old_spec_source TEXT NOT NULL,
                new_spec_source TEXT NOT NULL,
                commit_sha TEXT,
                migration_branch TEXT,
                status TEXT NOT NULL,
                error_stage TEXT,
                error_message TEXT,
                claimed_by TEXT,
                lease_expires_at {ts_type},
                created_at {ts_type} NOT NULL,
                updated_at {ts_type} NOT NULL
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS job_events (
                id TEXT PRIMARY KEY,
                job_id TEXT NOT NULL REFERENCES migration_jobs(id) ON DELETE CASCADE,
                event_type TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at {ts_type} NOT NULL
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS pull_requests (
                id TEXT PRIMARY KEY,
                job_id TEXT NOT NULL UNIQUE REFERENCES migration_jobs(id) ON DELETE CASCADE,
                branch_name TEXT NOT NULL,
                github_pr_url TEXT NOT NULL,
                pr_number INTEGER,
                status TEXT NOT NULL,
                created_at {ts_type} NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_migration_jobs_status_created_at
            ON migration_jobs (status, created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_job_events_job_id_created_at
            ON job_events (job_id, created_at)
            """,
        ]
        with self.db.transaction() as tx:
            for stmt in statements:
                tx.execute(stmt)
            if self.db.backend == "postgres":
                tx.execute(
                    "ALTER TABLE migration_jobs ADD COLUMN IF NOT EXISTS migration_branch TEXT"
                )
            else:
                cols = {
                    str(r["name"])
                    for r in tx.fetchall("PRAGMA table_info(migration_jobs)")
                }
                if "migration_branch" not in cols:
                    tx.execute(
                        "ALTER TABLE migration_jobs ADD COLUMN migration_branch TEXT"
                    )

    def _row_to_job(self, row: dict[str, Any]) -> MigrationJob:
        return MigrationJob(
            id=str(row["id"]),
            delivery_id=row["delivery_id"],
            repo_slug=str(row["repo_slug"]),
            base_branch=row["base_branch"],
            old_spec_source=str(row["old_spec_source"]),
            new_spec_source=str(row["new_spec_source"]),
            commit_sha=row["commit_sha"],
            migration_branch=row.get("migration_branch"),
            status=JobStatus(row["status"]),
            error_stage=row["error_stage"],
            error_message=row["error_message"],
            claimed_by=row["claimed_by"],
            lease_expires_at=_from_ts(row["lease_expires_at"]),
            created_at=_from_ts(row["created_at"]),  # type: ignore[arg-type]
            updated_at=_from_ts(row["updated_at"]),  # type: ignore[arg-type]
        )

    def _row_to_event(self, row: dict[str, Any]) -> JobEvent:
        raw_details = row["details_json"]
        details = json.loads(raw_details) if isinstance(raw_details, str) else dict(raw_details)
        return JobEvent(
            id=str(row["id"]),
            job_id=str(row["job_id"]),
            event_type=str(row["event_type"]),
            details=details,
            created_at=_from_ts(row["created_at"]),  # type: ignore[arg-type]
        )

    def _row_to_pr(self, row: dict[str, Any]) -> PullRequestRecord:
        return PullRequestRecord(
            id=str(row["id"]),
            job_id=str(row["job_id"]),
            branch_name=str(row["branch_name"]),
            github_pr_url=str(row["github_pr_url"]),
            pr_number=row["pr_number"],
            status=str(row["status"]),
            created_at=_from_ts(row["created_at"]),  # type: ignore[arg-type]
        )

    def _append_event_tx(
        self,
        tx: Transaction,
        job_id: str,
        event_type: str,
        details: Optional[dict[str, Any]] = None,
        created_at: Optional[datetime] = None,
    ) -> JobEvent:
        event_time = created_at or _utc_now()
        last_row = tx.fetchone(
            "SELECT MAX(created_at) AS max_ts FROM job_events WHERE job_id = ?",
            (job_id,),
        )
        if last_row and last_row["max_ts"] is not None:
            last_dt = _from_ts(last_row["max_ts"])
            if last_dt is not None and event_time <= last_dt:
                event_time = last_dt + timedelta(microseconds=1)

        safe_details = sanitize_details(details or {})
        details_json = json.dumps(safe_details, sort_keys=True)
        row = tx.fetchone(
            """
            INSERT INTO job_events (id, job_id, event_type, details_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            RETURNING *
            """,
            (str(uuid.uuid4()), job_id, event_type, details_json, _to_ts(event_time)),
        )
        assert row is not None
        return self._row_to_event(row)

    def _get_job_by_delivery_id_tx(
        self, tx: Transaction, delivery_id: str
    ) -> Optional[MigrationJob]:
        row = tx.fetchone(
            "SELECT * FROM migration_jobs WHERE delivery_id = ?",
            (delivery_id,),
        )
        return self._row_to_job(row) if row else None

    def enqueue_job(
        self,
        repo_slug: str,
        old_spec_source: str,
        new_spec_source: str,
        base_branch: Optional[str] = None,
        commit_sha: Optional[str] = None,
        delivery_id: Optional[str] = None,
        event_type: str = "push",
        payload_summary: str | dict[str, Any] = "",
        outcome: str = "accepted",
        record_delivery: bool = True,
    ) -> tuple[MigrationJob, bool]:
        """Atomically deduplicates delivery_id, persists a queued job, and emits events."""
        validate_repo_slug(repo_slug)
        if not old_spec_source or not old_spec_source.strip():
            raise ValueError("old_spec_source must be a non-empty string")
        if not new_spec_source or not new_spec_source.strip():
            raise ValueError("new_spec_source must be a non-empty string")
        if delivery_id is not None and not delivery_id.strip():
            raise ValueError("delivery_id must be a non-empty string when provided")

        safe_old_spec = sanitize_text(old_spec_source) or ""
        safe_new_spec = sanitize_text(new_spec_source) or ""
        if isinstance(payload_summary, dict):
            safe_summary = json.dumps(sanitize_details(payload_summary), sort_keys=True)
        else:
            safe_summary = sanitize_text(payload_summary) or ""

        with self.db.transaction() as tx:
            now = _utc_now()
            now_ts = _to_ts(now)

            if delivery_id is not None and record_delivery:
                inserted_delivery = tx.fetchone(
                    """
                    INSERT INTO webhook_deliveries (
                        delivery_id, event_type, payload_summary, outcome, received_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (delivery_id) DO NOTHING
                    RETURNING delivery_id
                    """,
                    (delivery_id, event_type, safe_summary, outcome, now_ts),
                )
                if inserted_delivery is None:
                    existing = self._get_job_by_delivery_id_tx(tx, delivery_id)
                    if existing is None:
                        raise RuntimeError(
                            f"Duplicate delivery_id '{delivery_id}' exists without a migration job"
                        )
                    return existing, True

            job_id = str(uuid.uuid4())
            job_row = tx.fetchone(
                """
                INSERT INTO migration_jobs (
                    id, delivery_id, repo_slug, base_branch,
                    old_spec_source, new_spec_source, commit_sha, migration_branch,
                    status, error_stage, error_message,
                    claimed_by, lease_expires_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL, NULL, NULL, ?, ?)
                ON CONFLICT (delivery_id) DO NOTHING
                RETURNING *
                """,
                (
                    job_id,
                    delivery_id,
                    repo_slug,
                    base_branch,
                    safe_old_spec,
                    safe_new_spec,
                    commit_sha,
                    JobStatus.QUEUED.value,
                    now_ts,
                    now_ts,
                ),
            )

            if job_row is None:
                assert delivery_id is not None
                existing = self._get_job_by_delivery_id_tx(tx, delivery_id)
                if existing is None:
                    raise RuntimeError(
                        f"Conflict on delivery_id '{delivery_id}' but existing job not found"
                    )
                return existing, True

            self._append_event_tx(
                tx,
                job_id,
                "job_created",
                details={
                    "status": JobStatus.PENDING.value,
                    "repo_slug": repo_slug,
                    "delivery_id": delivery_id,
                },
                created_at=now,
            )
            self._append_event_tx(
                tx,
                job_id,
                "job_queued",
                details={"status": JobStatus.QUEUED.value},
                created_at=now + timedelta(microseconds=1),
            )
            return self._row_to_job(job_row), False

    def claim_next_job(
        self,
        worker_id: str,
        lease_seconds: int = 300,
        now: Optional[datetime] = None,
    ) -> Optional[MigrationJob]:
        """Atomically claims the oldest queued job or recovers an expired running lease."""
        if not worker_id or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        if lease_seconds < 0:
            raise ValueError("lease_seconds must be non-negative")

        with self.db.transaction() as tx:
            claim_time = now or _utc_now()
            now_ts = _to_ts(claim_time)
            lease_expires_at = claim_time + timedelta(seconds=lease_seconds)
            lease_ts = _to_ts(lease_expires_at)

            if self.db.backend == "postgres":
                candidate = tx.fetchone(
                    """
                    SELECT * FROM migration_jobs
                    WHERE status = ?
                       OR (status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at < ?)
                    ORDER BY created_at ASC, id ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                    """,
                    (JobStatus.QUEUED.value, JobStatus.RUNNING.value, now_ts),
                )
            else:
                candidate = tx.fetchone(
                    """
                    SELECT * FROM migration_jobs
                    WHERE status = ?
                       OR (
                           status = ?
                           AND lease_expires_at IS NOT NULL
                           AND (
                               julianday(lease_expires_at) < julianday(?)
                               OR (
                                   julianday(lease_expires_at) = julianday(?)
                                   AND lease_expires_at < ?
                               )
                           )
                       )
                    ORDER BY created_at ASC, id ASC
                    LIMIT 1
                    """,
                    (
                        JobStatus.QUEUED.value,
                        JobStatus.RUNNING.value,
                        now_ts,
                        now_ts,
                        now_ts,
                    ),
                )

            if candidate is None:
                return None

            prev_status = str(candidate["status"])
            prev_claimed_by = candidate["claimed_by"]

            updated = tx.fetchone(
                """
                UPDATE migration_jobs
                SET status = ?, claimed_by = ?, lease_expires_at = ?, updated_at = ?
                WHERE id = ?
                RETURNING *
                """,
                (JobStatus.RUNNING.value, worker_id, lease_ts, now_ts, candidate["id"]),
            )
            assert updated is not None

            details: dict[str, Any] = {
                "status": JobStatus.RUNNING.value,
                "worker_id": worker_id,
                "lease_seconds": lease_seconds,
                "lease_expires_at": lease_ts,
            }
            if prev_status == JobStatus.RUNNING.value:
                details["recovered"] = True
                details["previous_claimed_by"] = prev_claimed_by

            self._append_event_tx(
                tx,
                str(candidate["id"]),
                "job_claimed",
                details=details,
                created_at=claim_time,
            )
            return self._row_to_job(updated)

    def renew_job_lease(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: int = 300,
        now: Optional[datetime] = None,
    ) -> bool:
        """Atomically extends lease_expires_at only if job is still running and owned by worker_id."""
        if not worker_id or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        if lease_seconds < 0:
            raise ValueError("lease_seconds must be non-negative")

        with self.db.transaction() as tx:
            renew_time = now or _utc_now()
            now_ts = _to_ts(renew_time)
            lease_ts = _to_ts(renew_time + timedelta(seconds=lease_seconds))
            updated = tx.fetchone(
                """
                UPDATE migration_jobs
                SET lease_expires_at = ?, updated_at = ?
                WHERE id = ? AND status = ? AND claimed_by = ?
                RETURNING id
                """,
                (lease_ts, now_ts, job_id, JobStatus.RUNNING.value, worker_id),
            )
            return updated is not None

    def verify_lease_ownership(self, job_id: str, worker_id: str) -> bool:
        """Returns True iff job_id is currently running and claimed by worker_id."""
        if not worker_id or not worker_id.strip():
            return False
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT status, claimed_by FROM migration_jobs WHERE id = ?",
                (job_id,),
            )
            if row is None:
                return False
            return (
                row["status"] == JobStatus.RUNNING.value
                and row["claimed_by"] == worker_id
            )

    def requeue_job(self, job_id: str) -> MigrationJob:
        """Requeues a failed or needs_review job back to queued without erasing prior audit history."""
        with self.db.transaction() as tx:
            if self.db.backend == "postgres":
                current_row = tx.fetchone(
                    "SELECT * FROM migration_jobs WHERE id = ? FOR UPDATE",
                    (job_id,),
                )
            else:
                current_row = tx.fetchone(
                    "SELECT * FROM migration_jobs WHERE id = ?",
                    (job_id,),
                )

            if current_row is None:
                raise JobNotFoundError(f"Migration job '{job_id}' not found")

            current_status = JobStatus(current_row["status"])
            if current_status not in (JobStatus.FAILED, JobStatus.NEEDS_REVIEW):
                raise InvalidJobTransitionError(
                    f"Job '{job_id}' in state '{current_status.value}' cannot be retried"
                )

            now = _utc_now()
            now_ts = _to_ts(now)
            updated = tx.fetchone(
                """
                UPDATE migration_jobs
                SET status = ?,
                    claimed_by = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE id = ?
                RETURNING *
                """,
                (JobStatus.QUEUED.value, now_ts, job_id),
            )
            assert updated is not None

            self._append_event_tx(
                tx,
                job_id,
                "job_requeued",
                details={
                    "status": JobStatus.QUEUED.value,
                    "previous_status": current_status.value,
                    "previous_error_stage": current_row["error_stage"],
                    "migration_branch": current_row.get("migration_branch"),
                },
                created_at=now,
            )
            return self._row_to_job(updated)

    def transition_job(
        self,
        job_id: str,
        target_status: JobStatus,
        allowed_from: set[JobStatus],
        event_type: str,
        event_details: Optional[dict[str, Any]] = None,
        error_stage: Optional[str] = None,
        error_message: Optional[str] = None,
        commit_sha: Optional[str] = None,
        migration_branch: Optional[str] = None,
        pull_request: Optional[dict[str, Any]] = None,
        clear_lease: bool = True,
        expected_claimed_by: Optional[str] = None,
    ) -> MigrationJob:
        """Validates and executes a state transition, optional PR write, and audit event."""
        with self.db.transaction() as tx:
            if self.db.backend == "postgres":
                current_row = tx.fetchone(
                    "SELECT * FROM migration_jobs WHERE id = ? FOR UPDATE",
                    (job_id,),
                )
            else:
                current_row = tx.fetchone(
                    "SELECT * FROM migration_jobs WHERE id = ?",
                    (job_id,),
                )

            if current_row is None:
                raise JobNotFoundError(f"Migration job '{job_id}' not found")

            if (
                expected_claimed_by is not None
                and current_row["claimed_by"] != expected_claimed_by
            ):
                raise ValueError(
                    f"Job '{job_id}' is claimed by '{current_row['claimed_by']}', "
                    f"not '{expected_claimed_by}'"
                )

            current_status = JobStatus(current_row["status"])
            if current_status not in allowed_from:
                raise InvalidJobTransitionError(
                    f"Invalid transition for job '{job_id}': "
                    f"{current_status.value} -> {target_status.value}"
                )

            now = _utc_now()
            now_ts = _to_ts(now)
            next_commit_sha = commit_sha if commit_sha is not None else current_row["commit_sha"]
            next_migration_branch = (
                sanitize_text(migration_branch)
                if migration_branch is not None
                else current_row.get("migration_branch")
            )
            next_lease = None if clear_lease else current_row["lease_expires_at"]
            safe_error_message = sanitize_text(error_message)

            if target_status in (JobStatus.VERIFIED, JobStatus.PR_CREATED):
                next_error_stage = None
                next_error_message = None
            else:
                next_error_stage = error_stage
                next_error_message = safe_error_message

            updated = tx.fetchone(
                """
                UPDATE migration_jobs
                SET status = ?,
                    error_stage = ?,
                    error_message = ?,
                    commit_sha = ?,
                    migration_branch = ?,
                    lease_expires_at = ?,
                    updated_at = ?
                WHERE id = ?
                RETURNING *
                """,
                (
                    target_status.value,
                    next_error_stage,
                    next_error_message,
                    next_commit_sha,
                    next_migration_branch,
                    _to_ts(next_lease) if isinstance(next_lease, datetime) else next_lease,
                    now_ts,
                    job_id,
                ),
            )
            assert updated is not None

            if pull_request is not None:
                safe_branch = sanitize_text(pull_request["branch_name"]) or ""
                safe_pr_url = sanitize_text(pull_request["github_pr_url"]) or ""
                tx.execute(
                    """
                    INSERT INTO pull_requests (
                        id, job_id, branch_name, github_pr_url, pr_number, status, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (job_id) DO UPDATE SET
                        branch_name = excluded.branch_name,
                        github_pr_url = excluded.github_pr_url,
                        pr_number = excluded.pr_number,
                        status = excluded.status
                    """,
                    (
                        str(uuid.uuid4()),
                        job_id,
                        safe_branch,
                        safe_pr_url,
                        pull_request.get("pr_number"),
                        pull_request.get("status", "open"),
                        now_ts,
                    ),
                )

            merged_details = dict(event_details or {})
            merged_details["status"] = target_status.value
            self._append_event_tx(
                tx,
                job_id,
                event_type,
                details=merged_details,
                created_at=now,
            )
            return self._row_to_job(updated)

    def get_job(self, job_id: str) -> Optional[MigrationJob]:
        """Fetches a migration job by UUID."""
        with self.db.transaction() as tx:
            row = tx.fetchone("SELECT * FROM migration_jobs WHERE id = ?", (job_id,))
            return self._row_to_job(row) if row else None

    def get_job_by_delivery_id(self, delivery_id: str) -> Optional[MigrationJob]:
        """Fetches a migration job by webhook delivery ID."""
        with self.db.transaction() as tx:
            return self._get_job_by_delivery_id_tx(tx, delivery_id)

    def list_jobs(
        self, status: Optional[JobStatus] = None, limit: int = 100
    ) -> list[MigrationJob]:
        """Lists migration jobs ordered newest first, optionally filtered by status."""
        with self.db.transaction() as tx:
            if status is not None:
                rows = tx.fetchall(
                    "SELECT * FROM migration_jobs WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status.value, limit),
                )
            else:
                rows = tx.fetchall(
                    "SELECT * FROM migration_jobs ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                )
            return [self._row_to_job(row) for row in rows]

    def list_job_events(self, job_id: str) -> list[JobEvent]:
        """Returns the append-only chronological audit trail for a job."""
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                "SELECT * FROM job_events WHERE job_id = ? ORDER BY created_at ASC",
                (job_id,),
            )
            return [self._row_to_event(row) for row in rows]

    def get_pull_request_by_job_id(self, job_id: str) -> Optional[PullRequestRecord]:
        """Returns the pull request record associated with a job, if any."""
        with self.db.transaction() as tx:
            row = tx.fetchone("SELECT * FROM pull_requests WHERE job_id = ?", (job_id,))
            return self._row_to_pr(row) if row else None

    def get_webhook_delivery(self, delivery_id: str) -> Optional[dict[str, Any]]:
        """Returns a recorded webhook delivery row by delivery_id."""
        with self.db.transaction() as tx:
            return tx.fetchone(
                "SELECT * FROM webhook_deliveries WHERE delivery_id = ?",
                (delivery_id,),
            )


def resolve_repository(source: JobRepository | Database) -> JobRepository:
    """Normalizes a Database or JobRepository argument into a JobRepository."""
    return source if isinstance(source, JobRepository) else JobRepository(source)
