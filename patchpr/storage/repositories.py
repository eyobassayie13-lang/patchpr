"""Persistent repositories and ADR-004 schema for PatchPR jobs, events, and PRs."""

import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
import secrets
import threading
from typing import Any, Iterable, Iterator, Optional
from urllib.parse import urlsplit
import uuid

from patchpr.integrations.github.client import redact_secret
from patchpr.models import (
    ALLOWED_TENANT_MODELS,
    JobEvent,
    JobStatus,
    LeaseLostError,
    MigrationJob,
    ProviderAuthError,
    ProviderCredentials,
    PullRequestRecord,
    SpecProvenanceMismatchError,
    SpecSnapshot,
    TENANT_PROVIDERS,
    validate_repo_slug,
    validate_verification_command,
)
from patchpr.security.vault import EncryptedKey, KeyVault
from patchpr.storage.database import Database, Transaction
from patchpr.storage.migrations import run_migrations

MAX_SPEC_SNAPSHOT_BYTES = 5 * 1024 * 1024

# Jobs failed for the retry limit in one claim call before giving up for this poll (F-4).
_MAX_RETRY_LIMIT_SWEEP = 25

REPO_VERIFICATION_PENDING = "pending"
REPO_VERIFICATION_VERIFIED = "verified"
REPO_VERIFICATION_REJECTED = "rejected"
API_SOURCE_GITHUB_REPO = "github_repo"
API_SOURCE_HOSTED_URL = "hosted_url"
API_SOURCE_TYPES = frozenset({API_SOURCE_GITHUB_REPO, API_SOURCE_HOSTED_URL})
REPO_VERIFICATION_STATUSES = frozenset(
    {REPO_VERIFICATION_PENDING, REPO_VERIFICATION_VERIFIED, REPO_VERIFICATION_REJECTED}
)

_EXTRA_SECRET_PATTERNS = [
    re.compile(r"gsk_[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"gh[opsur]_[A-Za-z0-9_]{20,}"),
    re.compile(r"ppr_(?:tnt|ses)_[A-Za-z0-9]{16,}"),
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


_THREAD_SECRETS = threading.local()


@contextmanager
def scoped_redacted_secrets(
    secrets: Optional[Iterable[Optional[str]]],
) -> Iterator[None]:
    """Registers job-scoped secrets on the current thread for sanitize_text/sanitize_details."""
    stack: Optional[list[list[str]]] = getattr(_THREAD_SECRETS, "stack", None)
    if stack is None:
        stack = []
        _THREAD_SECRETS.stack = stack
    cleaned = [s for s in (secrets or ()) if s and len(s) >= 3]
    stack.append(cleaned)
    try:
        yield
    finally:
        stack.pop()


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

    thread_stack = getattr(_THREAD_SECRETS, "stack", None)
    if thread_stack:
        for frame in thread_stack:
            for secret in frame:
                if secret and len(secret) >= 3:
                    secrets.append(secret)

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
            if key_str != "claim_token" and any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS):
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


def encode_job_cursor(created_at: datetime, job_id: str) -> str:
    """Encodes a (created_at, id) keyset cursor into URL-safe Base64."""
    payload = json.dumps(
        {"created_at": _to_ts(created_at), "id": job_id},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def decode_job_cursor(cursor: str) -> tuple[str, str]:
    """Decodes and validates a URL-safe Base64 (created_at, id) keyset cursor."""
    if not isinstance(cursor, str) or not cursor.strip():
        raise ValueError("Invalid pagination cursor")
    token = cursor.strip()
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid pagination cursor") from exc
    if not isinstance(data, dict):
        raise ValueError("Invalid pagination cursor")
    raw_ts = data.get("created_at")
    raw_id = data.get("id")
    if not isinstance(raw_ts, str) or not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError("Invalid pagination cursor")
    try:
        parsed_dt = _from_ts(raw_ts)
    except Exception as exc:
        raise ValueError("Invalid pagination cursor") from exc
    if parsed_dt is None:
        raise ValueError("Invalid pagination cursor")
    return _to_ts(parsed_dt), raw_id


class JobNotFoundError(ValueError):
    """Raised when a requested migration job ID does not exist."""


class InvalidJobTransitionError(ValueError):
    """Raised when a job state transition is invalid for its current status."""


class TenantNotFoundError(ValueError):
    """Raised when a requested tenant ID does not exist."""


class TenantConflictError(ValueError):
    """Raised when creating a tenant or repository violates a uniqueness constraint."""


class JobRepository:
    """Database repository for webhook deliveries, migration jobs, events, and PRs."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def init_schema(self) -> None:
        """Applies versioned, idempotent schema migrations if not yet recorded."""
        run_migrations(self.db)

    def _row_to_job(self, row: dict[str, Any]) -> MigrationJob:
        return MigrationJob(
            id=str(row["id"]),
            delivery_id=row["delivery_id"],
            tenant_id=row.get("tenant_id"),
            installation_id=row.get("installation_id"),
            repo_slug=str(row["repo_slug"]),
            base_branch=row["base_branch"],
            test_cmd=row.get("test_cmd"),
            old_spec_source=str(row["old_spec_source"]),
            new_spec_source=str(row["new_spec_source"]),
            commit_sha=row["commit_sha"],
            old_commit_sha=row.get("old_commit_sha"),
            old_spec_sha256=row.get("old_spec_sha256"),
            new_spec_sha256=row.get("new_spec_sha256"),
            spec_retrieved_at=_from_ts(row.get("spec_retrieved_at")),
            migration_branch=row.get("migration_branch"),
            status=JobStatus(row["status"]),
            error_stage=row["error_stage"],
            error_message=row["error_message"],
            claimed_by=row["claimed_by"],
            claim_token=row.get("claim_token"),
            lease_expires_at=_from_ts(row["lease_expires_at"]),
            attempts=int(row.get("attempts") or 0),
            tokens_used=int(row.get("tokens_used") or 0),
            created_at=_from_ts(row["created_at"]),  # type: ignore[arg-type]
            updated_at=_from_ts(row["updated_at"]),  # type: ignore[arg-type]
        )

    def _row_to_snapshot(self, row: dict[str, Any]) -> SpecSnapshot:
        return SpecSnapshot(
            sha256=str(row["sha256"]),
            source_url=row.get("source_url"),
            content_text=row.get("content_text"),
            size_bytes=int(row["size_bytes"]),
            retrieved_at=_from_ts(row["retrieved_at"]),  # type: ignore[arg-type]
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
        """Atomically deduplicates delivery_id, persists a queued job, and emits events."""
        validate_repo_slug(repo_slug)
        if not old_spec_source or not old_spec_source.strip():
            raise ValueError("old_spec_source must be a non-empty string")
        if not new_spec_source or not new_spec_source.strip():
            raise ValueError("new_spec_source must be a non-empty string")
        if delivery_id is not None and not delivery_id.strip():
            raise ValueError("delivery_id must be a non-empty string when provided")
        validated_test_cmd = (
            validate_verification_command(test_cmd) if test_cmd is not None else None
        )
        if validated_test_cmd is not None:
            from patchpr.redaction import (
                command_contains_secret,  # lazy: avoids an import cycle
            )

            if command_contains_secret(validated_test_cmd):
                # Never persisted: it would sit in every backup and the PR description (F-3).
                raise ValueError("test_cmd must not contain credentials")

        safe_old_spec = sanitize_text(old_spec_source) or ""
        safe_new_spec = sanitize_text(new_spec_source) or ""
        if isinstance(payload_summary, dict):
            safe_summary = json.dumps(sanitize_details(payload_summary), sort_keys=True)
        else:
            safe_summary = sanitize_text(payload_summary) or ""
        retrieved_ts = _to_ts(spec_retrieved_at) if spec_retrieved_at is not None else None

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
                        id, delivery_id, tenant_id, installation_id, repo_slug, base_branch, test_cmd,
                        old_spec_source, new_spec_source, commit_sha,
                        old_commit_sha, old_spec_sha256, new_spec_sha256, spec_retrieved_at,
                        migration_branch, status, error_stage, error_message,
                        claimed_by, claim_token, lease_expires_at, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL, NULL, NULL, NULL, ?, ?)
                ON CONFLICT (delivery_id) DO NOTHING
                RETURNING *
                """,
                (
                    job_id,
                    delivery_id,
                    tenant_id,
                    installation_id,
                    repo_slug,
                    base_branch,
                    validated_test_cmd,
                    safe_old_spec,
                    safe_new_spec,
                    commit_sha,
                    old_commit_sha,
                    old_spec_sha256,
                    new_spec_sha256,
                    retrieved_ts,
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

            created_details: dict[str, Any] = {
                "status": JobStatus.PENDING.value,
                "repo_slug": repo_slug,
                "delivery_id": delivery_id,
            }
            if old_commit_sha:
                created_details["old_commit_sha"] = old_commit_sha
            if commit_sha:
                created_details["commit_sha"] = commit_sha

            self._append_event_tx(
                tx,
                job_id,
                "job_created",
                details=created_details,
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
        max_attempts: int | None = None,
    ) -> Optional[MigrationJob]:
        """Atomically claims the oldest queued job or recovers an expired running lease.

        Each claim increments `attempts`. With max_attempts set, a candidate that has already been
        claimed that many times (for example a job that keeps crashing its worker) is failed with
        stage `retry_limit` in the same transaction instead of being claimed again, and the next
        candidate is considered (F-4).
        """
        if not worker_id or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        if lease_seconds < 0:
            raise ValueError("lease_seconds must be non-negative")
        if max_attempts is not None and max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")

        with self.db.transaction() as tx:
            claim_time = now or _utc_now()
            now_ts = _to_ts(claim_time)
            lease_expires_at = claim_time + timedelta(seconds=lease_seconds)
            lease_ts = _to_ts(lease_expires_at)
            for _ in range(_MAX_RETRY_LIMIT_SWEEP):
                candidate = self._next_claim_candidate_tx(tx, now_ts)
                if candidate is None:
                    return None
                attempts = int(candidate.get("attempts") or 0)
                if max_attempts is not None and attempts >= max_attempts:
                    self._fail_retry_limit_tx(tx, candidate, attempts, max_attempts, claim_time)
                    continue
                return self._claim_candidate_tx(
                    tx, candidate, worker_id, lease_seconds, lease_ts, now_ts, claim_time
                )
            return None

    def _next_claim_candidate_tx(self, tx: Transaction, now_ts: Any) -> dict[str, Any] | None:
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

        return candidate

    def _fail_retry_limit_tx(
        self, tx: Transaction, candidate: dict[str, Any], attempts: int, max_attempts: int, now: datetime
    ) -> None:
        message = (
            f"Job was claimed {attempts} times without finishing (retry limit {max_attempts}); "
            "it is not run again. Repeated crashes or lost leases usually mean the job itself "
            "breaks the worker."
        )
        tx.execute(
            """
            UPDATE migration_jobs
            SET status = ?, error_stage = ?, error_message = ?, claimed_by = NULL,
                claim_token = NULL, lease_expires_at = NULL, updated_at = ?
            WHERE id = ?
            """,
            (JobStatus.FAILED.value, "retry_limit", message, _to_ts(now), candidate["id"]),
        )
        self._append_event_tx(
            tx,
            str(candidate["id"]),
            "job_failed",
            details={"status": JobStatus.FAILED.value, "error_stage": "retry_limit",
                     "error_message": message, "attempts": attempts, "max_attempts": max_attempts},
            created_at=now,
        )

    def _claim_candidate_tx(
        self,
        tx: Transaction,
        candidate: dict[str, Any],
        worker_id: str,
        lease_seconds: int,
        lease_ts: Any,
        now_ts: Any,
        claim_time: datetime,
    ) -> MigrationJob:
        prev_status = str(candidate["status"])
        prev_claimed_by = candidate["claimed_by"]
        claim_token = str(uuid.uuid4())

        updated = tx.fetchone(
            """
            UPDATE migration_jobs
            SET status = ?, claimed_by = ?, claim_token = ?, lease_expires_at = ?, updated_at = ?,
                attempts = attempts + 1
            WHERE id = ?
            RETURNING *
            """,
            (JobStatus.RUNNING.value, worker_id, claim_token, lease_ts, now_ts, candidate["id"]),
        )
        assert updated is not None

        details: dict[str, Any] = {
            "status": JobStatus.RUNNING.value,
            "worker_id": worker_id,
            "claim_token": claim_token,
            "lease_seconds": lease_seconds,
            "lease_expires_at": lease_ts,
            "attempt": int(updated.get("attempts") or 0),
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

    def reserve_job_tokens(self, job_id: str, claim_token: str, amount: int, limit: int) -> int | None:
        """Atomically adds `amount` to the job's persisted token usage if the result stays within
        `limit` and the caller still holds the job's claim (F-4). Returns the new total, or None
        when the budget cannot cover it or the claim was lost (a reclaimed, zombie worker)."""
        amount = max(0, int(amount))
        with self.db.transaction() as tx:
            row = tx.fetchone(
                """
                UPDATE migration_jobs
                SET tokens_used = tokens_used + ?
                WHERE id = ? AND claim_token = ? AND status = ? AND tokens_used + ? <= ?
                RETURNING tokens_used
                """,
                (amount, job_id, claim_token, JobStatus.RUNNING.value, amount, int(limit)),
            )
            return int(row["tokens_used"]) if row is not None else None

    def adjust_job_tokens(self, job_id: str, delta: int) -> int | None:
        """Settles a reservation to actual usage (delta may be negative; never below zero). Not
        fenced by the claim: tokens a worker really spent are recorded even after it lost the lease."""
        delta = int(delta)
        with self.db.transaction() as tx:
            row = tx.fetchone(
                """
                UPDATE migration_jobs
                SET tokens_used = CASE WHEN tokens_used + ? < 0 THEN 0 ELSE tokens_used + ? END
                WHERE id = ?
                RETURNING tokens_used
                """,
                (delta, delta, job_id),
            )
            return int(row["tokens_used"]) if row is not None else None

    def renew_job_lease(
        self,
        job_id: str,
        worker_id: str,
        claim_token: str,
        lease_seconds: int = 300,
        now: Optional[datetime] = None,
    ) -> bool:
        """Atomically extends lease_expires_at only if running, unexpired, and owned by (worker_id, claim_token)."""
        if not worker_id or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        if not claim_token or not claim_token.strip():
            raise ValueError("claim_token must be a non-empty string")
        if lease_seconds < 0:
            raise ValueError("lease_seconds must be non-negative")

        with self.db.transaction() as tx:
            renew_time = now or _utc_now()
            now_ts = _to_ts(renew_time)
            lease_ts = _to_ts(renew_time + timedelta(seconds=lease_seconds))
            if self.db.backend == "postgres":
                updated = tx.fetchone(
                    """
                    UPDATE migration_jobs
                    SET lease_expires_at = ?, updated_at = ?
                    WHERE id = ?
                      AND status = ?
                      AND claimed_by = ?
                      AND claim_token = ?
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    RETURNING id
                    """,
                    (
                        lease_ts,
                        now_ts,
                        job_id,
                        JobStatus.RUNNING.value,
                        worker_id,
                        claim_token,
                        now_ts,
                    ),
                )
            else:
                updated = tx.fetchone(
                    """
                    UPDATE migration_jobs
                    SET lease_expires_at = ?, updated_at = ?
                    WHERE id = ?
                      AND status = ?
                      AND claimed_by = ?
                      AND claim_token = ?
                      AND lease_expires_at IS NOT NULL
                      AND (
                          julianday(lease_expires_at) > julianday(?)
                          OR (
                              julianday(lease_expires_at) = julianday(?)
                              AND lease_expires_at > ?
                          )
                      )
                    RETURNING id
                    """,
                    (
                        lease_ts,
                        now_ts,
                        job_id,
                        JobStatus.RUNNING.value,
                        worker_id,
                        claim_token,
                        now_ts,
                        now_ts,
                        now_ts,
                    ),
                )
            return updated is not None

    def verify_lease_ownership(
        self,
        job_id: str,
        worker_id: str,
        claim_token: str,
        now: Optional[datetime] = None,
    ) -> bool:
        """Returns True iff job_id is running, unexpired, and owned by (worker_id, claim_token)."""
        if not worker_id or not worker_id.strip() or not claim_token or not claim_token.strip():
            return False
        check_now = _from_ts(now) if now is not None else _utc_now()
        assert check_now is not None
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT status, claimed_by, claim_token, lease_expires_at FROM migration_jobs WHERE id = ?",
                (job_id,),
            )
            if row is None:
                return False
            if row["status"] != JobStatus.RUNNING.value:
                return False
            if row["claimed_by"] != worker_id:
                return False
            if row.get("claim_token") != claim_token:
                return False
            lease_dt = _from_ts(row.get("lease_expires_at"))
            if lease_dt is None or lease_dt <= check_now:
                return False
            return True

    def requeue_job(self, job_id: str, max_attempts: int | None = None) -> MigrationJob:
        """Requeues a failed, needs_review, no_impact or cancelled job back to queued without erasing
        prior audit history.

        With max_attempts set, a job that has already been claimed that many times is not requeued
        (F-4). Token usage is never reset: the job's budget continues across retries."""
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
            if current_status not in (
                JobStatus.FAILED, JobStatus.NEEDS_REVIEW, JobStatus.NO_IMPACT, JobStatus.CANCELLED,
            ):
                raise InvalidJobTransitionError(
                    f"Job '{job_id}' in state '{current_status.value}' cannot be retried"
                )
            attempts = int(current_row.get("attempts") or 0)
            if max_attempts is not None and attempts >= max_attempts:
                raise InvalidJobTransitionError(
                    f"Job '{job_id}' reached the retry limit ({attempts} of {max_attempts} attempts); "
                    "submit a new job instead"
                )

            now = _utc_now()
            now_ts = _to_ts(now)
            updated = tx.fetchone(
                """
                UPDATE migration_jobs
                SET status = ?,
                    claimed_by = NULL,
                    claim_token = NULL,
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
        old_spec_sha256: Optional[str] = None,
        new_spec_sha256: Optional[str] = None,
        spec_retrieved_at: Optional[datetime] = None,
        pull_request: Optional[dict[str, Any]] = None,
        clear_lease: bool = True,
        expected_claimed_by: Optional[str] = None,
        expected_claim_token: Optional[str] = None,
        now: Optional[datetime] = None,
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

            if (
                expected_claim_token is not None
                and current_row.get("claim_token") != expected_claim_token
            ):
                raise LeaseLostError(
                    f"Fencing claim_token mismatch for job '{job_id}'; stale worker transition rejected."
                )

            current_status = JobStatus(current_row["status"])
            if (
                current_status == JobStatus.RUNNING
                and (expected_claimed_by is not None or expected_claim_token is not None)
            ):
                check_now = _from_ts(now) if now is not None else _utc_now()
                assert check_now is not None
                lease_dt = _from_ts(current_row.get("lease_expires_at"))
                if lease_dt is None or lease_dt <= check_now:
                    raise LeaseLostError(
                        f"Lease expired for job '{job_id}' before transition to '{target_status.value}'."
                    )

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
            existing_old_sha = current_row.get("old_spec_sha256")
            existing_new_sha = current_row.get("new_spec_sha256")
            if (
                existing_old_sha is not None
                and old_spec_sha256 is not None
                and existing_old_sha != old_spec_sha256
            ):
                raise SpecProvenanceMismatchError(
                    f"Job '{job_id}' already recorded old_spec_sha256={existing_old_sha}, "
                    f"cannot overwrite with {old_spec_sha256}"
                )
            if (
                existing_new_sha is not None
                and new_spec_sha256 is not None
                and existing_new_sha != new_spec_sha256
            ):
                raise SpecProvenanceMismatchError(
                    f"Job '{job_id}' already recorded new_spec_sha256={existing_new_sha}, "
                    f"cannot overwrite with {new_spec_sha256}"
                )

            next_old_spec_sha = (
                old_spec_sha256
                if old_spec_sha256 is not None
                else existing_old_sha
            )
            next_new_spec_sha = (
                new_spec_sha256
                if new_spec_sha256 is not None
                else existing_new_sha
            )
            existing_retrieved = current_row.get("spec_retrieved_at")
            next_retrieved_raw = (
                existing_retrieved
                if existing_retrieved is not None
                else (_to_ts(spec_retrieved_at) if spec_retrieved_at is not None else None)
            )
            next_retrieved_ts = (
                _to_ts(next_retrieved_raw)
                if isinstance(next_retrieved_raw, datetime)
                else next_retrieved_raw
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
                    old_spec_sha256 = ?,
                    new_spec_sha256 = ?,
                    spec_retrieved_at = ?,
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
                    next_old_spec_sha,
                    next_new_spec_sha,
                    next_retrieved_ts,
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
        self,
        status: Optional[JobStatus] = None,
        limit: int = 100,
        tenant_id: Optional[str] = None,
    ) -> list[MigrationJob]:
        """Lists migration jobs ordered newest first, optionally filtered by status and tenant_id."""
        where_clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            where_clauses.append("status = ?")
            params.append(status.value)
        if tenant_id is not None:
            where_clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where_sql = f"WHERE {' AND '.join(where_clauses)} " if where_clauses else ""
        params.append(limit)
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                f"SELECT * FROM migration_jobs {where_sql}ORDER BY created_at DESC, id DESC LIMIT ?",
                tuple(params),
            )
            return [self._row_to_job(row) for row in rows]

    def list_jobs_page(
        self,
        status: Optional[JobStatus] = None,
        limit: int = 50,
        cursor: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> tuple[list[MigrationJob], Optional[str]]:
        """Lists a keyset-paginated page of migration jobs ordered by (created_at DESC, id DESC)."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100")

        where_clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            where_clauses.append("status = ?")
            params.append(status.value)
        if tenant_id is not None:
            where_clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if cursor is not None:
            cursor_ts, cursor_id = decode_job_cursor(cursor)
            where_clauses.append("(created_at, id) < (?, ?)")
            params.extend((cursor_ts, cursor_id))

        where_sql = f"WHERE {' AND '.join(where_clauses)} " if where_clauses else ""
        sql = (
            f"SELECT * FROM migration_jobs {where_sql}"
            "ORDER BY created_at DESC, id DESC LIMIT ?"
        )
        params.append(limit + 1)

        with self.db.transaction() as tx:
            rows = tx.fetchall(sql, tuple(params))

        has_more = len(rows) > limit
        page_rows = rows[:limit]
        jobs = [self._row_to_job(row) for row in page_rows]
        next_cursor = (
            encode_job_cursor(jobs[-1].created_at, jobs[-1].id)
            if has_more and jobs
            else None
        )
        return jobs, next_cursor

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

    def _save_spec_snapshot_tx(
        self,
        tx: Transaction,
        content_text: str,
        source_url: Optional[str] = None,
        sha256: Optional[str] = None,
        retrieved_at: Optional[datetime] = None,
    ) -> SpecSnapshot:
        if not isinstance(content_text, str) or not content_text:
            raise ValueError("Spec snapshot content_text must be a non-empty string")
        raw_bytes = content_text.encode("utf-8")
        size_bytes = len(raw_bytes)
        computed_sha = hashlib.sha256(raw_bytes).hexdigest()
        if sha256 is not None and sha256 != computed_sha:
            raise ValueError("Provided sha256 does not match spec snapshot content")

        stored_content = content_text if size_bytes <= MAX_SPEC_SNAPSHOT_BYTES else None
        safe_url = sanitize_text(source_url) if source_url is not None else None
        ts_str = _to_ts(retrieved_at or _utc_now())

        tx.execute(
            """
            INSERT INTO spec_snapshots (
                sha256, source_url, content_text, size_bytes, retrieved_at
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (sha256) DO NOTHING
            """,
            (computed_sha, safe_url, stored_content, size_bytes, ts_str),
        )
        row = tx.fetchone(
            "SELECT * FROM spec_snapshots WHERE sha256 = ?",
            (computed_sha,),
        )
        assert row is not None
        return self._row_to_snapshot(row)

    def save_spec_snapshot(
        self,
        content_text: str,
        source_url: Optional[str] = None,
        sha256: Optional[str] = None,
        retrieved_at: Optional[datetime] = None,
    ) -> SpecSnapshot:
        """Stores a content-addressed OpenAPI snapshot up to MAX_SPEC_SNAPSHOT_BYTES."""
        with self.db.transaction() as tx:
            return self._save_spec_snapshot_tx(
                tx=tx,
                content_text=content_text,
                source_url=source_url,
                sha256=sha256,
                retrieved_at=retrieved_at,
            )

    def get_spec_snapshot(self, sha256: str) -> Optional[SpecSnapshot]:
        """Fetches a content-addressed OpenAPI spec snapshot by SHA-256."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT * FROM spec_snapshots WHERE sha256 = ?",
                (sha256,),
            )
            return self._row_to_snapshot(row) if row else None

    def get_spec_snapshot_text(self, sha256: str) -> Optional[str]:
        """Returns stored OpenAPI spec content_text for sha256, or None if unavailable."""
        snapshot = self.get_spec_snapshot(sha256)
        return snapshot.content_text if snapshot is not None else None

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
        """Persists fetched spec snapshots and updates provenance columns on migration_jobs."""
        ts_dt = retrieved_at or _utc_now()
        ts_str = _to_ts(ts_dt)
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
                return None
            if (
                expected_claim_token is not None
                and current_row.get("claim_token") != expected_claim_token
            ):
                return None
            if expected_claimed_by is not None or expected_claim_token is not None:
                if current_row["status"] != JobStatus.RUNNING.value:
                    return None
                check_now = _from_ts(now) if now is not None else _utc_now()
                assert check_now is not None
                lease_dt = _from_ts(current_row.get("lease_expires_at"))
                if lease_dt is None or lease_dt <= check_now:
                    return None

            existing_old = current_row.get("old_spec_sha256")
            existing_new = current_row.get("new_spec_sha256")
            if existing_old is not None and existing_old != old_spec_sha256:
                raise SpecProvenanceMismatchError(
                    f"Job '{job_id}' already recorded old_spec_sha256={existing_old}, "
                    f"cannot overwrite with {old_spec_sha256}"
                )
            if existing_new is not None and existing_new != new_spec_sha256:
                raise SpecProvenanceMismatchError(
                    f"Job '{job_id}' already recorded new_spec_sha256={existing_new}, "
                    f"cannot overwrite with {new_spec_sha256}"
                )

            if old_spec_text is not None:
                self._save_spec_snapshot_tx(
                    tx=tx,
                    content_text=old_spec_text,
                    source_url=old_spec_source or current_row["old_spec_source"],
                    sha256=old_spec_sha256,
                    retrieved_at=ts_dt,
                )
            if new_spec_text is not None:
                self._save_spec_snapshot_tx(
                    tx=tx,
                    content_text=new_spec_text,
                    source_url=new_spec_source or current_row["new_spec_source"],
                    sha256=new_spec_sha256,
                    retrieved_at=ts_dt,
                )

            existing_retrieved = current_row.get("spec_retrieved_at")
            next_retrieved_ts = (
                _to_ts(existing_retrieved)
                if isinstance(existing_retrieved, datetime)
                else (existing_retrieved if existing_retrieved is not None else ts_str)
            )
            now_ts = _to_ts(_utc_now())
            updated = tx.fetchone(
                """
                UPDATE migration_jobs
                SET old_spec_sha256 = ?,
                    new_spec_sha256 = ?,
                    spec_retrieved_at = ?,
                    updated_at = ?
                WHERE id = ?
                RETURNING *
                """,
                (old_spec_sha256, new_spec_sha256, next_retrieved_ts, now_ts, job_id),
            )
            assert updated is not None
            if (
                existing_old != old_spec_sha256
                or existing_new != new_spec_sha256
            ):
                self._append_event_tx(
                    tx,
                    job_id,
                    "specs_fetched",
                    details={
                        "old_spec_sha256": old_spec_sha256,
                        "new_spec_sha256": new_spec_sha256,
                        "spec_retrieved_at": next_retrieved_ts,
                    },
                    created_at=ts_dt,
                )
            return self._row_to_job(updated)

    def create_tenant(
        self,
        name: str,
        *,
        slug: Optional[str] = None,
        github_installation_id: Optional[str] = None,
        api_key_hash: Optional[str] = None,
        daily_job_limit: int = 50,
        max_tokens_per_job: int = 32000,
        tenant_id: Optional[str] = None,
        github_user_id: str | None = None,
        github_login: str | None = None,
    ) -> dict[str, Any]:
        """Creates and returns a tenant record."""
        if not name or not name.strip():
            raise ValueError("Tenant name must be a non-empty string")
        tid = tenant_id or str(uuid.uuid4())
        now_ts = _to_ts(_utc_now())
        try:
            with self.db.transaction() as tx:
                columns = [
                    "id", "name", "slug", "github_installation_id", "api_key_hash",
                    "daily_job_limit", "max_tokens_per_job", "created_at",
                ]
                values: list[Any] = [
                    tid,
                    name.strip(),
                    slug.strip() if slug else None,
                    github_installation_id.strip() if github_installation_id else None,
                    api_key_hash.strip() if api_key_hash else None,
                    daily_job_limit,
                    max_tokens_per_job,
                    now_ts,
                ]
                # Sign-in columns (migration 0014) are named only when set, so admin-created
                # tenants use exactly the statement they always have.
                if github_user_id is not None:
                    columns += ["github_user_id", "github_login"]
                    values += [str(github_user_id), github_login]
                row = tx.fetchone(
                    f"INSERT INTO tenants ({', '.join(columns)}) "
                    f"VALUES ({', '.join('?' for _ in columns)}) RETURNING *",
                    tuple(values),
                )
                assert row is not None
                return dict(row)
        except Exception as exc:
            msg = str(exc).lower()
            if "unique" in msg or "duplicate" in msg or "constraint" in msg:
                raise TenantConflictError("Tenant with duplicate slug or installation_id") from exc
            raise

    def get_tenant(self, tenant_id: str) -> Optional[dict[str, Any]]:
        """Fetches a tenant record by ID, or None if missing."""
        with self.db.transaction() as tx:
            row = tx.fetchone("SELECT * FROM tenants WHERE id = ?", (tenant_id,))
            return dict(row) if row is not None else None

    def get_tenant_by_api_key_hash(self, api_key_hash: str) -> Optional[dict[str, Any]]:
        """Fetches a tenant record by SHA-256 API key hash."""
        if not api_key_hash or not api_key_hash.strip():
            return None
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT * FROM tenants WHERE api_key_hash = ?",
                (api_key_hash.strip(),),
            )
            return dict(row) if row is not None else None

    def get_tenant_by_installation_id(
        self, installation_id: str
    ) -> Optional[dict[str, Any]]:
        """Fetches a tenant record by GitHub App installation ID."""
        if not installation_id or not str(installation_id).strip():
            return None
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT * FROM tenants WHERE github_installation_id = ?",
                (str(installation_id).strip(),),
            )
            return dict(row) if row is not None else None

    # --- GitHub sign-in: installation ownership and dashboard sessions ---------------------------

    def claim_installation_tenant(
        self,
        installation_id: str,
        *,
        github_user_id: str,
        github_login: str,
        name: str,
        daily_job_limit: int = 5,
        max_tokens_per_job: int = 20000,
    ) -> tuple[str, dict[str, Any] | None]:
        """Returns the tenant for a GitHub App installation the caller has proven access to.

        Outcomes: ("existing", tenant) when this GitHub user already owns it; ("created", tenant)
        when no tenant had it yet; ("conflict", None) when a tenant exists for it that this user does
        not own, including admin-created tenants with no github_user_id, which are never taken over.
        The installation_id column is UNIQUE, so two concurrent first sign-ins cannot both create.
        """
        installation_id = str(installation_id).strip()
        github_user_id = str(github_user_id).strip()
        if not installation_id or not github_user_id:
            raise ValueError("installation_id and github_user_id are required")
        for _ in range(2):  # a concurrent creator wins the insert: re-read and apply the same rules
            existing = self.get_tenant_by_installation_id(installation_id)
            if existing is not None:
                if str(existing.get("github_user_id") or "") != github_user_id:
                    return "conflict", None
                if existing.get("github_login") != github_login:
                    with self.db.transaction() as tx:
                        row = tx.fetchone(
                            "UPDATE tenants SET github_login = ? WHERE id = ? RETURNING *",
                            (github_login, existing["id"]),
                        )
                    existing = dict(row) if row is not None else existing
                return "existing", existing
            try:
                created = self.create_tenant(
                    name,
                    github_installation_id=installation_id,
                    daily_job_limit=daily_job_limit,
                    max_tokens_per_job=max_tokens_per_job,
                    github_user_id=github_user_id,
                    github_login=github_login,
                )
                return "created", created
            except TenantConflictError:
                continue
        return "conflict", None

    def list_tenants_by_github_user(self, github_user_id: str) -> list[dict[str, Any]]:
        """Tenants linked to a GitHub user, oldest first."""
        if not github_user_id or not str(github_user_id).strip():
            return []
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                "SELECT * FROM tenants WHERE github_user_id = ? ORDER BY created_at ASC, id ASC",
                (str(github_user_id).strip(),),
            )
        return [dict(row) for row in rows]

    @staticmethod
    def _session_aad_scope(session_id: str) -> tuple[str, str]:
        # KeyVault AAD is "<scope>|<kind>": binds each sealed token to its own session row.
        return f"user_session:{session_id}", "github_user_token"

    def create_user_session(
        self,
        *,
        github_user_id: str,
        github_login: str,
        github_token: str,
        vault: KeyVault,
        tenant_id: str | None = None,
        ttl: timedelta = timedelta(hours=24),
    ) -> tuple[str, dict[str, Any]]:
        """Creates a dashboard session and returns (raw `ppr_ses_` token, row).

        Only the token's SHA-256 is stored; the GitHub token is envelope-encrypted. The raw session
        token is returned once and never stored or logged. Expired sessions are purged here.
        """
        if not github_token or not github_token.strip():
            raise ValueError("github_token must be a non-empty string")
        session_id = str(uuid.uuid4())
        raw_token = f"ppr_ses_{secrets.token_hex(32)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        sealed = vault.seal(*self._session_aad_scope(session_id), github_token.strip())
        now = _utc_now()
        with self.db.transaction() as tx:
            tx.execute("DELETE FROM user_sessions WHERE expires_at < ?", (_to_ts(now),))
            row = tx.fetchone(
                """
                INSERT INTO user_sessions (
                    id, token_hash, github_user_id, github_login, tenant_id,
                    encrypted_github_token, token_nonce, wrapped_dek, kek_version,
                    expires_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING *
                """,
                (
                    session_id,
                    token_hash,
                    str(github_user_id),
                    github_login,
                    tenant_id,
                    sealed.ciphertext,
                    sealed.nonce,
                    sealed.wrapped_dek,
                    sealed.kek_version,
                    _to_ts(now + ttl),
                    _to_ts(now),
                ),
            )
        assert row is not None
        return raw_token, dict(row)

    def get_user_session_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        """Returns an unexpired session by SHA-256 token hash, or None (missing or expired)."""
        if not token_hash or not token_hash.strip():
            return None
        with self.db.transaction() as tx:
            row = tx.fetchone("SELECT * FROM user_sessions WHERE token_hash = ?", (token_hash.strip(),))
        if row is None:
            return None
        session = dict(row)
        expires_at = _from_ts(session.get("expires_at"))
        if expires_at is None or expires_at <= _utc_now():
            return None
        return session

    def open_user_session_github_token(self, session: dict[str, Any], vault: KeyVault) -> str:
        """Decrypts the GitHub token sealed in a session row (never log the result)."""
        encrypted = EncryptedKey(
            ciphertext=bytes(session["encrypted_github_token"]),
            nonce=bytes(session["token_nonce"]),
            wrapped_dek=bytes(session["wrapped_dek"]),
            kek_version=str(session["kek_version"]),
            last4="",
        )
        return vault.open(*self._session_aad_scope(str(session["id"])), encrypted)

    def set_user_session_tenant(self, session_id: str, tenant_id: str) -> dict[str, Any] | None:
        """Links a session to a tenant (after the installation was verified with GitHub)."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "UPDATE user_sessions SET tenant_id = ? WHERE id = ? RETURNING *",
                (tenant_id, session_id),
            )
        return dict(row) if row is not None else None

    def delete_user_session(self, session_id: str) -> bool:
        """Revokes a session. Returns True when a row was deleted."""
        with self.db.transaction() as tx:
            row = tx.fetchone("DELETE FROM user_sessions WHERE id = ? RETURNING id", (session_id,))
        return row is not None

    def save_tenant_provider_key(
        self,
        tenant_id: str,
        provider: str,
        plaintext_key: str,
        *,
        vault: Optional[KeyVault] = None,
        model: Optional[str] = None,
        status: str = "active",
        key_id: Optional[str] = None,
        last_verified_at: Optional[datetime] = None,
    ) -> dict[str, Any]:
        """Seals and stores a tenant BYOK provider key, returning write-only metadata."""
        norm_provider = (provider or "").strip().lower()
        if norm_provider not in TENANT_PROVIDERS:
            raise ValueError(f"Unsupported provider '{provider}'; expected one of {', '.join(TENANT_PROVIDERS)}")
        norm_status = (status or "").strip().lower()
        if norm_status not in ("active", "invalid", "revoked"):
            raise ValueError(f"Unsupported key status '{status}'")
        if model is not None:
            allowed = ALLOWED_TENANT_MODELS.get(norm_provider, ())
            if model not in allowed:
                raise ValueError(
                    f"Model '{model}' is not in ALLOWED_TENANT_MODELS['{norm_provider}']"
                )

        active_vault = vault or KeyVault()
        encrypted = active_vault.seal(tenant_id, norm_provider, plaintext_key)
        kid = key_id or str(uuid.uuid4())
        now_ts = _to_ts(_utc_now())
        verified_ts = _to_ts(last_verified_at) if last_verified_at is not None else None

        with self.db.transaction() as tx:
            row = tx.fetchone(
                """
                INSERT INTO tenant_provider_keys (
                    id, tenant_id, provider, ciphertext, nonce, wrapped_dek,
                    kek_version, last4, status, model, created_at, last_verified_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, provider) DO UPDATE SET
                    ciphertext = excluded.ciphertext,
                    nonce = excluded.nonce,
                    wrapped_dek = excluded.wrapped_dek,
                    kek_version = excluded.kek_version,
                    last4 = excluded.last4,
                    status = excluded.status,
                    model = excluded.model,
                    created_at = excluded.created_at,
                    last_verified_at = excluded.last_verified_at
                RETURNING id, tenant_id, provider, last4, status, model, kek_version, created_at, last_verified_at
                """,
                (
                    kid,
                    tenant_id,
                    norm_provider,
                    encrypted.ciphertext,
                    encrypted.nonce,
                    encrypted.wrapped_dek,
                    encrypted.kek_version,
                    encrypted.last4,
                    norm_status,
                    model,
                    now_ts,
                    verified_ts,
                ),
            )
            assert row is not None
            return dict(row)

    def delete_tenant_provider_key(self, tenant_id: str, provider: str) -> bool:
        """Deletes a tenant's stored provider key record."""
        norm_provider = (provider or "").strip().lower()
        if norm_provider not in TENANT_PROVIDERS:
            raise ValueError(f"Unsupported provider '{provider}'")
        with self.db.transaction() as tx:
            row = tx.fetchone(
                """
                DELETE FROM tenant_provider_keys
                WHERE tenant_id = ? AND provider = ?
                RETURNING id
                """,
                (tenant_id, norm_provider),
            )
            return row is not None

    def create_tenant_repository(
        self,
        tenant_id: str,
        full_name: str,
        target_repo: Optional[str] = None,
        spec_path: str = "openapi.json",
        base_branch: str = "main",
        repo_id: Optional[str] = None,
        verification_status: str = REPO_VERIFICATION_PENDING,
        test_cmd: str | None = None,
    ) -> dict[str, Any]:
        """Registers a monitored repository scoped to a tenant.

        test_cmd must already be validated by the caller (allowlist and no credentials); None keeps
        verification-command auto-detection.

        New registrations are 'pending' until the worker confirms the tenant's GitHub App
        installation can access them; only 'verified' repositories accept jobs and webhooks.
        """
        if verification_status not in REPO_VERIFICATION_STATUSES:
            raise ValueError(f"Unknown verification_status {verification_status!r}")
        norm_full = validate_repo_slug(full_name.strip())
        norm_target = validate_repo_slug((target_repo or norm_full).strip())
        rid = repo_id or str(uuid.uuid4())
        now_ts = _to_ts(_utc_now())
        try:
            with self.db.transaction() as tx:
                row = tx.fetchone(
                    """
                    INSERT INTO tenant_repositories (
                        id, tenant_id, full_name, target_repo, spec_path, base_branch, created_at,
                        verification_status, test_cmd
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    RETURNING *
                    """,
                    (
                        rid,
                        tenant_id,
                        norm_full,
                        norm_target,
                        spec_path.strip() or "openapi.json",
                        base_branch.strip() or "main",
                        now_ts,
                        verification_status,
                        test_cmd,
                    ),
                )
                assert row is not None
                return dict(row)
        except Exception as exc:
            msg = str(exc).lower()
            if "unique" in msg or "duplicate" in msg or "constraint" in msg:
                raise TenantConflictError(
                    f"Repository '{norm_full}' is already registered for tenant"
                ) from exc
            raise

    def list_tenant_repositories(self, tenant_id: str) -> list[dict[str, Any]]:
        """Lists registered repositories for a tenant."""
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                """
                SELECT * FROM tenant_repositories
                WHERE tenant_id = ?
                ORDER BY created_at ASC, full_name ASC
                """,
                (tenant_id,),
            )
            return [dict(r) for r in rows]

    def find_tenant_repository(
        self,
        tenant_id: str,
        repo_slug: str,
        *,
        include_target_repo: bool = False,
        verified_only: bool = True,
    ) -> Optional[dict[str, Any]]:
        """Finds a registered repository for tenant_id matching full_name (and optionally target_repo).

        By default only repositories whose ownership the worker has verified are returned.
        """
        needle = repo_slug.strip().lower()
        for row in self.list_tenant_repositories(tenant_id):
            if verified_only and row.get("verification_status") != REPO_VERIFICATION_VERIFIED:
                continue
            if str(row["full_name"]).lower() == needle:
                return row
            if include_target_repo and str(row["target_repo"]).lower() == needle:
                return row
        return None

    def list_repositories_needing_verification(
        self, *, limit: int = 20, retry_after_seconds: int = 60, now: datetime | None = None
    ) -> list[dict[str, Any]]:
        """Pending registrations never checked, or last checked (transient failure) long enough ago,
        joined with the tenant's installation id."""
        cutoff = _to_ts((now or _utc_now()) - timedelta(seconds=retry_after_seconds))
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                """
                SELECT r.*, t.github_installation_id AS installation_id
                FROM tenant_repositories r
                JOIN tenants t ON t.id = r.tenant_id
                WHERE r.verification_status = ?
                  AND (r.verification_checked_at IS NULL OR r.verification_checked_at < ?)
                ORDER BY r.created_at ASC, r.id ASC
                LIMIT ?
                """,
                (REPO_VERIFICATION_PENDING, cutoff, int(limit)),
            )
            return [dict(r) for r in rows]

    def record_repository_verification(
        self,
        repo_id: str,
        status: str,
        *,
        error: str | None = None,
        now: datetime | None = None,
    ) -> bool:
        """Records a verification attempt. Only pending rows change; a row deleted or decided
        concurrently is left alone. status 'pending' records a transient failure for retry."""
        if status not in REPO_VERIFICATION_STATUSES:
            raise ValueError(f"Unknown verification_status {status!r}")
        with self.db.transaction() as tx:
            row = tx.fetchone(
                """
                UPDATE tenant_repositories
                SET verification_status = ?, verification_error = ?, verification_checked_at = ?
                WHERE id = ? AND verification_status = ?
                RETURNING id
                """,
                (status, sanitize_text(error) if error else None, _to_ts(now or _utc_now()),
                 repo_id, REPO_VERIFICATION_PENDING),
            )
            return row is not None

    def revoke_tenant_repositories(
        self,
        tenant_id: str,
        status: str,
        reason: str,
        *,
        full_names: list[str] | None = None,
        only_verified: bool = False,
        now: datetime | None = None,
    ) -> int:
        """Withdraws trust in a tenant's repositories after a GitHub installation change (F-1).

        status 'rejected' is final (the tenant must register again); 'pending' makes the worker
        re-verify against GitHub. full_names limits the change to those repositories (matched
        case-insensitively); only_verified leaves pending and rejected rows alone. Jobs and webhooks
        need 'verified', so this takes effect immediately, including for jobs already queued.
        Returns the number of rows changed.
        """
        if status not in (REPO_VERIFICATION_PENDING, REPO_VERIFICATION_REJECTED):
            raise ValueError(f"Revocation status must be pending or rejected, not {status!r}")
        names = None if full_names is None else {n.strip().lower() for n in full_names if n and n.strip()}
        if names is not None and not names:
            return 0
        changed = 0
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                "SELECT id, full_name, verification_status FROM tenant_repositories WHERE tenant_id = ?",
                (tenant_id,),
            )
            for row in rows:
                if names is not None and str(row["full_name"]).lower() not in names:
                    continue
                if only_verified and row["verification_status"] != REPO_VERIFICATION_VERIFIED:
                    continue
                if row["verification_status"] == REPO_VERIFICATION_REJECTED:
                    continue  # never resurrect a rejected row into pending
                tx.execute(
                    """
                    UPDATE tenant_repositories
                    SET verification_status = ?, verification_error = ?, verification_checked_at = ?
                    WHERE id = ?
                    """,
                    (status, sanitize_text(reason), _to_ts(now or _utc_now()), row["id"]),
                )
                changed += 1
        return changed

    def get_tenant_repository(self, tenant_id: str, repo_id: str) -> dict[str, Any] | None:
        """Returns one repository registration, only if it belongs to tenant_id."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT * FROM tenant_repositories WHERE id = ? AND tenant_id = ?",
                (repo_id, tenant_id),
            )
            return dict(row) if row is not None else None

    _UPDATABLE_REPOSITORY_FIELDS = ("test_cmd", "spec_path", "base_branch")

    def update_tenant_repository(
        self, tenant_id: str, repo_id: str, changes: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Updates settings of a tenant's repository that do not affect ownership verification.

        Only test_cmd, spec_path and base_branch may change (values validated by the caller);
        full_name and target_repo never change here, because verification vouches for exactly
        those. Returns the updated row, or None if no such repository belongs to tenant_id.
        """
        unknown = set(changes) - set(self._UPDATABLE_REPOSITORY_FIELDS)
        if unknown:
            raise ValueError(f"Repository fields cannot be updated: {sorted(unknown)}")
        if not changes:
            return self.get_tenant_repository(tenant_id, repo_id)
        columns = [field for field in self._UPDATABLE_REPOSITORY_FIELDS if field in changes]
        assignments = ", ".join(f"{column} = ?" for column in columns)
        with self.db.transaction() as tx:
            row = tx.fetchone(
                f"UPDATE tenant_repositories SET {assignments} WHERE id = ? AND tenant_id = ? RETURNING *",
                (*(changes[column] for column in columns), repo_id, tenant_id),
            )
            return dict(row) if row is not None else None

    def delete_tenant_repository(self, tenant_id: str, repo_id: str) -> bool:
        """Deletes a tenant repository registration."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                """
                DELETE FROM tenant_repositories
                WHERE id = ? AND tenant_id = ?
                RETURNING id
                """,
                (repo_id, tenant_id),
            )
            return row is not None

    # --- API sources (GitHub repo files or polled hosted URLs) and their client subscriptions ---

    def _api_source_with_targets_tx(self, tx: Transaction, source: dict[str, Any]) -> dict[str, Any]:
        targets = tx.fetchall(
            "SELECT * FROM api_source_targets WHERE api_source_id = ? ORDER BY created_at ASC, id ASC",
            (source["id"],),
        )
        return {**source, "targets": [dict(t) for t in targets]}

    def create_api_source(
        self,
        tenant_id: str,
        *,
        name: str,
        source_type: str,
        repo_full_name: str | None = None,
        spec_path: str | None = None,
        base_branch: str | None = None,
        spec_url: str | None = None,
        poll_interval_minutes: int = 60,
        verification_status: str = REPO_VERIFICATION_PENDING,
    ) -> dict[str, Any]:
        """Creates an API source. github_repo sources start pending (the worker verifies them);
        hosted_url sources need no GitHub access and start verified. Raises TenantConflictError on a
        duplicate (same repository + spec path, or same URL, within the tenant)."""
        if source_type not in API_SOURCE_TYPES:
            raise ValueError(f"Unknown source_type {source_type!r}")
        if verification_status not in REPO_VERIFICATION_STATUSES:
            raise ValueError(f"Unknown verification_status {verification_status!r}")
        now_ts = _to_ts(_utc_now())
        source_id = str(uuid.uuid4())
        with self.db.transaction() as tx:
            if source_type == API_SOURCE_GITHUB_REPO:
                clash = tx.fetchone(
                    "SELECT id FROM api_sources WHERE tenant_id = ? AND source_type = ? "
                    "AND LOWER(repo_full_name) = LOWER(?) AND spec_path = ?",
                    (tenant_id, source_type, repo_full_name, spec_path),
                )
            else:
                clash = tx.fetchone(
                    "SELECT id FROM api_sources WHERE tenant_id = ? AND source_type = ? AND spec_url = ?",
                    (tenant_id, source_type, spec_url),
                )
            if clash is not None:
                raise TenantConflictError("An API source with this repository/spec path or URL already exists")
            try:
                row = tx.fetchone(
                    """
                    INSERT INTO api_sources (
                        id, tenant_id, name, source_type, repo_full_name, spec_path, base_branch,
                        verification_status, spec_url, poll_interval_minutes, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    RETURNING *
                    """,
                    (source_id, tenant_id, name, source_type, repo_full_name, spec_path, base_branch,
                     verification_status, spec_url, int(poll_interval_minutes), now_ts, now_ts),
                )
            except Exception as exc:
                if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                    raise TenantConflictError("An API source with this repository/spec path or URL already exists") from exc
                raise
            assert row is not None
            return self._api_source_with_targets_tx(tx, dict(row))

    def list_api_sources(self, tenant_id: str) -> list[dict[str, Any]]:
        """All API sources of a tenant, each with its `targets` list embedded."""
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                "SELECT * FROM api_sources WHERE tenant_id = ? ORDER BY created_at ASC, id ASC",
                (tenant_id,),
            )
            return [self._api_source_with_targets_tx(tx, dict(r)) for r in rows]

    def get_api_source(self, tenant_id: str, source_id: str) -> dict[str, Any] | None:
        """One API source with its targets, only if it belongs to tenant_id."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT * FROM api_sources WHERE id = ? AND tenant_id = ?", (source_id, tenant_id)
            )
            return self._api_source_with_targets_tx(tx, dict(row)) if row is not None else None

    def delete_api_source(self, tenant_id: str, source_id: str) -> bool:
        """Deletes an API source and its subscriptions (explicitly, independent of FK settings)."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT id FROM api_sources WHERE id = ? AND tenant_id = ?", (source_id, tenant_id)
            )
            if row is None:
                return False
            tx.execute("DELETE FROM api_source_targets WHERE api_source_id = ?", (source_id,))
            tx.execute("DELETE FROM api_sources WHERE id = ?", (source_id,))
            return True

    def request_api_source_poll(
        self, tenant_id: str, source_id: str, now: datetime | None = None
    ) -> dict[str, Any] | None:
        """Marks a hosted_url source for polling on the worker's next cycle."""
        now_ts = _to_ts(now or _utc_now())
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "UPDATE api_sources SET poll_requested_at = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND source_type = ? RETURNING *",
                (now_ts, now_ts, source_id, tenant_id, API_SOURCE_HOSTED_URL),
            )
            return dict(row) if row is not None else None

    def create_api_source_target(
        self,
        tenant_id: str,
        source_id: str,
        *,
        target_repo: str,
        base_branch: str = "main",
        test_cmd: str | None = None,
    ) -> dict[str, Any] | None:
        """Subscribes a client repository to a source (pending until the worker verifies it).
        Returns None if the source is not the tenant's; TenantConflictError on a duplicate."""
        now_ts = _to_ts(_utc_now())
        with self.db.transaction() as tx:
            source = tx.fetchone(
                "SELECT id FROM api_sources WHERE id = ? AND tenant_id = ?", (source_id, tenant_id)
            )
            if source is None:
                return None
            clash = tx.fetchone(
                "SELECT id FROM api_source_targets WHERE api_source_id = ? AND LOWER(target_repo) = LOWER(?)",
                (source_id, target_repo),
            )
            if clash is not None:
                raise TenantConflictError("This client repository is already subscribed to the API source")
            try:
                row = tx.fetchone(
                    """
                    INSERT INTO api_source_targets (
                        id, tenant_id, api_source_id, target_repo, base_branch, test_cmd,
                        verification_status, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    RETURNING *
                    """,
                    (str(uuid.uuid4()), tenant_id, source_id, target_repo, base_branch, test_cmd,
                     REPO_VERIFICATION_PENDING, now_ts),
                )
            except Exception as exc:
                if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                    raise TenantConflictError("This client repository is already subscribed to the API source") from exc
                raise
            assert row is not None
            return dict(row)

    def update_api_source_target(
        self, tenant_id: str, source_id: str, target_id: str, changes: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Updates test_cmd and/or base_branch only (never the repository or its verification)."""
        allowed = {k: v for k, v in changes.items() if k in ("test_cmd", "base_branch")}
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT * FROM api_source_targets WHERE id = ? AND api_source_id = ? AND tenant_id = ?",
                (target_id, source_id, tenant_id),
            )
            if row is None:
                return None
            if not allowed:
                return dict(row)
            assignments = ", ".join(f"{k} = ?" for k in allowed)
            updated = tx.fetchone(
                f"UPDATE api_source_targets SET {assignments} WHERE id = ? RETURNING *",
                (*allowed.values(), target_id),
            )
            tx.execute(
                "UPDATE api_sources SET updated_at = ? WHERE id = ?", (_to_ts(_utc_now()), source_id)
            )
            return dict(updated) if updated is not None else None

    def delete_api_source_target(self, tenant_id: str, source_id: str, target_id: str) -> bool:
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "DELETE FROM api_source_targets WHERE id = ? AND api_source_id = ? AND tenant_id = ? RETURNING id",
                (target_id, source_id, tenant_id),
            )
            return row is not None

    def list_verified_api_source_targets(self, source_id: str) -> list[dict[str, Any]]:
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                "SELECT * FROM api_source_targets WHERE api_source_id = ? AND verification_status = ? "
                "ORDER BY created_at ASC, id ASC",
                (source_id, REPO_VERIFICATION_VERIFIED),
            )
            return [dict(r) for r in rows]

    def list_verified_github_api_sources(self, tenant_id: str, repo_full_name: str) -> list[dict[str, Any]]:
        """Verified github_repo sources of a tenant for one repository (webhook push fan-out)."""
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                "SELECT * FROM api_sources WHERE tenant_id = ? AND source_type = ? "
                "AND verification_status = ? AND LOWER(repo_full_name) = LOWER(?) "
                "ORDER BY created_at ASC, id ASC",
                (tenant_id, API_SOURCE_GITHUB_REPO, REPO_VERIFICATION_VERIFIED, repo_full_name),
            )
            return [dict(r) for r in rows]

    def is_verified_api_source_target(self, tenant_id: str, target_repo: str) -> bool:
        """True if target_repo is a verified subscription of one of the tenant's API sources."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT 1 AS ok FROM api_source_targets WHERE tenant_id = ? AND verification_status = ? "
                "AND LOWER(target_repo) = LOWER(?) LIMIT 1",
                (tenant_id, REPO_VERIFICATION_VERIFIED, target_repo.strip()),
            )
            return row is not None

    def list_api_sources_needing_verification(
        self, *, limit: int = 20, retry_after_seconds: int = 60, now: datetime | None = None
    ) -> list[dict[str, Any]]:
        """Pending github_repo sources due for a check, with the tenant's installation id."""
        cutoff = _to_ts((now or _utc_now()) - timedelta(seconds=retry_after_seconds))
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                """
                SELECT s.*, t.github_installation_id AS installation_id
                FROM api_sources s
                JOIN tenants t ON t.id = s.tenant_id
                WHERE s.source_type = ? AND s.verification_status = ?
                  AND (s.verification_checked_at IS NULL OR s.verification_checked_at < ?)
                ORDER BY s.created_at ASC, s.id ASC
                LIMIT ?
                """,
                (API_SOURCE_GITHUB_REPO, REPO_VERIFICATION_PENDING, cutoff, int(limit)),
            )
            return [dict(r) for r in rows]

    def list_api_source_targets_needing_verification(
        self, *, limit: int = 20, retry_after_seconds: int = 60, now: datetime | None = None
    ) -> list[dict[str, Any]]:
        """Pending subscriptions due for a check, with the tenant's installation id."""
        cutoff = _to_ts((now or _utc_now()) - timedelta(seconds=retry_after_seconds))
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                """
                SELECT g.*, t.github_installation_id AS installation_id
                FROM api_source_targets g
                JOIN tenants t ON t.id = g.tenant_id
                WHERE g.verification_status = ?
                  AND (g.verification_checked_at IS NULL OR g.verification_checked_at < ?)
                ORDER BY g.created_at ASC, g.id ASC
                LIMIT ?
                """,
                (REPO_VERIFICATION_PENDING, cutoff, int(limit)),
            )
            return [dict(r) for r in rows]

    def _record_verification_tx(
        self, table: str, row_id: str, status: str, error: str | None, now: datetime | None
    ) -> bool:
        if status not in REPO_VERIFICATION_STATUSES:
            raise ValueError(f"Unknown verification_status {status!r}")
        with self.db.transaction() as tx:
            row = tx.fetchone(
                f"""
                UPDATE {table}
                SET verification_status = ?, verification_error = ?, verification_checked_at = ?
                WHERE id = ? AND verification_status = ?
                RETURNING id
                """,
                (status, sanitize_text(error) if error else None, _to_ts(now or _utc_now()),
                 row_id, REPO_VERIFICATION_PENDING),
            )
            return row is not None

    def record_api_source_verification(
        self, source_id: str, status: str, *, error: str | None = None, now: datetime | None = None
    ) -> bool:
        """Like record_repository_verification: only pending rows change."""
        return self._record_verification_tx("api_sources", source_id, status, error, now)

    def record_api_source_target_verification(
        self, target_id: str, status: str, *, error: str | None = None, now: datetime | None = None
    ) -> bool:
        """Like record_repository_verification: only pending rows change."""
        return self._record_verification_tx("api_source_targets", target_id, status, error, now)

    def revoke_api_sources(
        self,
        tenant_id: str,
        status: str,
        reason: str,
        *,
        full_names: list[str] | None = None,
        only_verified: bool = False,
        now: datetime | None = None,
    ) -> tuple[int, int]:
        """revoke_tenant_repositories for github_repo sources and client subscriptions.

        Matches api_sources.repo_full_name and api_source_targets.target_repo (case-insensitive).
        hosted_url sources need no GitHub access and are left alone (their subscriptions are not).
        Returns (sources changed, targets changed).
        """
        if status not in (REPO_VERIFICATION_PENDING, REPO_VERIFICATION_REJECTED):
            raise ValueError(f"Revocation status must be pending or rejected, not {status!r}")
        names = None if full_names is None else {n.strip().lower() for n in full_names if n and n.strip()}
        if names is not None and not names:
            return 0, 0
        now_ts = _to_ts(now or _utc_now())
        changed = [0, 0]
        with self.db.transaction() as tx:
            for index, (table, column, extra) in enumerate(
                (
                    ("api_sources", "repo_full_name", f" AND source_type = '{API_SOURCE_GITHUB_REPO}'"),
                    ("api_source_targets", "target_repo", ""),
                )
            ):
                rows = tx.fetchall(
                    f"SELECT id, {column} AS name, verification_status FROM {table} WHERE tenant_id = ?{extra}",
                    (tenant_id,),
                )
                for row in rows:
                    if names is not None and str(row["name"]).lower() not in names:
                        continue
                    if only_verified and row["verification_status"] != REPO_VERIFICATION_VERIFIED:
                        continue
                    if row["verification_status"] == REPO_VERIFICATION_REJECTED:
                        continue  # never resurrect a rejected row into pending
                    tx.execute(
                        f"UPDATE {table} SET verification_status = ?, verification_error = ?, "
                        "verification_checked_at = ? WHERE id = ?",
                        (status, sanitize_text(reason), now_ts, row["id"]),
                    )
                    changed[index] += 1
        return changed[0], changed[1]

    def list_due_hosted_api_sources(self, now: datetime | None = None, limit: int = 20) -> list[dict[str, Any]]:
        """hosted_url sources with at least one verified subscription that are due for a poll:
        a manual poll was requested, they were never polled, or their interval has elapsed."""
        current = now or _utc_now()
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                """
                SELECT s.* FROM api_sources s
                WHERE s.source_type = ?
                  AND EXISTS (
                      SELECT 1 FROM api_source_targets g
                      WHERE g.api_source_id = s.id AND g.verification_status = ?
                  )
                ORDER BY s.created_at ASC, s.id ASC
                """,
                (API_SOURCE_HOSTED_URL, REPO_VERIFICATION_VERIFIED),
            )
        due: list[dict[str, Any]] = []
        for row in rows:
            source = dict(row)
            last = _from_ts(source.get("last_polled_at"))
            interval = timedelta(minutes=int(source.get("poll_interval_minutes") or 60))
            if source.get("poll_requested_at") is not None or last is None or last + interval <= current:
                due.append(source)
        # Manual requests first, then never-polled, then the most overdue.
        due.sort(key=lambda s: (s.get("poll_requested_at") is None, _from_ts(s.get("last_polled_at")) is not None,
                                _from_ts(s.get("last_polled_at")) or current))
        return due[: int(limit)]

    def record_api_source_poll(
        self,
        source_id: str,
        *,
        now: datetime | None = None,
        spec_sha256: str | None = None,
        error: str | None = None,
        http_cache: tuple[str | None, str | None] | None = None,
    ) -> dict[str, Any] | None:
        """Records a poll: last_polled_at, the newest spec hash (when given) and the error (None
        clears it). Clears poll_requested_at. http_cache=(etag, last_modified) stores the HTTP
        validators of the response just processed (None values clear them). Never touches the
        source's other settings."""
        now_ts = _to_ts(now or _utc_now())
        sets = ["last_polled_at = ?", "poll_requested_at = NULL", "last_poll_error = ?"]
        params: list[Any] = [now_ts, sanitize_text(error) if error else None]
        if spec_sha256 is not None:
            sets.append("last_spec_sha256 = ?")
            params.append(spec_sha256)
        if http_cache is not None:
            sets += ["etag = ?", "last_modified = ?"]
            params += [value[:512] if value else None for value in http_cache]
        with self.db.transaction() as tx:
            row = tx.fetchone(
                f"UPDATE api_sources SET {', '.join(sets)}, updated_at = ? WHERE id = ? RETURNING *",
                (*params, now_ts, source_id),
            )
            return dict(row) if row is not None else None

    def count_tenant_jobs_last_24h(
        self, tenant_id: str, now: Optional[datetime] = None
    ) -> int:
        """Counts jobs created for tenant_id in the rolling 24-hour window."""
        cutoff = _to_ts((now or _utc_now()) - timedelta(hours=24))
        with self.db.transaction() as tx:
            if self.db.backend == "postgres":
                row = tx.fetchone(
                    """
                    SELECT COUNT(*) AS cnt FROM migration_jobs
                    WHERE tenant_id = ? AND created_at >= ?
                    """,
                    (tenant_id, cutoff),
                )
            else:
                row = tx.fetchone(
                    """
                    SELECT COUNT(*) AS cnt FROM migration_jobs
                    WHERE tenant_id = ? AND julianday(created_at) >= julianday(?)
                    """,
                    (tenant_id, cutoff),
                )
            return int(row["cnt"]) if row else 0

    @staticmethod
    def _purge_orphaned_snapshots_tx(
        tx: Transaction, candidate_shas: Iterable[Optional[str]]
    ) -> None:
        unique_shas = {s for s in candidate_shas if s}
        for sha in unique_shas:
            tx.execute(
                """
                DELETE FROM spec_snapshots
                WHERE sha256 = ?
                  AND NOT EXISTS (
                      SELECT 1 FROM migration_jobs
                      WHERE old_spec_sha256 = ? OR new_spec_sha256 = ?
                  )
                  AND NOT EXISTS (
                      -- A hosted API source's newest spec is the baseline for its next poll.
                      SELECT 1 FROM api_sources WHERE last_spec_sha256 = ?
                  )
                """,
                (sha, sha, sha, sha),
            )

    def delete_job(self, job_id: str) -> bool:
        """Permanently purges a migration job, its events, PR record, and orphaned spec snapshots."""
        with self.db.transaction() as tx:
            row = tx.fetchone(
                "SELECT id, old_spec_sha256, new_spec_sha256 FROM migration_jobs WHERE id = ?",
                (job_id,),
            )
            if row is None:
                return False
            tx.execute("DELETE FROM pull_requests WHERE job_id = ?", (job_id,))
            tx.execute("DELETE FROM job_events WHERE job_id = ?", (job_id,))
            tx.execute("DELETE FROM migration_jobs WHERE id = ?", (job_id,))
            self._purge_orphaned_snapshots_tx(
                tx, (row.get("old_spec_sha256"), row.get("new_spec_sha256"))
            )
            return True

    def delete_tenant(self, tenant_id: str) -> bool:
        """Purges a tenant and cascades deletion of keys, repositories, jobs, events, PRs, and orphaned snapshots."""
        with self.db.transaction() as tx:
            existing = tx.fetchone("SELECT id FROM tenants WHERE id = ?", (tenant_id,))
            if existing is None:
                return False

            job_rows = tx.fetchall(
                "SELECT id, old_spec_sha256, new_spec_sha256 FROM migration_jobs WHERE tenant_id = ?",
                (tenant_id,),
            )
            snapshot_shas: list[Optional[str]] = []
            for jr in job_rows:
                jid = str(jr["id"])
                snapshot_shas.append(jr.get("old_spec_sha256"))
                snapshot_shas.append(jr.get("new_spec_sha256"))
                tx.execute("DELETE FROM pull_requests WHERE job_id = ?", (jid,))
                tx.execute("DELETE FROM job_events WHERE job_id = ?", (jid,))
            tx.execute("DELETE FROM migration_jobs WHERE tenant_id = ?", (tenant_id,))
            # API sources go before the purge: their baseline snapshots are otherwise kept.
            for src in tx.fetchall(
                "SELECT last_spec_sha256 FROM api_sources WHERE tenant_id = ?", (tenant_id,)
            ):
                snapshot_shas.append(src.get("last_spec_sha256"))
            tx.execute("DELETE FROM api_source_targets WHERE tenant_id = ?", (tenant_id,))
            tx.execute("DELETE FROM api_sources WHERE tenant_id = ?", (tenant_id,))
            self._purge_orphaned_snapshots_tx(tx, snapshot_shas)
            tx.execute("DELETE FROM tenant_provider_keys WHERE tenant_id = ?", (tenant_id,))
            tx.execute("DELETE FROM tenant_repositories WHERE tenant_id = ?", (tenant_id,))
            tx.execute("DELETE FROM tenants WHERE id = ?", (tenant_id,))
            return True

    def list_tenant_provider_keys(self, tenant_id: str) -> list[dict[str, Any]]:
        """Lists write-only key metadata for a tenant (never returns ciphertext or raw keys)."""
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                """
                SELECT provider, last4, status, model, kek_version, created_at, last_verified_at
                FROM tenant_provider_keys
                WHERE tenant_id = ?
                ORDER BY created_at ASC, provider ASC
                """,
                (tenant_id,),
            )
            return [dict(r) for r in rows]

    def load_tenant_credentials(
        self,
        tenant_id: str,
        vault: KeyVault,
    ) -> ProviderCredentials:
        """Decrypts active BYOK keys for tenant_id into an in-memory ProviderCredentials.

        With several active keys the job uses the first provider in TENANT_PROVIDERS order
        (groq, gemini, openai, anthropic, openrouter), with that key's saved model. The choice is
        fixed and independent of when keys were saved or rotated; delete or invalidate a key to
        switch away from it. Platform environment keys are never consulted (allow_fallback=False).
        """
        with self.db.transaction() as tx:
            rows = tx.fetchall(
                """
                SELECT provider, ciphertext, nonce, wrapped_dek, kek_version, last4, model
                FROM tenant_provider_keys
                WHERE tenant_id = ? AND status = 'active'
                ORDER BY created_at ASC, provider ASC
                """,
                (tenant_id,),
            )

        if not rows:
            raise ProviderAuthError(
                provider="",
                message="No active BYOK provider key configured for tenant",
            )

        keys: dict[str, str] = {}
        models: dict[str, Optional[str]] = {}

        for row in rows:
            prov = str(row["provider"])
            enc = EncryptedKey(
                ciphertext=bytes(row["ciphertext"]),
                nonce=bytes(row["nonce"]),
                wrapped_dek=bytes(row["wrapped_dek"]),
                kek_version=str(row["kek_version"]),
                last4=str(row["last4"]),
            )
            decrypted = vault.open(tenant_id, prov, enc)
            model_val = row.get("model")
            if model_val is not None and model_val not in ALLOWED_TENANT_MODELS.get(prov, ()):
                raise ValueError(
                    f"Stored model '{model_val}' is not allowed for provider '{prov}'"
                )
            if prov in TENANT_PROVIDERS and decrypted:
                keys[prov] = decrypted
                models[prov] = model_val

        primary_provider = next((prov for prov in TENANT_PROVIDERS if prov in keys), None)
        if primary_provider is None:
            raise ProviderAuthError(
                provider="",
                message="No active BYOK provider key configured for tenant",
            )

        return ProviderCredentials(
            groq_key=keys.get("groq"),
            gemini_key=keys.get("gemini"),
            openai_key=keys.get("openai"),
            anthropic_key=keys.get("anthropic"),
            openrouter_key=keys.get("openrouter"),
            provider=primary_provider,
            model=models.get(primary_provider),
            allow_fallback=False,
        )

    def mark_tenant_key_status(
        self,
        tenant_id: str,
        provider: str,
        status: str,
    ) -> bool:
        """Updates status ('active'|'invalid'|'revoked') for a tenant's provider key."""
        norm_provider = (provider or "").strip().lower()
        if norm_provider not in TENANT_PROVIDERS:
            raise ValueError(f"Unsupported provider '{provider}'")
        norm_status = (status or "").strip().lower()
        if norm_status not in ("active", "invalid", "revoked"):
            raise ValueError(f"Unsupported key status '{status}'")

        with self.db.transaction() as tx:
            row = tx.fetchone(
                """
                UPDATE tenant_provider_keys
                SET status = ?
                WHERE tenant_id = ? AND provider = ?
                RETURNING id
                """,
                (norm_status, tenant_id, norm_provider),
            )
            return row is not None


def resolve_repository(source: JobRepository | Database) -> JobRepository:
    """Normalizes a Database or JobRepository argument into a JobRepository."""
    return source if isinstance(source, JobRepository) else JobRepository(source)
