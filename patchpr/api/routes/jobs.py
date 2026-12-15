"""Job inspection and manual enqueue endpoints for PatchPR (Milestone 2C-2)."""

import os
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from patchpr.api.routes import resolve_job_manager
from patchpr.api.routes.tenants import (
    TEST_CMD_CREDENTIAL_MSG,
    require_tenant_installation,
)
from patchpr.api.security.auth import AuthContext
from patchpr.api.security.rate_limit import require_rate_limit
from patchpr.jobs.queue import resolve_max_job_attempts
from patchpr.models import (
    JobEvent,
    JobStatus,
    MigrationJob,
    PullRequestRecord,
    validate_https_url_syntax,
    validate_repo_slug,
    validate_verification_command,
)
from patchpr.redaction import command_contains_secret
from patchpr.storage.repositories import (
    InvalidJobTransitionError,
    JobNotFoundError,
    sanitize_details,
    sanitize_text,
)

router = APIRouter(
    prefix="/jobs",
    tags=["jobs"],
    dependencies=[Depends(require_rate_limit)],
)

class CreateJobRequest(BaseModel):
    """Request payload for explicitly enqueueing a migration job."""

    repo_slug: str
    old_spec_source: str
    new_spec_source: str
    base_branch: Optional[str] = None
    commit_sha: Optional[str] = None
    old_commit_sha: Optional[str] = None
    delivery_id: Optional[str] = None
    test_cmd: Optional[str] = None

    @field_validator("repo_slug")
    @classmethod
    def _validate_repo_slug(cls, value: str) -> str:
        return validate_repo_slug(value)

    @field_validator("old_spec_source", "new_spec_source")
    @classmethod
    def _validate_spec_url(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Spec source must be a non-empty https:// URL")
        normalized, _, _ = validate_https_url_syntax(value.strip())
        return normalized

    @field_validator("base_branch", "commit_sha", "old_commit_sha")
    @classmethod
    def _validate_optional_git_ref(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Git ref field cannot be blank when provided")
        if cleaned.startswith("-") or ".." in cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
            raise ValueError("Invalid git ref value")
        return cleaned

    @field_validator("delivery_id")
    @classmethod
    def _validate_optional_delivery_id(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not value.strip():
            raise ValueError("delivery_id cannot be blank when provided")
        return value.strip() if value is not None else None

    @field_validator("test_cmd")
    @classmethod
    def _validate_optional_test_cmd(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return validate_verification_command(value)


class JobListResponse(BaseModel):
    """Response envelope for listing migration jobs."""

    jobs: list[MigrationJob] = Field(default_factory=list)
    count: int
    next_cursor: Optional[str] = None


class JobDetailResponse(BaseModel):
    """Detailed migration job view including append-only events and PR metadata."""

    job: MigrationJob
    events: list[JobEvent] = Field(default_factory=list)
    pull_request: Optional[PullRequestRecord] = None


def _resolve_allowed_repos(request: Request) -> Optional[set[str]]:
    configured = getattr(request.app.state, "allowed_repos", None)
    if configured is not None:
        return {str(r).strip().lower() for r in configured if str(r).strip()}

    raw = os.environ.get("PATCHPR_ALLOWED_REPOS", "").strip()
    if not raw:
        return None
    items = {part.strip().lower() for part in raw.split(",") if part.strip()}
    return items or None


def _sanitize_job(job: MigrationJob) -> MigrationJob:
    delivery_id = job.delivery_id
    if delivery_id and delivery_id.startswith("api:"):
        delivery_id = delivery_id.split(":", 2)[2]  # the caller's own key, without its namespace
    return job.model_copy(
        update={
            "delivery_id": delivery_id,
            "old_spec_source": sanitize_text(job.old_spec_source) or "",
            "new_spec_source": sanitize_text(job.new_spec_source) or "",
            "test_cmd": sanitize_text(job.test_cmd),
            "migration_branch": sanitize_text(job.migration_branch),
            "error_message": sanitize_text(job.error_message),
        }
    )


def _sanitize_event(event: JobEvent) -> JobEvent:
    return event.model_copy(update={"details": sanitize_details(event.details)})


# Worker lease/claim bookkeeping (fencing token, worker identity, lease deadline). Tenants never
# see it; the platform admin keeps the full record for operations and debugging.
TENANT_HIDDEN_JOB_FIELDS = frozenset({"claim_token", "claimed_by", "lease_expires_at"})
# Keys a worker writes into event details (job_claimed: worker_id, claim_token and, on crash
# recovery, previous_claimed_by).
TENANT_HIDDEN_EVENT_DETAIL_KEYS = frozenset({"claim_token", "worker_id", "previous_claimed_by"})


def _tenant_job_payload(job: MigrationJob) -> dict[str, Any]:
    """JSON for a tenant caller: the sanitized job without worker-internal claim fields."""
    return job.model_dump(mode="json", exclude=set(TENANT_HIDDEN_JOB_FIELDS))


def _tenant_event_payload(event: JobEvent) -> dict[str, Any]:
    payload = event.model_dump(mode="json")
    payload["details"] = {
        key: value
        for key, value in (payload.get("details") or {}).items()
        if key not in TENANT_HIDDEN_EVENT_DETAIL_KEYS
    }
    return payload


def _job_response(job: MigrationJob, auth: AuthContext, status_code: int) -> Any:
    """Admin callers get the full MigrationJob; tenant callers get it without claim fields."""
    if auth.is_admin:
        return job
    return JSONResponse(content=_tenant_job_payload(job), status_code=status_code)


def _sanitize_pr(pr: Optional[PullRequestRecord]) -> Optional[PullRequestRecord]:
    if pr is None:
        return None
    return pr.model_copy(
        update={
            "branch_name": sanitize_text(pr.branch_name) or "",
            "github_pr_url": sanitize_text(pr.github_pr_url) or "",
        }
    )


@router.get("", response_model=JobListResponse)
def list_jobs(
    request: Request,
    status_filter: Optional[JobStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=100),
    cursor: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_rate_limit),
) -> JobListResponse | JSONResponse:
    """Lists migration jobs with keyset cursor pagination, scoped to tenant when applicable."""
    manager = resolve_job_manager(request)
    try:
        raw_jobs, next_cursor = manager.list_jobs_page(
            status=status_filter,
            limit=limit,
            cursor=cursor,
            tenant_id=auth.tenant_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sanitize_text(str(exc)) or "Invalid pagination cursor",
        ) from exc
    jobs = [_sanitize_job(j) for j in raw_jobs]
    if not auth.is_admin:
        return JSONResponse(
            content={
                "jobs": [_tenant_job_payload(j) for j in jobs],
                "count": len(jobs),
                "next_cursor": next_cursor,
            }
        )
    return JobListResponse(jobs=jobs, count=len(jobs), next_cursor=next_cursor)


@router.get("/{job_id}", response_model=JobDetailResponse)
def get_job_detail(
    request: Request,
    job_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> JobDetailResponse | JSONResponse:
    """Returns a migration job, its append-only events, and any pull request record."""
    manager = resolve_job_manager(request)
    job = manager.get_job(job_id)
    if job is None or (auth.tenant_id is not None and job.tenant_id != auth.tenant_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Migration job '{job_id}' not found",
        )
    events = [_sanitize_event(e) for e in manager.get_job_events(job_id)]
    pr = _sanitize_pr(manager.get_pull_request(job_id))
    if not auth.is_admin:
        return JSONResponse(
            content={
                "job": _tenant_job_payload(_sanitize_job(job)),
                "events": [_tenant_event_payload(e) for e in events],
                "pull_request": pr.model_dump(mode="json") if pr is not None else None,
            }
        )
    return JobDetailResponse(job=_sanitize_job(job), events=events, pull_request=pr)


@router.post("", response_model=MigrationJob, status_code=status.HTTP_202_ACCEPTED)
def create_job(
    request: Request,
    body: CreateJobRequest,
    response: Response,
    auth: AuthContext = Depends(require_rate_limit),
) -> MigrationJob | JSONResponse:
    """Explicitly enqueues a migration job without executing it in the HTTP request."""
    if body.test_cmd is not None and command_contains_secret(body.test_cmd):
        # Checked here, not in a field validator, so the 422 never echoes the value back (F-3).
        raise HTTPException(status_code=422, detail=TEST_CMD_CREDENTIAL_MSG)
    manager = resolve_job_manager(request)
    tenant_id: Optional[str] = None
    installation_id: Optional[str] = None

    if auth.tenant_id is not None:
        tenant = manager.repository.get_tenant(auth.tenant_id)
        if tenant is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Tenant '{auth.tenant_id}' not found",
            )
        installation_id = require_tenant_installation(tenant)
        registered_repo = manager.repository.find_tenant_repository(
            tenant["id"],
            body.repo_slug,
            include_target_repo=True,
        )
        # A client repository subscribed to one of the tenant's API sources, once verified, is
        # authorized exactly like a verified tenant_repositories entry.
        if registered_repo is None and not manager.repository.is_verified_api_source_target(
            tenant["id"], body.repo_slug
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Repository '{body.repo_slug}' is not registered for tenant",
            )
        used_24h = manager.repository.count_tenant_jobs_last_24h(tenant["id"])
        if used_24h >= int(tenant["daily_job_limit"]):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Tenant daily job limit exceeded",
            )
        tenant_id = str(tenant["id"])
    else:
        allowed_repos = _resolve_allowed_repos(request)
        if allowed_repos is not None and body.repo_slug.lower() not in allowed_repos:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Repository '{body.repo_slug}' is not authorized",
            )

    # Client idempotency keys are only unique per caller. Namespace them so one tenant (or the
    # platform key) can neither read another caller's job by guessing its key nor pre-claim it,
    # and so they never collide with GitHub webhook delivery GUIDs, stored unprefixed.
    scoped_delivery_id = (
        _scoped_api_delivery_id(tenant_id, body.delivery_id) if body.delivery_id is not None else None
    )

    try:
        job, is_duplicate = manager.enqueue_job(
            repo_slug=body.repo_slug,
            old_spec_source=body.old_spec_source,
            new_spec_source=body.new_spec_source,
            base_branch=body.base_branch,
            commit_sha=body.commit_sha,
            old_commit_sha=body.old_commit_sha,
            delivery_id=scoped_delivery_id,
            event_type="manual",
            payload_summary={"source": "api", "repo_slug": body.repo_slug},
            outcome="accepted",
            record_delivery=body.delivery_id is not None,
            test_cmd=body.test_cmd,
            tenant_id=tenant_id,
            installation_id=installation_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sanitize_text(str(exc)) or "Invalid job payload",
        ) from exc

    if is_duplicate and job.tenant_id != tenant_id:  # defence in depth; unreachable when scoped
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="delivery_id already in use")
    if is_duplicate:
        response.status_code = status.HTTP_200_OK
    return _job_response(
        _sanitize_job(job),
        auth,
        status.HTTP_200_OK if is_duplicate else status.HTTP_202_ACCEPTED,
    )


def _scoped_api_delivery_id(tenant_id: str | None, delivery_id: str) -> str:
    return f"api:{tenant_id or '_platform'}:{delivery_id}"


@router.post("/{job_id}/retry", response_model=MigrationJob, status_code=status.HTTP_202_ACCEPTED)
def retry_job(
    request: Request,
    job_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> MigrationJob | JSONResponse:
    """Requeues a failed, needs_review, no_impact or cancelled job for worker execution."""
    manager = resolve_job_manager(request)
    if auth.tenant_id is not None:
        existing = manager.get_job(job_id)
        if existing is None or existing.tenant_id != auth.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Migration job '{job_id}' not found",
            )
    try:
        job = manager.requeue_job(job_id, max_attempts=resolve_max_job_attempts())
    except JobNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=sanitize_text(str(exc)) or f"Migration job '{job_id}' not found",
        ) from exc
    except InvalidJobTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=sanitize_text(str(exc)) or "Job cannot be retried in its current state",
        ) from exc
    return _job_response(_sanitize_job(job), auth, status.HTTP_202_ACCEPTED)


CANCEL_CONFLICT_MSG = "Only pending or queued jobs can be cancelled."


@router.post("/{job_id}/cancel", response_model=MigrationJob)
def cancel_job(
    request: Request,
    job_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> MigrationJob | JSONResponse:
    """Cancels a pending or queued job before any worker claims it (409 in any other state)."""
    manager = resolve_job_manager(request)
    existing = manager.get_job(job_id)
    if existing is None or (auth.tenant_id is not None and existing.tenant_id != auth.tenant_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Migration job '{job_id}' not found",
        )
    try:
        job = manager.cancel_job(job_id)
    except JobNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Migration job '{job_id}' not found",
        ) from exc
    except InvalidJobTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=CANCEL_CONFLICT_MSG) from exc
    return _job_response(_sanitize_job(job), auth, status.HTTP_200_OK)


@router.delete("/{job_id}")
def delete_job(
    request: Request,
    job_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Purges a migration job, its events, PR record, and orphaned spec snapshots."""
    manager = resolve_job_manager(request)
    existing = manager.get_job(job_id)
    if existing is None or (auth.tenant_id is not None and existing.tenant_id != auth.tenant_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Migration job '{job_id}' not found",
        )
    manager.delete_job(job_id)
    return {"deleted": True, "job_id": job_id}
