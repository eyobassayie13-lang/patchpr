"""Tenant-scoped API sources and their client-repository subscriptions (many-to-many).

An API source is where an OpenAPI spec lives: a file in a GitHub repository (push webhooks) or a
hosted HTTPS URL (polled by the worker). Client repositories subscribe to sources; one source can
feed many clients and one client can follow many sources. Like tenant_repositories, every GitHub
repository here starts 'pending' and only receives jobs once the worker has verified that the
tenant's own GitHub App installation can access it. The API never contacts GitHub or the URL.
"""

from pathlib import PurePosixPath
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from patchpr.api.routes import resolve_job_manager
from patchpr.api.routes.tenants import (
    _clean_base_branch,
    _clean_optional_test_cmd,
    _clean_spec_path,
    _reject_test_cmd_credentials,
    _require_tenant_exists,
    require_tenant_installation,
)
from patchpr.api.security.auth import AuthContext, require_tenant_access
from patchpr.api.security.rate_limit import require_rate_limit
from patchpr.models import validate_https_url_syntax, validate_repo_slug
from patchpr.storage.repositories import (
    API_SOURCE_GITHUB_REPO,
    API_SOURCE_HOSTED_URL,
    REPO_VERIFICATION_PENDING,
    REPO_VERIFICATION_VERIFIED,
    TenantConflictError,
    sanitize_text,
)

router = APIRouter(prefix="/tenants", tags=["api-sources"])

MIN_POLL_INTERVAL_MINUTES = 15
MAX_POLL_INTERVAL_MINUTES = 1440
DEFAULT_POLL_INTERVAL_MINUTES = 60
MAX_SPEC_URL_LENGTH = 2048
MAX_INITIAL_TARGETS = 20


class TargetRequest(BaseModel):
    """A client repository subscribing to an API source."""

    model_config = ConfigDict(extra="forbid")

    target_repo: str
    base_branch: str = "main"
    # Verification command for this client's jobs; None auto-detects.
    test_cmd: str | None = None

    @field_validator("target_repo")
    @classmethod
    def _validate_target_repo(cls, value: str) -> str:
        return validate_repo_slug(value.strip())

    @field_validator("base_branch")
    @classmethod
    def _validate_base_branch(cls, value: str) -> str:
        return _clean_base_branch(value)

    @field_validator("test_cmd")
    @classmethod
    def _validate_test_cmd(cls, value: str | None) -> str | None:
        return _clean_optional_test_cmd(value)


class CreateApiSourceRequest(BaseModel):
    """A github_repo source (repo_full_name + spec_path) or a hosted_url source (spec_url)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    source_type: Literal["github_repo", "hosted_url"]
    repo_full_name: str | None = None
    spec_path: str | None = None
    base_branch: str | None = None
    spec_url: str | None = None
    poll_interval_minutes: int | None = None
    targets: list[TargetRequest] = Field(default_factory=list, max_length=MAX_INITIAL_TARGETS)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must be non-empty")
        return cleaned

    @field_validator("repo_full_name")
    @classmethod
    def _validate_repo(cls, value: str | None) -> str | None:
        return None if value is None else validate_repo_slug(value.strip())

    @field_validator("spec_path")
    @classmethod
    def _validate_spec_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        # Normalized ("./a//b.json" -> "a/b.json") so it matches pushed file paths and duplicates.
        normalized = str(PurePosixPath(_clean_spec_path(value)))
        if normalized in ("", "."):
            raise ValueError("Invalid spec_path")
        return normalized

    @field_validator("base_branch")
    @classmethod
    def _validate_base_branch(cls, value: str | None) -> str | None:
        return None if value is None else _clean_base_branch(value)


class UpdateTargetRequest(BaseModel):
    """Only test_cmd and base_branch can change; target_repo and verification are fixed (422)."""

    model_config = ConfigDict(extra="forbid")

    test_cmd: str | None = None
    base_branch: str | None = None

    @field_validator("test_cmd")
    @classmethod
    def _validate_test_cmd(cls, value: str | None) -> str | None:
        return _clean_optional_test_cmd(value)

    @field_validator("base_branch")
    @classmethod
    def _validate_base_branch(cls, value: str | None) -> str:
        if value is None:
            raise ValueError("base_branch cannot be null")
        return _clean_base_branch(value)


def _check_spec_url(value: str) -> str:
    """Strict HTTPS syntax (no credentials, no literal internal IPs). DNS is checked by the worker
    on every fetch, with the resolved IP pinned, so a later DNS change cannot reach internal hosts.
    The URL is checked in the handler so a 422 never echoes it back."""
    cleaned = value.strip()
    if len(cleaned) > MAX_SPEC_URL_LENGTH:
        raise HTTPException(status_code=422, detail="spec_url is too long")
    try:
        normalized, _, _ = validate_https_url_syntax(cleaned)
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail=f"Invalid spec_url: {sanitize_text(str(exc)) or 'not allowed'}"
        ) from exc
    return normalized


def _clamp_poll_interval(value: int | None) -> int:
    if value is None:
        return DEFAULT_POLL_INTERVAL_MINUTES
    return max(MIN_POLL_INTERVAL_MINUTES, min(MAX_POLL_INTERVAL_MINUTES, int(value)))


def _not_found(what: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"{what} not found")


def _conflict(exc: TenantConflictError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=sanitize_text(str(exc)) or "Conflict")


def _tenant(request: Request, tenant_id: str, auth: AuthContext) -> dict[str, Any]:
    require_tenant_access(tenant_id, auth)
    return _require_tenant_exists(request, tenant_id)


@router.get("/{tenant_id}/api-sources")
def list_api_sources(
    request: Request, tenant_id: str, auth: AuthContext = Depends(require_rate_limit)
) -> list[dict[str, Any]]:
    """All API sources of the tenant, each with its subscribed `targets` embedded."""
    _tenant(request, tenant_id, auth)
    return resolve_job_manager(request).repository.list_api_sources(tenant_id)


@router.post("/{tenant_id}/api-sources")
def create_api_source(
    request: Request,
    tenant_id: str,
    body: CreateApiSourceRequest,
    auth: AuthContext = Depends(require_rate_limit),
) -> JSONResponse:
    """Creates an API source, optionally with initial targets.

    github_repo: needs the tenant's GitHub App installation; starts 'pending' (202) until the
    worker verifies access. hosted_url: HTTPS only, polled every poll_interval_minutes (clamped to
    15..1440, default 60); starts 'verified' (201) since no GitHub access is involved.
    """
    tenant = _tenant(request, tenant_id, auth)
    for target in body.targets:
        _reject_test_cmd_credentials(target.test_cmd)
    if body.source_type == API_SOURCE_GITHUB_REPO:
        if body.spec_url is not None or body.poll_interval_minutes is not None:
            raise HTTPException(status_code=422, detail="spec_url and poll_interval_minutes apply to hosted_url sources only")
        if not body.repo_full_name:
            raise HTTPException(status_code=422, detail="repo_full_name is required for github_repo sources")
        require_tenant_installation(tenant)
        fields: dict[str, Any] = {
            "repo_full_name": body.repo_full_name,
            "spec_path": body.spec_path or "openapi.json",
            "base_branch": body.base_branch,
            "verification_status": REPO_VERIFICATION_PENDING,
        }
        status_code = status.HTTP_202_ACCEPTED
    else:
        if body.repo_full_name is not None or body.spec_path is not None or body.base_branch is not None:
            raise HTTPException(
                status_code=422, detail="repo_full_name, spec_path and base_branch apply to github_repo sources only"
            )
        if not body.spec_url:
            raise HTTPException(status_code=422, detail="spec_url is required for hosted_url sources")
        fields = {
            "spec_url": _check_spec_url(body.spec_url),
            "poll_interval_minutes": _clamp_poll_interval(body.poll_interval_minutes),
            "verification_status": REPO_VERIFICATION_VERIFIED,
        }
        status_code = status.HTTP_201_CREATED
    if body.targets:
        require_tenant_installation(tenant)
    repo = resolve_job_manager(request).repository
    try:
        source = repo.create_api_source(tenant_id, name=body.name, source_type=body.source_type, **fields)
    except TenantConflictError as exc:
        raise _conflict(exc) from exc
    for target in body.targets:
        try:
            repo.create_api_source_target(
                tenant_id, source["id"], target_repo=target.target_repo,
                base_branch=target.base_branch, test_cmd=target.test_cmd,
            )
        except TenantConflictError:
            continue  # the same client listed twice: subscribe once
    created = repo.get_api_source(tenant_id, source["id"])
    return JSONResponse(status_code=status_code, content=jsonable_encoder(created))


@router.delete("/{tenant_id}/api-sources/{source_id}")
def delete_api_source(
    request: Request, tenant_id: str, source_id: str, auth: AuthContext = Depends(require_rate_limit)
) -> dict[str, Any]:
    """Deletes the source and all of its subscriptions."""
    _tenant(request, tenant_id, auth)
    if not resolve_job_manager(request).repository.delete_api_source(tenant_id, source_id):
        raise _not_found(f"API source '{source_id}'")
    return {"deleted": True, "id": source_id}


@router.post("/{tenant_id}/api-sources/{source_id}/poll", status_code=status.HTTP_202_ACCEPTED)
def request_poll(
    request: Request, tenant_id: str, source_id: str, auth: AuthContext = Depends(require_rate_limit)
) -> dict[str, Any]:
    """Asks the worker to poll a hosted_url source on its next cycle."""
    _tenant(request, tenant_id, auth)
    repo = resolve_job_manager(request).repository
    source = repo.get_api_source(tenant_id, source_id)
    if source is None:
        raise _not_found(f"API source '{source_id}'")
    if source["source_type"] != API_SOURCE_HOSTED_URL:
        raise HTTPException(status_code=400, detail="Only hosted_url sources can be polled")
    updated = repo.request_api_source_poll(tenant_id, source_id)
    if updated is None:  # deleted concurrently
        raise _not_found(f"API source '{source_id}'")
    return {"status": "poll_requested", "id": source_id, "poll_requested_at": updated["poll_requested_at"]}


@router.post("/{tenant_id}/api-sources/{source_id}/targets", status_code=status.HTTP_202_ACCEPTED)
def add_target(
    request: Request,
    tenant_id: str,
    source_id: str,
    body: TargetRequest,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Subscribes a client repository; 'pending' until the worker verifies the installation can access it."""
    tenant = _tenant(request, tenant_id, auth)
    require_tenant_installation(tenant)
    _reject_test_cmd_credentials(body.test_cmd)
    try:
        target = resolve_job_manager(request).repository.create_api_source_target(
            tenant_id, source_id, target_repo=body.target_repo, base_branch=body.base_branch, test_cmd=body.test_cmd
        )
    except TenantConflictError as exc:
        raise _conflict(exc) from exc
    if target is None:
        raise _not_found(f"API source '{source_id}'")
    return target


@router.patch("/{tenant_id}/api-sources/{source_id}/targets/{target_id}")
def update_target(
    request: Request,
    tenant_id: str,
    source_id: str,
    target_id: str,
    body: UpdateTargetRequest,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Updates test_cmd (null or "" clears it) and/or base_branch. Verification is unchanged."""
    _tenant(request, tenant_id, auth)
    _reject_test_cmd_credentials(body.test_cmd)
    changes = {field: getattr(body, field) for field in body.model_fields_set}
    updated = resolve_job_manager(request).repository.update_api_source_target(tenant_id, source_id, target_id, changes)
    if updated is None:
        raise _not_found(f"Target '{target_id}'")
    return updated


@router.delete("/{tenant_id}/api-sources/{source_id}/targets/{target_id}")
def delete_target(
    request: Request,
    tenant_id: str,
    source_id: str,
    target_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Unsubscribes a client repository from the source."""
    _tenant(request, tenant_id, auth)
    if not resolve_job_manager(request).repository.delete_api_source_target(tenant_id, source_id, target_id):
        raise _not_found(f"Target '{target_id}'")
    return {"deleted": True, "id": target_id}
