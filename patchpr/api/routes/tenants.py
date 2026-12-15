"""Multi-tenant onboarding, repository registration, and write-only BYOK key routes."""

from datetime import datetime, timezone
import hashlib
from pathlib import PurePosixPath
import secrets
from collections.abc import Callable
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from patchpr.api.routes import resolve_job_manager
from patchpr.api.security.auth import AuthContext, require_tenant_access
from patchpr.api.security.rate_limit import require_rate_limit
from patchpr.models import ALLOWED_TENANT_MODELS, validate_repo_slug, validate_verification_command
from patchpr.redaction import command_contains_secret
from patchpr.security.vault import KeyVault
from patchpr.storage.repositories import TenantConflictError, sanitize_text

router = APIRouter(prefix="/tenants", tags=["tenants"])


# Live key checks: one cheap authenticated GET per provider; only HTTP 200 counts as valid.
_KEY_CHECKS: dict[str, tuple[str, Callable[[str], dict[str, str]]]] = {
    "groq": ("https://api.groq.com/openai/v1/models", lambda key: {"Authorization": f"Bearer {key}"}),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/models", lambda key: {"x-goog-api-key": key}),
    "openai": ("https://api.openai.com/v1/models", lambda key: {"Authorization": f"Bearer {key}"}),
    "anthropic": (
        "https://api.anthropic.com/v1/models",
        lambda key: {"x-api-key": key, "anthropic-version": "2023-06-01"},
    ),
    "openrouter": ("https://openrouter.ai/api/v1/auth/key", lambda key: {"Authorization": f"Bearer {key}"}),
}

TenantProvider = Literal["groq", "gemini", "openai", "anthropic", "openrouter"]


def validate_provider_key(provider: str, api_key: str) -> bool:
    """Performs a lightweight IPv4 HTTPS verification check for a tenant BYOK provider key."""
    norm_provider = (provider or "").strip().lower()
    cleaned_key = (api_key or "").strip()
    if not cleaned_key:
        return False

    try:
        with httpx.Client(
            timeout=10.0,
            transport=httpx.HTTPTransport(local_address="0.0.0.0"),
            follow_redirects=False,
        ) as client:
            check = _KEY_CHECKS.get(norm_provider)
            if check is not None:
                url, headers = check
                return client.get(url, headers=headers(cleaned_key)).status_code == 200
    except httpx.HTTPError:
        return False
    return False


class CreateTenantRequest(BaseModel):
    """Admin request payload to create a multi-tenant workspace and issue a tenant API key."""

    name: str
    slug: Optional[str] = None
    # Required: tenant jobs only ever run with this installation's scoped token.
    github_installation_id: str
    daily_job_limit: int = Field(default=50, ge=1, le=100_000)
    max_tokens_per_job: int = Field(default=32000, ge=1, le=10_000_000)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must be non-empty")
        return cleaned

    @field_validator("github_installation_id", mode="before")
    @classmethod
    def _validate_installation_id(cls, value: Any) -> str:
        cleaned = str(value).strip() if value is not None else ""
        if not cleaned.isdigit() or not cleaned.isascii():
            raise ValueError("github_installation_id must be a numeric GitHub App installation id")
        return cleaned

    @field_validator("slug")
    @classmethod
    def _validate_optional_str(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class TenantResponse(BaseModel):
    """Tenant metadata safe to show to the tenant itself (no API key or key hash)."""

    id: str
    name: str
    slug: Optional[str] = None
    github_installation_id: Optional[str] = None
    daily_job_limit: int
    max_tokens_per_job: int
    created_at: Any


class CreateTenantResponse(TenantResponse):
    """Response returned once upon tenant creation, including the raw tenant API key."""

    api_key: str


class SaveProviderKeyRequest(BaseModel):
    """Write-only payload for sealing and storing a tenant BYOK provider key."""

    api_key: str
    model: Optional[str] = None

    @field_validator("api_key")
    @classmethod
    def _validate_api_key(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("api_key must be non-empty")
        return cleaned

    @field_validator("model")
    @classmethod
    def _validate_model_str(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class ProviderKeyMetadataResponse(BaseModel):
    """Write-only provider key metadata (never exposes raw key, DEK, or ciphertext)."""

    provider: str
    last4: str
    status: str
    model: Optional[str] = None
    kek_version: str
    created_at: Any
    last_verified_at: Any = None


TEST_CMD_CREDENTIAL_MSG = (
    "test_cmd must not contain credentials (tokens, passwords, keys, Authorization headers or URL "
    "passwords). It runs in a sandbox with no network and no secrets, so it never needs one; it is "
    "stored and shown in the pull request description."
)


def _clean_spec_path(value: str) -> str:
    cleaned = value.strip().lstrip("/")
    if not cleaned or ".." in PurePosixPath(cleaned).parts:
        raise ValueError("Invalid spec_path")
    return cleaned


def _clean_base_branch(value: str) -> str:
    cleaned = value.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or ".." in cleaned
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
    ):
        raise ValueError("Invalid base_branch")
    return cleaned


def _clean_optional_test_cmd(value: str | None) -> str | None:
    """Blank means "no saved command" (auto-detect); anything else must pass the runner allowlist."""
    if value is None or not value.strip():
        return None
    return validate_verification_command(value)


def _reject_test_cmd_credentials(test_cmd: str | None) -> None:
    # Checked in the handler, not a validator, so the 422 never echoes the credential as `input`.
    if test_cmd is not None and command_contains_secret(test_cmd):
        raise HTTPException(status_code=422, detail=TEST_CMD_CREDENTIAL_MSG)


class CreateTenantRepositoryRequest(BaseModel):
    """Request payload for registering a monitored repository for a tenant."""

    full_name: str
    target_repo: Optional[str] = None
    spec_path: str = "openapi.json"
    base_branch: str = "main"
    # Verification command for jobs created from this repository's webhooks; None auto-detects.
    test_cmd: str | None = None

    @field_validator("full_name")
    @classmethod
    def _validate_full_name(cls, value: str) -> str:
        return validate_repo_slug(value.strip())

    @field_validator("target_repo")
    @classmethod
    def _validate_target_repo(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return validate_repo_slug(value.strip())

    @field_validator("spec_path")
    @classmethod
    def _validate_spec_path(cls, value: str) -> str:
        return _clean_spec_path(value)

    @field_validator("base_branch")
    @classmethod
    def _validate_base_branch(cls, value: str) -> str:
        return _clean_base_branch(value)

    @field_validator("test_cmd")
    @classmethod
    def _validate_test_cmd(cls, value: str | None) -> str | None:
        return _clean_optional_test_cmd(value)


class UpdateTenantRepositoryRequest(BaseModel):
    """Changes to a registered repository's settings. Omitted fields keep their value.

    full_name and target_repo cannot change here (unknown fields are rejected): ownership
    verification vouches for exactly those, so a different repository needs a new registration.
    """

    model_config = ConfigDict(extra="forbid")

    test_cmd: str | None = None
    spec_path: str | None = None
    base_branch: str | None = None

    @field_validator("test_cmd")
    @classmethod
    def _validate_test_cmd(cls, value: str | None) -> str | None:
        return _clean_optional_test_cmd(value)

    @field_validator("spec_path")
    @classmethod
    def _validate_spec_path(cls, value: str | None) -> str:
        if value is None:
            raise ValueError("spec_path cannot be null")
        return _clean_spec_path(value)

    @field_validator("base_branch")
    @classmethod
    def _validate_base_branch(cls, value: str | None) -> str:
        if value is None:
            raise ValueError("base_branch cannot be null")
        return _clean_base_branch(value)


def _require_tenant_exists(request: Request, tenant_id: str) -> dict[str, Any]:
    repo = resolve_job_manager(request).repository
    tenant = repo.get_tenant(tenant_id)
    if tenant is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Tenant '{tenant_id}' not found",
        )
    return tenant


TENANT_INSTALLATION_REQUIRED = "tenant_github_installation_required"


def require_tenant_installation(tenant: dict[str, Any]) -> str:
    """Returns the tenant's GitHub App installation id, or raises 409 if it has none."""
    installation_id = str(tenant.get("github_installation_id") or "").strip()
    if not installation_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=TENANT_INSTALLATION_REQUIRED,
        )
    return installation_id


def _require_admin(auth: AuthContext = Depends(require_rate_limit)) -> AuthContext:
    """Dependency, so non-admins get 403 before the request body is validated."""
    if not auth.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required to create tenants",
        )
    return auth


@router.post("", response_model=CreateTenantResponse, status_code=status.HTTP_201_CREATED)
def create_tenant(
    request: Request,
    body: CreateTenantRequest,
    auth: AuthContext = Depends(_require_admin),
) -> CreateTenantResponse:
    """Creates a tenant workspace and returns a one-time ppr_tnt_ API key (admin only)."""

    raw_api_key = f"ppr_tnt_{secrets.token_hex(16)}"
    api_key_hash = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()
    repo = resolve_job_manager(request).repository
    try:
        tenant = repo.create_tenant(
            name=body.name,
            slug=body.slug,
            github_installation_id=body.github_installation_id,
            api_key_hash=api_key_hash,
            daily_job_limit=body.daily_job_limit,
            max_tokens_per_job=body.max_tokens_per_job,
        )
    except TenantConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=sanitize_text(str(exc)) or "Tenant conflict",
        ) from exc

    return CreateTenantResponse(
        id=str(tenant["id"]),
        name=str(tenant["name"]),
        slug=tenant.get("slug"),
        github_installation_id=tenant.get("github_installation_id"),
        daily_job_limit=int(tenant["daily_job_limit"]),
        max_tokens_per_job=int(tenant["max_tokens_per_job"]),
        created_at=tenant["created_at"],
        api_key=raw_api_key,
    )


TENANT_KEY_REQUIRED = "tenant_api_key_required"


@router.get("/me", response_model=TenantResponse)
def get_current_tenant(
    request: Request,
    auth: AuthContext = Depends(require_rate_limit),
) -> TenantResponse:
    """Returns the calling tenant's own metadata (tenant `ppr_tnt_` key only).

    The admin key has no tenant of its own, so it gets 403, with or without X-Tenant-Id.
    """
    if auth.is_admin or auth.tenant_id is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=TENANT_KEY_REQUIRED)
    tenant = resolve_job_manager(request).repository.get_tenant(auth.tenant_id)
    if tenant is None:  # deleted between authentication and this lookup
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return TenantResponse(
        id=str(tenant["id"]),
        name=str(tenant["name"]),
        slug=tenant.get("slug"),
        github_installation_id=tenant.get("github_installation_id"),
        daily_job_limit=int(tenant["daily_job_limit"]),
        max_tokens_per_job=int(tenant["max_tokens_per_job"]),
        created_at=tenant["created_at"],
    )


@router.put("/{tenant_id}/keys/{provider}", response_model=ProviderKeyMetadataResponse)
def upsert_tenant_provider_key(
    request: Request,
    tenant_id: str,
    provider: TenantProvider,
    body: SaveProviderKeyRequest,
    auth: AuthContext = Depends(require_rate_limit),
) -> ProviderKeyMetadataResponse:
    """Validates, seals, and stores a tenant BYOK provider key, returning write-only metadata."""
    require_tenant_access(tenant_id, auth)
    _require_tenant_exists(request, tenant_id)

    if body.model is not None and body.model not in ALLOWED_TENANT_MODELS[provider]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Model '{body.model}' is not allowed for provider '{provider}'",
        )

    validator = getattr(request.app.state, "key_validator", None) or validate_provider_key
    try:
        is_valid = bool(validator(provider, body.api_key))
    except Exception:
        is_valid = False
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="provider_key_invalid",
        )

    vault = getattr(request.app.state, "key_vault", None) or KeyVault()
    repo = resolve_job_manager(request).repository
    saved = repo.save_tenant_provider_key(
        tenant_id=tenant_id,
        provider=provider,
        plaintext_key=body.api_key,
        vault=vault,
        model=body.model,
        status="active",
        last_verified_at=datetime.now(timezone.utc),
    )
    return ProviderKeyMetadataResponse(
        provider=str(saved["provider"]),
        last4=str(saved["last4"]),
        status=str(saved["status"]),
        model=saved.get("model"),
        kek_version=str(saved["kek_version"]),
        created_at=saved["created_at"],
        last_verified_at=saved.get("last_verified_at"),
    )


@router.get("/{tenant_id}/keys", response_model=list[ProviderKeyMetadataResponse])
def list_tenant_keys(
    request: Request,
    tenant_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> list[ProviderKeyMetadataResponse]:
    """Lists write-only metadata for all BYOK provider keys belonging to tenant_id."""
    require_tenant_access(tenant_id, auth)
    _require_tenant_exists(request, tenant_id)
    repo = resolve_job_manager(request).repository
    return [
        ProviderKeyMetadataResponse(**row)
        for row in repo.list_tenant_provider_keys(tenant_id)
    ]


@router.delete("/{tenant_id}/keys/{provider}")
def delete_tenant_key(
    request: Request,
    tenant_id: str,
    provider: TenantProvider,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Deletes a tenant's stored BYOK provider key."""
    require_tenant_access(tenant_id, auth)
    _require_tenant_exists(request, tenant_id)
    repo = resolve_job_manager(request).repository
    deleted = repo.delete_tenant_provider_key(tenant_id, provider)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No '{provider}' key found for tenant '{tenant_id}'",
        )
    return {"deleted": True, "provider": provider}


@router.post("/{tenant_id}/repositories", status_code=status.HTTP_202_ACCEPTED)
def register_tenant_repository(
    request: Request,
    tenant_id: str,
    body: CreateTenantRepositoryRequest,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Registers a monitored repository scoped strictly to tenant_id, as 'pending'.

    The API holds no GitHub App key and does not contact GitHub. The worker verifies that the
    tenant's own installation can access full_name and target_repo and marks the registration
    'verified' or 'rejected' (see GET .../repositories). Jobs and webhooks are accepted only for
    verified repositories.
    """
    require_tenant_access(tenant_id, auth)
    tenant = _require_tenant_exists(request, tenant_id)
    require_tenant_installation(tenant)
    _reject_test_cmd_credentials(body.test_cmd)
    repo = resolve_job_manager(request).repository
    try:
        return repo.create_tenant_repository(
            tenant_id=tenant_id,
            full_name=body.full_name,
            target_repo=body.target_repo,
            spec_path=body.spec_path,
            base_branch=body.base_branch,
            test_cmd=body.test_cmd,
        )
    except TenantConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=sanitize_text(str(exc)) or "Repository already registered",
        ) from exc


@router.get("/{tenant_id}/repositories")
def list_tenant_repositories(
    request: Request,
    tenant_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> list[dict[str, Any]]:
    """Lists monitored repositories registered for tenant_id."""
    require_tenant_access(tenant_id, auth)
    _require_tenant_exists(request, tenant_id)
    repo = resolve_job_manager(request).repository
    return repo.list_tenant_repositories(tenant_id)


@router.patch("/{tenant_id}/repositories/{repo_id}")
def update_tenant_repository(
    request: Request,
    tenant_id: str,
    repo_id: str,
    body: UpdateTenantRepositoryRequest,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Updates test_cmd, spec_path or base_branch of a repository registered for tenant_id.

    Send test_cmd as null or "" to clear it (jobs then auto-detect the verification command).
    Verification status is unchanged: none of these fields affect which repository is accessed.
    """
    require_tenant_access(tenant_id, auth)
    _require_tenant_exists(request, tenant_id)
    _reject_test_cmd_credentials(body.test_cmd)
    changes = {field: getattr(body, field) for field in body.model_fields_set}
    repo = resolve_job_manager(request).repository
    updated = repo.update_tenant_repository(tenant_id, repo_id, changes)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Repository '{repo_id}' not found for tenant '{tenant_id}'",
        )
    return updated


@router.delete("/{tenant_id}/repositories/{repo_id}")
def delete_tenant_repository(
    request: Request,
    tenant_id: str,
    repo_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Removes a monitored repository registration for tenant_id."""
    require_tenant_access(tenant_id, auth)
    _require_tenant_exists(request, tenant_id)
    repo = resolve_job_manager(request).repository
    deleted = repo.delete_tenant_repository(tenant_id, repo_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Repository '{repo_id}' not found for tenant '{tenant_id}'",
        )
    return {"deleted": True, "id": repo_id}


@router.delete("/{tenant_id}")
def delete_tenant(
    request: Request,
    tenant_id: str,
    auth: AuthContext = Depends(require_rate_limit),
) -> dict[str, Any]:
    """Purges a tenant and cascades deletion of all keys, repositories, jobs, events, and PRs."""
    require_tenant_access(tenant_id, auth)
    repo = resolve_job_manager(request).repository
    deleted = repo.delete_tenant(tenant_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Tenant '{tenant_id}' not found",
        )
    return {"deleted": True, "tenant_id": tenant_id}
