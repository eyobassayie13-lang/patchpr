"""Self-serve GitHub sign-in: code exchange, verified installation linking and repo pickers.

Security model:
- The GitHub token never leaves this server: it is sealed in `user_sessions` (KeyVault envelope
  encryption) and the browser-facing BFF only ever holds the opaque `ppr_ses_` session token.
- Installations are trusted only when GitHub lists them for this user's own token
  (`GET /user/installations`); a browser-supplied installation_id is merely a selector.
- A tenant is reused only by the GitHub user who created it through sign-in. Tenants created by
  the admin API (no github_user_id) or by another user are never attached: 409.
- Error bodies are fixed strings; tokens, codes and GitHub responses are never echoed or logged.
"""

import logging
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from patchpr.api.routes import resolve_job_manager
from patchpr.api.routes.tenants import TenantResponse
from patchpr.api.security.auth import UserSession, require_user_session
from patchpr.api.security.rate_limit import (
    enforce_api_rate_limit,
    enforce_oauth_exchange_rate_limit,
)
from patchpr.integrations.github.oauth import (
    GitHubAccessDeniedError,
    GitHubCodeRejectedError,
    GitHubOAuthClient,
    GitHubOAuthConfig,
    GitHubTokenExpiredError,
    GitHubUnavailableError,
)
from patchpr.security.vault import KeyVault

logger = logging.getLogger(__name__)

router = APIRouter(tags=["auth"])

_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,256}$")
_INSTALLATION_ID_RE = re.compile(r"^[0-9]{1,20}$")
_MAX_REDIRECT_URI_LENGTH = 2048

# Limits for tenants provisioned by self-serve sign-in (admins can raise them later).
SELF_SERVE_DAILY_JOB_LIMIT = 5
SELF_SERVE_MAX_TOKENS_PER_JOB = 20000


class ExchangeRequest(BaseModel):
    # Plain strings, validated in the handler: Pydantic's 422 body would echo the input value.
    code: str
    redirect_uri: str
    installation_id: str | None = None


class LinkInstallationRequest(BaseModel):
    installation_id: str


class GitHubUser(BaseModel):
    id: str
    login: str
    avatar_url: str | None = None


class InstallationInfo(BaseModel):
    id: str
    account_login: str
    account_type: str


class ExchangeResponse(BaseModel):
    session_token: str
    expires_at: Any
    github_user: GitHubUser
    tenant: TenantResponse | None = None
    installations: list[InstallationInfo]
    install_url: str


class LinkInstallationResponse(BaseModel):
    tenant: TenantResponse


class InstallationsResponse(BaseModel):
    installations: list[InstallationInfo]
    install_url: str


class RepositoryInfo(BaseModel):
    full_name: str
    default_branch: str
    private: bool


class RepositoriesResponse(BaseModel):
    repositories: list[RepositoryInfo]


def _error(status_code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail=detail)


def _config(request: Request) -> GitHubOAuthConfig:
    config = getattr(request.app.state, "github_oauth_config", None) or GitHubOAuthConfig.from_env()
    if config is None:
        raise _error(status.HTTP_503_SERVICE_UNAVAILABLE, "github_oauth_not_configured")
    return config


def _client(request: Request, config: GitHubOAuthConfig) -> Any:
    injected = getattr(request.app.state, "github_oauth_client", None)
    return injected if injected is not None else GitHubOAuthClient(config)


def _vault(request: Request) -> KeyVault:
    return getattr(request.app.state, "key_vault", None) or KeyVault()


def _tenant_info(tenant: dict[str, Any]) -> TenantResponse:
    return TenantResponse(
        id=str(tenant["id"]),
        name=str(tenant["name"]),
        slug=tenant.get("slug"),
        github_installation_id=tenant.get("github_installation_id"),
        daily_job_limit=int(tenant["daily_job_limit"]),
        max_tokens_per_job=int(tenant["max_tokens_per_job"]),
        created_at=tenant["created_at"],
    )


def _github_failure(exc: Exception) -> HTTPException:
    """Maps GitHub client errors to fixed API errors (never the GitHub body or the token)."""
    if isinstance(exc, GitHubTokenExpiredError):
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="github_token_expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if isinstance(exc, GitHubAccessDeniedError):
        return _error(status.HTTP_403_FORBIDDEN, "installation_not_accessible")
    if isinstance(exc, GitHubCodeRejectedError):
        return _error(status.HTTP_400_BAD_REQUEST, "github_code_invalid")
    logger.warning("GitHub request failed (%s)", type(exc).__name__)
    return _error(status.HTTP_502_BAD_GATEWAY, "github_unavailable")


_GITHUB_ERRORS = (GitHubTokenExpiredError, GitHubAccessDeniedError, GitHubCodeRejectedError, GitHubUnavailableError)


def _session_github_token(request: Request, session: UserSession) -> str:
    try:
        return resolve_job_manager(request).repository.open_user_session_github_token(session.row, _vault(request))
    except Exception as exc:  # wrong/missing master key or a tampered row: same answer
        logger.warning("Could not open a session's GitHub token (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="github_token_expired",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def _claim(repo: Any, installation: dict[str, str], user: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    return repo.claim_installation_tenant(
        installation["id"],
        github_user_id=str(user["id"]),
        github_login=str(user["login"]),
        name=installation.get("account_login") or str(user["login"]),
        daily_job_limit=SELF_SERVE_DAILY_JOB_LIMIT,
        max_tokens_per_job=SELF_SERVE_MAX_TOKENS_PER_JOB,
    )


def require_limited_session(request: Request, session: UserSession = Depends(require_user_session)) -> UserSession:
    """A GitHub session, rate limited per GitHub user like any other API caller."""
    enforce_api_rate_limit(request, f"session:{session.github_user_id}")
    return session


@router.post("/auth/github/exchange", response_model=ExchangeResponse)
def exchange_code(request: Request, body: ExchangeRequest) -> ExchangeResponse:
    """Exchanges a GitHub authorization code for a PatchPR dashboard session (public)."""
    client_host = request.client.host if request.client else "unknown"
    enforce_oauth_exchange_rate_limit(request, f"ip:{client_host}")
    config = _config(request)

    redirect_uri = body.redirect_uri.strip()
    if len(redirect_uri) > _MAX_REDIRECT_URI_LENGTH or not config.is_allowed_redirect_uri(redirect_uri):
        raise _error(status.HTTP_400_BAD_REQUEST, "invalid_redirect_uri")
    code = body.code.strip()
    if not _CODE_RE.match(code):
        raise _error(status.HTTP_400_BAD_REQUEST, "github_code_invalid")
    requested = (body.installation_id or "").strip() or None
    if requested is not None and not _INSTALLATION_ID_RE.match(requested):
        raise _error(status.HTTP_400_BAD_REQUEST, "invalid_installation_id")

    client = _client(request, config)
    try:
        token = client.exchange_code(code, redirect_uri)
        user = client.get_user(token)
        installations = client.list_installations(token)
    except _GITHUB_ERRORS as exc:
        raise _github_failure(exc) from exc

    repo = resolve_job_manager(request).repository
    verified = {item["id"]: item for item in installations}
    tenant: dict[str, Any] | None = None
    if requested is not None:
        # Explicit selection: it must be one GitHub lists for this user, and not someone else's.
        if requested not in verified:
            raise _error(status.HTTP_403_FORBIDDEN, "installation_not_accessible")
        outcome, tenant = _claim(repo, verified[requested], user)
        if outcome == "conflict":
            raise _error(status.HTTP_409_CONFLICT, "installation_already_linked")
    elif len(installations) == 1:
        # Implicit single installation: attach only if it is free or already this user's.
        outcome, tenant = _claim(repo, installations[0], user)
        if outcome == "conflict":
            tenant = None
    if tenant is None:
        # Returning user: their own tenant, provided GitHub still lists its installation for them.
        for candidate in repo.list_tenants_by_github_user(str(user["id"])):
            if str(candidate.get("github_installation_id") or "") in verified:
                tenant = candidate
                break

    try:
        session_token, row = repo.create_user_session(
            github_user_id=str(user["id"]),
            github_login=str(user["login"]),
            github_token=token,
            vault=_vault(request),
            tenant_id=str(tenant["id"]) if tenant else None,
        )
    except RuntimeError as exc:  # PATCHPR_MASTER_KEY missing: cannot store the GitHub token safely
        logger.warning("Cannot create a GitHub session (%s)", type(exc).__name__)
        raise _error(status.HTTP_503_SERVICE_UNAVAILABLE, "session_storage_unavailable") from exc

    return ExchangeResponse(
        session_token=session_token,
        expires_at=row["expires_at"],
        github_user=GitHubUser(**user),
        tenant=_tenant_info(tenant) if tenant else None,
        installations=[InstallationInfo(**item) for item in installations],
        install_url=config.install_url,
    )


@router.post("/auth/github/link-installation", response_model=LinkInstallationResponse)
def link_installation(
    request: Request,
    body: LinkInstallationRequest,
    session: UserSession = Depends(require_limited_session),
) -> LinkInstallationResponse:
    """Links the session to an installation GitHub confirms this user can access."""
    config = _config(request)
    installation_id = body.installation_id.strip()
    if not _INSTALLATION_ID_RE.match(installation_id):
        raise _error(status.HTTP_400_BAD_REQUEST, "invalid_installation_id")
    token = _session_github_token(request, session)
    client = _client(request, config)
    try:
        installations = client.list_installations(token)
    except _GITHUB_ERRORS as exc:
        raise _github_failure(exc) from exc
    installation = next((item for item in installations if item["id"] == installation_id), None)
    if installation is None:
        raise _error(status.HTTP_403_FORBIDDEN, "installation_not_accessible")
    repo = resolve_job_manager(request).repository
    user = {"id": session.github_user_id, "login": session.github_login}
    outcome, tenant = _claim(repo, installation, user)
    if outcome == "conflict" or tenant is None:
        raise _error(status.HTTP_409_CONFLICT, "installation_already_linked")
    repo.set_user_session_tenant(session.id, str(tenant["id"]))
    return LinkInstallationResponse(tenant=_tenant_info(tenant))


@router.get("/auth/github/installations", response_model=InstallationsResponse)
def list_installations(
    request: Request,
    session: UserSession = Depends(require_limited_session),
) -> InstallationsResponse:
    """Installations of the PatchPR GitHub App that GitHub lists for the signed-in user."""
    config = _config(request)
    token = _session_github_token(request, session)
    try:
        installations = _client(request, config).list_installations(token)
    except _GITHUB_ERRORS as exc:
        raise _github_failure(exc) from exc
    return InstallationsResponse(
        installations=[InstallationInfo(**item) for item in installations],
        install_url=config.install_url,
    )


@router.get("/auth/github/repositories", response_model=RepositoriesResponse)
def list_repositories(
    request: Request,
    session: UserSession = Depends(require_limited_session),
) -> RepositoriesResponse:
    """Repositories of the linked tenant's installation that the signed-in user can access."""
    config = _config(request)
    if session.tenant_id is None:
        raise _error(status.HTTP_409_CONFLICT, "installation_required")
    tenant = resolve_job_manager(request).repository.get_tenant(session.tenant_id)
    if tenant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    installation_id = str(tenant.get("github_installation_id") or "")
    if not installation_id:
        raise _error(status.HTTP_409_CONFLICT, "installation_required")
    token = _session_github_token(request, session)
    try:
        repos = _client(request, config).list_installation_repositories(token, installation_id)
    except _GITHUB_ERRORS as exc:
        raise _github_failure(exc) from exc
    repos.sort(key=lambda item: item["full_name"].lower())
    return RepositoriesResponse(repositories=[RepositoryInfo(**item) for item in repos])


@router.post("/auth/logout")
def logout(request: Request, session: UserSession = Depends(require_limited_session)) -> dict[str, bool]:
    """Revokes the calling GitHub session (deletes its row, including the sealed GitHub token)."""
    resolve_job_manager(request).repository.delete_user_session(session.id)
    return {"logged_out": True}
