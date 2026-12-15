"""Fail-closed dual-scope Bearer token authentication for PatchPR HTTP endpoints."""

from dataclasses import dataclass, field
import hashlib
import hmac
import os
from typing import Any, Optional

from fastapi import HTTPException, Request, status

from patchpr.api.routes import resolve_job_manager

TENANT_KEY_PREFIX = "ppr_tnt_"
SESSION_TOKEN_PREFIX = "ppr_ses_"
INSTALLATION_REQUIRED = "installation_required"
SESSION_REQUIRED = "github_session_required"


@dataclass(frozen=True)
class AuthContext:
    """Authenticated caller identity resolved from Platform Admin or Tenant Bearer token."""

    is_admin: bool
    tenant_id: Optional[str] = None


@dataclass(frozen=True)
class UserSession:
    """A GitHub sign-in session resolved from a `ppr_ses_` Bearer token (row never logged)."""

    id: str
    github_user_id: str
    github_login: str
    tenant_id: str | None
    row: dict[str, Any] = field(repr=False, compare=False)


def _unauthorized(detail: str = "Invalid Bearer token") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _bearer_token(request: Request) -> str | None:
    scheme, sep, token = (request.headers.get("Authorization") or "").strip().partition(" ")
    token = token.strip()
    if not sep or scheme.lower() != "bearer" or not token:
        return None
    return token


def _resolve_session(request: Request, token: str) -> UserSession:
    """Looks up an unexpired session by the SHA-256 of its token; 401 otherwise."""
    if len(token) <= len(SESSION_TOKEN_PREFIX):
        raise _unauthorized()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    row = resolve_job_manager(request).repository.get_user_session_by_token_hash(token_hash)
    if row is None:
        raise _unauthorized()
    return UserSession(
        id=str(row["id"]),
        github_user_id=str(row["github_user_id"]),
        github_login=str(row["github_login"]),
        tenant_id=str(row["tenant_id"]) if row.get("tenant_id") else None,
        row=row,
    )


def require_user_session(request: Request) -> UserSession:
    """Dependency for /auth/github/* and /auth/logout: a GitHub sign-in session, linked or not.

    Tenant and admin keys are refused: these routes act on the signed-in GitHub user.
    """
    token = _bearer_token(request)
    if token is None or not token.startswith(SESSION_TOKEN_PREFIX):
        raise _unauthorized(SESSION_REQUIRED)
    return _resolve_session(request, token)


def _resolve_expected_api_key(request: Request) -> str:
    configured = getattr(request.app.state, "api_key", None)
    if configured is not None:
        return str(configured).strip()
    return os.environ.get("PATCHPR_API_KEY", "").strip()


def require_api_key(request: Request) -> AuthContext:
    """Enforces fail-closed Bearer token auth for Platform Admin or Tenant API keys."""
    auth_header = request.headers.get("Authorization")
    expected_key = _resolve_expected_api_key(request)

    if not auth_header:
        if not expected_key:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="API authentication is not configured",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scheme, sep, token = auth_header.strip().partition(" ")
    token = token.strip()
    if not sep or scheme.lower() != "bearer" or not token:
        if not expected_key:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="API authentication is not configured",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must use Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if token.startswith(SESSION_TOKEN_PREFIX):
        # GitHub sign-in session: the same tenant scope as that tenant's ppr_tnt_ key, without
        # ever exposing or rotating that key. Unlinked sessions get 409 on tenant routes.
        session = _resolve_session(request, token)
        if session.tenant_id is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=INSTALLATION_REQUIRED)
        if resolve_job_manager(request).repository.get_tenant(session.tenant_id) is None:
            raise _unauthorized()
        return AuthContext(is_admin=False, tenant_id=session.tenant_id)

    if token.startswith(TENANT_KEY_PREFIX) and len(token) > len(TENANT_KEY_PREFIX):
        key_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        repo = resolve_job_manager(request).repository
        tenant = repo.get_tenant_by_api_key_hash(key_hash)
        if tenant is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return AuthContext(is_admin=False, tenant_id=str(tenant["id"]))

    if not expected_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )

    if not hmac.compare_digest(token.encode("utf-8"), expected_key.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scoped_tenant = (request.headers.get("X-Tenant-Id") or "").strip() or None
    return AuthContext(is_admin=True, tenant_id=scoped_tenant)


def require_tenant_access(tenant_id: str, auth: AuthContext) -> AuthContext:
    """Allows access only if caller is Platform Admin or matches the target tenant_id."""
    if auth.is_admin or (auth.tenant_id is not None and auth.tenant_id == tenant_id):
        return auth
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Cross-tenant access is forbidden",
    )
