"""Fail-closed dual-scope Bearer token authentication for PatchPR HTTP endpoints."""

from dataclasses import dataclass
import hashlib
import hmac
import os
from typing import Optional

from fastapi import HTTPException, Request, status

from patchpr.api.routes import resolve_job_manager

TENANT_KEY_PREFIX = "ppr_tnt_"


@dataclass(frozen=True)
class AuthContext:
    """Authenticated caller identity resolved from Platform Admin or Tenant Bearer token."""

    is_admin: bool
    tenant_id: Optional[str] = None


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
