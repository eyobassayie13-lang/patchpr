"""Fail-closed Bearer token authentication for PatchPR HTTP endpoints."""

import hmac
import os

from fastapi import HTTPException, Request, status


def _resolve_expected_api_key(request: Request) -> str:
    configured = getattr(request.app.state, "api_key", None)
    if configured is not None:
        return str(configured).strip()
    return os.environ.get("PATCHPR_API_KEY", "").strip()


def require_api_key(request: Request) -> None:
    """Enforces fail-closed Bearer token auth using constant-time comparison."""
    expected_key = _resolve_expected_api_key(request)
    if not expected_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )

    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scheme, sep, token = auth_header.strip().partition(" ")
    token = token.strip()
    if not sep or scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must use Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not hmac.compare_digest(token.encode("utf-8"), expected_key.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
