"""Lightweight in-memory sliding-window per-client rate limiter."""

from collections import deque
import math
import os
import threading
import time
from typing import Callable

from fastapi import Depends, HTTPException, Request, status

from patchpr.api.security.auth import AuthContext, require_api_key

DEFAULT_RATE_LIMIT_PER_MIN = 60
DEFAULT_WEBHOOK_RATE_LIMIT_PER_MIN = 300


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client identifier."""

    def __init__(
        self,
        limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MIN,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        max_clients: int = 10_000,
    ) -> None:
        self._limit = limit_per_minute
        self._window_seconds = window_seconds
        self._clock = clock
        self._max_clients = max_clients
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_key: str) -> tuple[bool, int]:
        """Records a request if under limit; returns (allowed, retry_after_seconds)."""
        if self._limit <= 0:
            return False, max(1, int(math.ceil(self._window_seconds)))

        now = self._clock()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._hits.get(client_key)
            if bucket is None:
                if len(self._hits) >= self._max_clients:
                    self._prune_stale_locked(cutoff)
                bucket = deque()
                self._hits[client_key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._limit:
                retry_after = max(1, int(math.ceil(bucket[0] + self._window_seconds - now)))
                return False, retry_after

            bucket.append(now)
            return True, 0

    def _prune_stale_locked(self, cutoff: float) -> None:
        stale_keys = [
            key
            for key, q in self._hits.items()
            if not q or q[-1] <= cutoff
        ]
        for key in stale_keys:
            del self._hits[key]
        if len(self._hits) >= self._max_clients:
            oldest_key = next(iter(self._hits), None)
            if oldest_key is not None:
                del self._hits[oldest_key]


def _resolve_rate_limit_per_min(request: Request) -> int:
    configured = getattr(request.app.state, "rate_limit_per_min", None)
    if configured is not None:
        return int(configured)

    raw = os.environ.get("PATCHPR_RATE_LIMIT_PER_MIN", "").strip()
    if not raw:
        return DEFAULT_RATE_LIMIT_PER_MIN
    try:
        return int(raw)
    except ValueError:
        return DEFAULT_RATE_LIMIT_PER_MIN


def _resolve_webhook_rate_limit_per_min(request: Request) -> int:
    wh_configured = getattr(request.app.state, "webhook_rate_limit_per_min", None)
    if wh_configured is not None:
        return int(wh_configured)

    configured = getattr(request.app.state, "rate_limit_per_min", None)
    if configured is not None:
        return int(configured)

    raw = os.environ.get("PATCHPR_WEBHOOK_RATE_LIMIT_PER_MIN", "").strip()
    if not raw:
        return DEFAULT_WEBHOOK_RATE_LIMIT_PER_MIN
    try:
        return int(raw)
    except ValueError:
        return DEFAULT_WEBHOOK_RATE_LIMIT_PER_MIN


def _get_or_create_limiter(request: Request) -> SlidingWindowRateLimiter:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is not None:
        return limiter

    lock = getattr(request.app.state, "rate_limiter_lock", None)
    if lock is None:
        lock = threading.Lock()
        request.app.state.rate_limiter_lock = lock

    with lock:
        limiter = getattr(request.app.state, "rate_limiter", None)
        if limiter is None:
            limiter = SlidingWindowRateLimiter(
                limit_per_minute=_resolve_rate_limit_per_min(request)
            )
            request.app.state.rate_limiter = limiter
        return limiter


def _get_or_create_webhook_limiter(request: Request) -> SlidingWindowRateLimiter:
    limiter = getattr(request.app.state, "webhook_rate_limiter", None)
    if limiter is not None:
        return limiter

    lock = getattr(request.app.state, "webhook_rate_limiter_lock", None)
    if lock is None:
        lock = threading.Lock()
        request.app.state.webhook_rate_limiter_lock = lock

    with lock:
        limiter = getattr(request.app.state, "webhook_rate_limiter", None)
        if limiter is None:
            limiter = SlidingWindowRateLimiter(
                limit_per_minute=_resolve_webhook_rate_limit_per_min(request)
            )
            request.app.state.webhook_rate_limiter = limiter
        return limiter


def require_rate_limit(
    request: Request,
    auth: AuthContext = Depends(require_api_key),
) -> AuthContext:
    """Enforces rate limiting AFTER authentication, keyed by tenant_id or 'admin'."""
    limiter = _get_or_create_limiter(request)
    bucket_key = f"tenant:{auth.tenant_id}" if auth.tenant_id else "admin"
    allowed, retry_after = limiter.allow(bucket_key)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return auth


def enforce_webhook_rate_limit(request: Request, bucket_key: str) -> None:
    """Enforces separate webhook sliding-window rate limit after signature verification."""
    limiter = _get_or_create_webhook_limiter(request)
    allowed, retry_after = limiter.allow(bucket_key)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Webhook rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
