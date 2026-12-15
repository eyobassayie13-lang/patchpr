"""Per-client API rate limiting.

Two backends with the same `allow(key) -> (allowed, retry_after_seconds)` interface:

- DatabaseRateLimiter (default, PATCHPR_RATE_LIMIT_BACKEND=database): counters live in the
  shared database, so limits hold across any number of API replicas.
- SlidingWindowRateLimiter (PATCHPR_RATE_LIMIT_BACKEND=memory): per-process; correct only with a
  single API process. For local development and tests.
"""

from collections import deque
import logging
import math
import os
import random
import threading
import time
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, status

from patchpr.api.security.auth import AuthContext, require_api_key
from patchpr.observability.metrics import METRICS

DEFAULT_RATE_LIMIT_PER_MIN = 60
DEFAULT_WEBHOOK_RATE_LIMIT_PER_MIN = 300
# POST /auth/github/exchange is public: a fixed per-client cap (each call costs 3 GitHub requests).
DEFAULT_OAUTH_EXCHANGE_RATE_LIMIT_PER_MIN = 20
RATE_LIMIT_BACKEND_VAR = "PATCHPR_RATE_LIMIT_BACKEND"

logger = logging.getLogger(__name__)


class RateLimitUnavailableError(RuntimeError):
    """The shared rate-limit store could not be reached; requests are refused (fail closed)."""


class DatabaseRateLimiter:
    """Rate limiter shared by all API replicas through the database.

    Uses the sliding-window estimate over two fixed windows: the previous window's count, weighted
    by how much of it still overlaps the sliding window, plus the current window's count. Each
    request is one atomic upsert-and-increment; a denied request is decremented again, so
    concurrent replicas cannot exceed the limit and rejected requests do not extend the block.
    """

    def __init__(
        self,
        db: Any,
        limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MIN,
        window_seconds: int = 60,
        clock: Callable[[], float] = time.time,
        prune_probability: float = 0.01,
    ) -> None:
        self._db = db
        self._limit = limit_per_minute
        self._window = int(window_seconds)
        self._clock = clock  # wall clock: replicas must agree on window boundaries
        self._prune_probability = prune_probability

    def allow(self, client_key: str) -> tuple[bool, int]:
        if self._limit <= 0:
            return False, self._window
        now = self._clock()
        current = int(now // self._window) * self._window
        previous = current - self._window
        overlap = 1.0 - (now - current) / self._window
        try:
            with self._db.transaction() as tx:
                row = tx.fetchone(
                    """
                    INSERT INTO rate_limit_counters (bucket_key, window_start, count)
                    VALUES (?, ?, 1)
                    ON CONFLICT (bucket_key, window_start)
                    DO UPDATE SET count = rate_limit_counters.count + 1
                    RETURNING count
                    """,
                    (client_key, current),
                )
                current_count = int(row["count"]) if row is not None else 1
                prev_row = tx.fetchone(
                    "SELECT count FROM rate_limit_counters WHERE bucket_key = ? AND window_start = ?",
                    (client_key, previous),
                )
                previous_count = int(prev_row["count"]) if prev_row is not None else 0
                estimate = previous_count * overlap + current_count
                if estimate > self._limit:
                    tx.execute(
                        "UPDATE rate_limit_counters SET count = count - 1 "
                        "WHERE bucket_key = ? AND window_start = ?",
                        (client_key, current),
                    )
                    retry_after = max(1, math.ceil(current + self._window - now))
                    return False, retry_after
                if random.random() < self._prune_probability:
                    tx.execute(
                        "DELETE FROM rate_limit_counters WHERE window_start < ?",
                        (previous - self._window,),
                    )
                return True, 0
        except Exception as exc:  # any store failure must fail closed
            logger.error("Rate limit store unavailable: %s", type(exc).__name__)
            raise RateLimitUnavailableError("rate limit store unavailable") from exc


def _resolve_backend() -> str:
    backend = os.environ.get(RATE_LIMIT_BACKEND_VAR, "database").strip().lower() or "database"
    if backend not in ("database", "memory"):
        raise ValueError(f"{RATE_LIMIT_BACKEND_VAR} must be 'database' or 'memory', got {backend!r}")
    return backend


def _new_limiter(request: Request, limit_per_minute: int) -> Any:
    repository = getattr(request.app.state, "repository", None)
    if _resolve_backend() == "database" and repository is not None:
        return DatabaseRateLimiter(repository.db, limit_per_minute=limit_per_minute)
    return SlidingWindowRateLimiter(limit_per_minute=limit_per_minute)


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


def _get_or_create_limiter(request: Request) -> Any:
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
            limiter = _new_limiter(request, _resolve_rate_limit_per_min(request))
            request.app.state.rate_limiter = limiter
        return limiter


def _get_or_create_webhook_limiter(request: Request) -> Any:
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
            limiter = _new_limiter(request, _resolve_webhook_rate_limit_per_min(request))
            request.app.state.webhook_rate_limiter = limiter
        return limiter


def _allow_or_503(limiter: Any, bucket_key: str) -> tuple[bool, int]:
    try:
        return limiter.allow(bucket_key)
    except RateLimitUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="rate_limit_unavailable",
            headers={"Retry-After": "5"},
        ) from exc


def require_rate_limit(
    request: Request,
    auth: AuthContext = Depends(require_api_key),
) -> AuthContext:
    """Enforces rate limiting AFTER authentication, keyed by tenant_id or 'admin'."""
    limiter = _get_or_create_limiter(request)
    bucket_key = f"api:tenant:{auth.tenant_id}" if auth.tenant_id else "api:admin"
    allowed, retry_after = _allow_or_503(limiter, bucket_key)
    if not allowed:
        METRICS.rate_limited.inc(scope="api")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return auth


def enforce_webhook_rate_limit(request: Request, bucket_key: str) -> None:
    """Enforces separate webhook sliding-window rate limit after signature verification."""
    limiter = _get_or_create_webhook_limiter(request)
    allowed, retry_after = _allow_or_503(limiter, f"webhook:{bucket_key}")
    if not allowed:
        METRICS.rate_limited.inc(scope="webhook")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Webhook rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )


def enforce_api_rate_limit(request: Request, bucket_key: str) -> None:
    """Applies the regular API limit to a caller that is not an AuthContext (GitHub sessions)."""
    limiter = _get_or_create_limiter(request)
    allowed, retry_after = _allow_or_503(limiter, f"api:{bucket_key}")
    if not allowed:
        METRICS.rate_limited.inc(scope="api")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )


def enforce_oauth_exchange_rate_limit(request: Request, client_key: str) -> None:
    """Per-client limit for the public OAuth code exchange (separate limiter and budget)."""
    limiter = getattr(request.app.state, "oauth_rate_limiter", None)
    if limiter is None:
        lock = getattr(request.app.state, "rate_limiter_lock", None)
        if lock is None:
            lock = threading.Lock()
            request.app.state.rate_limiter_lock = lock
        with lock:
            limiter = getattr(request.app.state, "oauth_rate_limiter", None)
            if limiter is None:
                configured = getattr(request.app.state, "oauth_rate_limit_per_min", None)
                limit = int(configured) if configured is not None else DEFAULT_OAUTH_EXCHANGE_RATE_LIMIT_PER_MIN
                limiter = _new_limiter(request, limit)
                request.app.state.oauth_rate_limiter = limiter
    allowed, retry_after = _allow_or_503(limiter, f"oauth:{client_key}")
    if not allowed:
        METRICS.rate_limited.inc(scope="oauth")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
