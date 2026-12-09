"""Rate limits must hold across API replicas.

Before this change each API process kept its own in-memory counters, so N replicas allowed N
times the configured rate. Now counters live in the shared database.
"""

import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.api.security.rate_limit import (
    DatabaseRateLimiter,
    SlidingWindowRateLimiter,
)
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN = "admin-key-shared-rate-limit"


class Clock:
    def __init__(self, t: float) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _db(tmp_path: Path) -> Database:
    db = Database(db_path=tmp_path / "rl.db")
    JobRepository(db).init_schema()
    return db


def test_two_limiters_on_one_database_share_the_limit(tmp_path: Path):
    db = _db(tmp_path)
    clock = Clock(1_000_020.0)
    try:
        a = DatabaseRateLimiter(db, limit_per_minute=5, clock=clock)
        b = DatabaseRateLimiter(db, limit_per_minute=5, clock=clock)
        results = [(a if i % 2 else b).allow("api:tenant:t1")[0] for i in range(8)]
        assert results.count(True) == 5
        allowed, retry_after = a.allow("api:tenant:t1")
        assert not allowed and 1 <= retry_after <= 60
        assert a.allow("api:tenant:other")[0]  # buckets are independent
    finally:
        db.close()


def test_sliding_estimate_blocks_bursts_across_the_window_boundary(tmp_path: Path):
    db = _db(tmp_path)
    clock = Clock(1_000_050.0)  # 50 s into a window
    try:
        lim = DatabaseRateLimiter(db, limit_per_minute=10, clock=clock)
        assert sum(lim.allow("k")[0] for _ in range(10)) == 10
        clock.t = 1_000_062.0  # 2 s into the next window: ~97% of the previous still counts
        assert not lim.allow("k")[0]
        clock.t = 1_000_170.0  # previous window fully expired
        assert lim.allow("k")[0]
    finally:
        db.close()


def test_denied_requests_do_not_extend_the_block(tmp_path: Path):
    db = _db(tmp_path)
    clock = Clock(1_000_000.0)
    try:
        lim = DatabaseRateLimiter(db, limit_per_minute=3, clock=clock)
        for _ in range(3):
            assert lim.allow("k")[0]
        for _ in range(20):
            assert not lim.allow("k")[0]
        with db.transaction() as tx:
            row = tx.fetchone("SELECT count FROM rate_limit_counters WHERE bucket_key = ?", ("k",))
        assert int(row["count"]) == 3
    finally:
        db.close()


def test_concurrent_requests_never_exceed_the_limit(tmp_path: Path):
    db = _db(tmp_path)
    clock = Clock(1_000_010.0)
    allowed: list[bool] = []
    lock = threading.Lock()
    try:
        limiters = [DatabaseRateLimiter(db, limit_per_minute=10, clock=clock) for _ in range(4)]

        def hammer(lim: DatabaseRateLimiter) -> None:
            for _ in range(10):
                ok = lim.allow("api:tenant:busy")[0]
                with lock:
                    allowed.append(ok)

        threads = [threading.Thread(target=hammer, args=(lim,)) for lim in limiters]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert allowed.count(True) == 10
    finally:
        db.close()


def test_store_failure_fails_closed_with_503(tmp_path: Path):
    db = _db(tmp_path)
    app = create_app(db=db, webhook_secret="whsec-rl", api_key=ADMIN, rate_limit_per_min=100)
    try:
        with TestClient(app) as client:
            headers = {"Authorization": f"Bearer {ADMIN}"}
            assert client.get("/jobs", headers=headers).status_code == 200
            limiter = app.state.rate_limiter
            assert isinstance(limiter, DatabaseRateLimiter)

            class DownDatabase:
                def transaction(self):
                    raise RuntimeError("connection refused")

            limiter._db = DownDatabase()
            resp = client.get("/jobs", headers=headers)
            assert resp.status_code == 503
            assert resp.json()["detail"] == "rate_limit_unavailable"
    finally:
        db.close()


def test_api_uses_database_backend_by_default_and_memory_on_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for backend, expected in (("database", DatabaseRateLimiter), ("memory", SlidingWindowRateLimiter)):
        monkeypatch.setenv("PATCHPR_RATE_LIMIT_BACKEND", backend)
        db = Database(db_path=tmp_path / f"{backend}.db")
        app = create_app(db=db, webhook_secret="whsec-rl", api_key=ADMIN, rate_limit_per_min=2)
        try:
            with TestClient(app) as client:
                codes = [client.get("/jobs", headers={"Authorization": f"Bearer {ADMIN}"}).status_code
                         for _ in range(3)]
            assert codes == [200, 200, 429]
            assert isinstance(app.state.rate_limiter, expected)
        finally:
            db.close()
