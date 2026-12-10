"""N-1: more concurrent database users than pool connections must wait, not fail.

Found during the F-4 work (docs/staging-readiness.md, N-1): psycopg2's ThreadedConnectionPool
raises PoolError at once when all PATCHPR_DB_POOL_MAX connections (default 10) are in use, while
the API runs synchronous endpoints on up to 40 threads. Checkout now waits for a free slot up to
PATCHPR_DB_POOL_TIMEOUT seconds and then raises DatabaseBusyError, which the API maps to 503.
"""

from __future__ import annotations

import threading
import time

import pytest
from fastapi.testclient import TestClient

from patchpr.storage import database as database_module
from patchpr.storage.database import Database, DatabaseBusyError


class _FakeConn:
    closed = 0
    autocommit = True

    def commit(self):
        pass

    def rollback(self):
        pass


class _StrictPool:
    """Behaves like psycopg2's ThreadedConnectionPool: raises when every connection is out."""

    def __init__(self, maxconn: int) -> None:
        self.maxconn = maxconn
        self.out = 0
        self.peak = 0
        self.lock = threading.Lock()

    def getconn(self):
        with self.lock:
            if self.out >= self.maxconn:
                raise RuntimeError("connection pool exhausted")  # psycopg2.pool.PoolError
            self.out += 1
            self.peak = max(self.peak, self.out)
            return _FakeConn()

    def putconn(self, conn, close=False):
        with self.lock:
            self.out -= 1

    def closeall(self):
        pass


def _db(monkeypatch, pool_size: int) -> tuple[Database, _StrictPool]:
    db = Database(database_url="postgresql://user@localhost/patchpr_test", max_pool_size=pool_size)
    pool = _StrictPool(pool_size)
    monkeypatch.setattr(db, "_ensure_pg_pool", lambda: pool)
    db._pg_pool = pool
    return db, pool


def _hold(db: Database, seconds: float, errors: list) -> None:
    try:
        with db.transaction():
            time.sleep(seconds)
    except BaseException as exc:  # noqa: BLE001 - collected and asserted
        errors.append(exc)


def test_more_threads_than_connections_all_succeed(monkeypatch):
    db, pool = _db(monkeypatch, pool_size=3)
    errors: list = []
    threads = [threading.Thread(target=_hold, args=(db, 0.05, errors)) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    assert pool.peak == 3 and pool.out == 0  # never more than the pool, every slot returned


def test_waiting_is_bounded_and_reported_clearly(monkeypatch):
    monkeypatch.setenv("PATCHPR_DB_POOL_TIMEOUT", "0.2")
    db, _ = _db(monkeypatch, pool_size=1)
    holder_errors: list = []
    holder = threading.Thread(target=_hold, args=(db, 1.0, holder_errors))
    holder.start()
    time.sleep(0.05)
    started = time.monotonic()
    with pytest.raises(DatabaseBusyError) as exc, db.transaction():
        pass
    assert 0.15 <= time.monotonic() - started < 0.9
    assert "PATCHPR_DB_POOL_MAX" in str(exc.value)
    holder.join()
    assert holder_errors == []
    with db.transaction():  # the slot is free again afterwards
        pass


def test_failed_checkout_does_not_leak_a_slot(monkeypatch):
    db, pool = _db(monkeypatch, pool_size=1)
    calls = {"n": 0}
    real_getconn = pool.getconn

    def flaky_getconn():
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("server closed the connection")
        return real_getconn()

    pool.getconn = flaky_getconn
    with pytest.raises(OSError), db.transaction():
        pass
    with db.transaction():  # would block forever if the first failure had kept the slot
        pass


def test_invalid_timeout_setting_is_rejected(monkeypatch):
    monkeypatch.setenv("PATCHPR_DB_POOL_TIMEOUT", "soon")
    with pytest.raises(ValueError):
        database_module.resolve_pool_timeout()


def test_api_answers_503_when_the_database_is_saturated(tmp_path, monkeypatch):
    from patchpr.api.app import create_app

    db = Database(db_path=tmp_path / "n1.db")
    app = create_app(db=db, webhook_secret="w" * 20, api_key="admin_n1_" + "0" * 16)
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            def busy(*_a, **_k):
                raise DatabaseBusyError("No database connection became free within 30s")

            monkeypatch.setattr(app.state.job_manager, "list_jobs_page", busy)
            resp = client.get("/jobs", headers={"Authorization": "Bearer admin_n1_" + "0" * 16})
            assert resp.status_code == 503
            assert resp.json()["error"] == "database_busy"
            assert resp.headers.get("Retry-After")
    finally:
        db.close()
