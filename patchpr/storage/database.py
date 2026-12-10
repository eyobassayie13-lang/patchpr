"""Database connection, PostgreSQL pooling, and transaction management for PatchPR persistence."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Iterator, Optional, Sequence
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

DEFAULT_PG_POOL_MAX = 10
DEFAULT_PG_POOL_TIMEOUT_SECONDS = 30.0


class DatabaseBusyError(RuntimeError):
    """No pooled PostgreSQL connection became free within PATCHPR_DB_POOL_TIMEOUT (N-1)."""


def resolve_pool_timeout() -> float:
    """Seconds a caller waits for a free pooled connection (PATCHPR_DB_POOL_TIMEOUT, default 30)."""
    raw = os.environ.get("PATCHPR_DB_POOL_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_PG_POOL_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"PATCHPR_DB_POOL_TIMEOUT must be a number of seconds, got {raw!r}") from exc
    if not 0 < value <= 600:
        raise ValueError(f"PATCHPR_DB_POOL_TIMEOUT must be between 0 and 600 seconds, got {raw!r}")
    return value


def _resolve_pg_pool_max(max_pool_size: Optional[int] = None) -> int:
    """Resolves bounded PostgreSQL connection pool size from argument or PATCHPR_DB_POOL_MAX."""
    if max_pool_size is not None:
        if isinstance(max_pool_size, bool) or not isinstance(max_pool_size, int) or max_pool_size < 1:
            raise ValueError(f"max_pool_size must be a positive integer, got {max_pool_size!r}")
        return max_pool_size

    raw = os.environ.get("PATCHPR_DB_POOL_MAX", "").strip()
    if not raw:
        return DEFAULT_PG_POOL_MAX
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"PATCHPR_DB_POOL_MAX must be a positive integer, got {raw!r}"
        ) from exc
    if parsed < 1:
        raise ValueError(
            f"PATCHPR_DB_POOL_MAX must be a positive integer, got {raw!r}"
        )
    return parsed


def normalize_postgres_url(database_url: str) -> str:
    """Normalizes a PostgreSQL DSN by stripping whitespace and channel_binding."""
    cleaned = database_url.strip()
    if "://" in cleaned:
        parts = urlsplit(cleaned)
        scheme = "postgresql" if parts.scheme == "postgresql+psycopg2" else parts.scheme
        filtered_query = [
            (key, value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
            if key.lower() != "channel_binding"
        ]
        return urlunsplit(
            (
                scheme,
                parts.netloc,
                parts.path,
                urlencode(filtered_query, quote_via=quote),
                parts.fragment,
            )
        )

    cleaned = re.sub(r"(?:^|\s+)channel_binding=\S+", "", cleaned).strip()
    return re.sub(r"\s+", " ", cleaned)


class Transaction:
    """Thin backend-agnostic SQL execution handle bound to an active transaction."""

    def __init__(self, db: "Database", conn: Any) -> None:
        self._db = db
        self._conn = conn

    def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        """Executes a statement without returning rows."""
        self._db._execute_raw(self._conn, sql, params)

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[dict[str, Any]]:
        """Executes a query and returns the first row as a dictionary, or None."""
        return self._db._fetchone_raw(self._conn, sql, params)

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        """Executes a query and returns all rows as dictionaries."""
        return self._db._fetchall_raw(self._conn, sql, params)


class Database:
    """Dual PostgreSQL (ThreadedConnectionPool) and SQLite database connection manager."""

    def __init__(
        self,
        database_url: Optional[str] = None,
        db_path: Optional[str | Path] = None,
        max_pool_size: Optional[int] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._conn: Any = None
        self._sqlite_tx_depth = 0
        self._pg_local = threading.local()
        self._pg_pool: Any = None
        self._pg_dict_cursor_factory: Any = None
        self.max_pool_size = _resolve_pg_pool_max(max_pool_size)
        # One slot per pooled connection: callers beyond the pool size wait here instead of
        # psycopg2 raising PoolError at once (N-1). Slots are tracked per checked-out connection.
        self._pg_slots = threading.BoundedSemaphore(self.max_pool_size)
        self._pg_slot_holders: dict[int, threading.BoundedSemaphore] = {}

        if db_path is not None:
            self.backend = "sqlite"
            self.db_path: Optional[str] = str(db_path)
            self.database_url: Optional[str] = None
            return

        raw_url = (
            database_url
            if database_url is not None
            else os.environ.get("DATABASE_URL", "")
        ).strip()

        if raw_url:
            if raw_url == ":memory:" or raw_url.startswith("sqlite:"):
                self.backend = "sqlite"
                if raw_url == ":memory:":
                    self.db_path = ":memory:"
                elif raw_url.startswith("sqlite:///"):
                    self.db_path = raw_url[len("sqlite:///") :]
                else:
                    self.db_path = raw_url[len("sqlite://") :]
                self.database_url = None
            else:
                self.backend = "postgres"
                self.db_path = None
                self.database_url = normalize_postgres_url(raw_url)
            return

        env_path = os.environ.get("PATCHPR_DB_PATH", "").strip()
        self.backend = "sqlite"
        self.db_path = env_path or str(Path(".patchpr") / "patchpr.db")
        self.database_url = None

    @property
    def _tx_depth(self) -> int:
        if self.backend == "postgres":
            return int(getattr(self._pg_local, "tx_depth", 0))
        return self._sqlite_tx_depth

    @_tx_depth.setter
    def _tx_depth(self, value: int) -> None:
        if self.backend == "postgres":
            self._pg_local.tx_depth = value
        else:
            self._sqlite_tx_depth = value

    @classmethod
    def from_env(cls) -> "Database":
        """Constructs a Database configured from DATABASE_URL or PATCHPR_DB_PATH."""
        return cls()

    def _is_postgres_closed(self, conn: Any) -> bool:
        if self.backend != "postgres" or conn is None:
            return False
        closed = getattr(conn, "closed", 0)
        return type(closed) is int and closed != 0

    def _ensure_pg_pool(self) -> Any:
        with self._lock:
            if self._pg_pool is not None:
                return self._pg_pool
            try:
                import psycopg2  # noqa: F401
                from psycopg2.extras import RealDictCursor
                from psycopg2.pool import ThreadedConnectionPool
            except ImportError as exc:
                raise ImportError(
                    "psycopg2-binary is required for PostgreSQL persistence. "
                    "Install with: pip install 'patchpr[postgres]'"
                ) from exc

            self._pg_dict_cursor_factory = RealDictCursor
            self._pg_pool = ThreadedConnectionPool(
                1,
                self.max_pool_size,
                self.database_url,
            )
            return self._pg_pool

    def _checkout_pg_conn(self) -> Any:
        pool = self._ensure_pg_pool()
        slots = self._pg_slots
        timeout = resolve_pool_timeout()
        if not slots.acquire(timeout=timeout):
            raise DatabaseBusyError(
                f"No database connection became free within {timeout:g}s: all {self.max_pool_size} "
                "pooled connections are in use (raise PATCHPR_DB_POOL_MAX or reduce concurrency)."
            )
        try:
            for _ in range(self.max_pool_size + 2):
                conn = pool.getconn()
                if self._is_postgres_closed(conn):
                    self._putconn(pool, conn, close=True)
                    continue
                conn.autocommit = False
                with self._lock:
                    self._pg_slot_holders[id(conn)] = slots
                return conn
            raise RuntimeError("Unable to obtain an open PostgreSQL connection from pool")
        except BaseException:
            slots.release()  # a failed checkout must never keep the slot
            raise

    def _release_pg_conn(self, conn: Any, *, close: bool = False) -> None:
        if conn is None:
            return
        with self._lock:
            slots = self._pg_slot_holders.pop(id(conn), None)
        try:
            pool = self._pg_pool
            if pool is not None:
                self._putconn(pool, conn, close=close)
        finally:
            if slots is not None:
                slots.release()

    def _putconn(self, pool: Any, conn: Any, *, close: bool = False) -> None:
        discard = close or self._is_postgres_closed(conn)
        try:
            pool.putconn(conn, close=discard)
        except Exception:
            if not discard:
                try:
                    pool.putconn(conn, close=True)
                except Exception:
                    pass

    def connect(self) -> Any:
        """Opens (or returns an active) database connection."""
        if self.backend == "sqlite":
            with self._lock:
                if self._conn is not None:
                    return self._conn
                assert self.db_path is not None
                if self.db_path != ":memory:":
                    Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(
                    self.db_path,
                    isolation_level=None,
                    check_same_thread=False,
                )
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA busy_timeout = 5000")
                self._conn = conn
                return conn

        active_pg = getattr(self._pg_local, "conn", None)
        if active_pg is not None and not self._is_postgres_closed(active_pg):
            return active_pg

        with self._lock:
            if self._conn is not None:
                if self._is_postgres_closed(self._conn):
                    self._release_pg_conn(self._conn, close=True)
                    self._conn = None
                else:
                    return self._conn
            conn = self._checkout_pg_conn()
            self._conn = conn
            return conn

    def close(self) -> None:
        """Closes SQLite connection or PostgreSQL connection pool if open."""
        with self._lock:
            if self.backend == "sqlite":
                if self._conn is not None:
                    self._conn.close()
                    self._conn = None
                    self._sqlite_tx_depth = 0
                return

            if self._conn is not None:
                self._release_pg_conn(self._conn, close=True)
                self._conn = None
            if self._pg_pool is not None:
                try:
                    self._pg_pool.closeall()
                except Exception:
                    pass
                self._pg_pool = None
            self._pg_local.conn = None
            self._pg_local.tx_depth = 0

    def __enter__(self) -> "Database":
        self.connect()
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _adapt_sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.backend == "postgres" else sql

    def _cursor(self, conn: Any) -> Any:
        if self.backend == "postgres":
            return conn.cursor(cursor_factory=self._pg_dict_cursor_factory)
        return conn.cursor()

    def _execute_raw(self, conn: Any, sql: str, params: Sequence[Any] = ()) -> None:
        cur = self._cursor(conn)
        try:
            cur.execute(self._adapt_sql(sql), tuple(params))
        finally:
            cur.close()

    def _fetchone_raw(
        self, conn: Any, sql: str, params: Sequence[Any] = ()
    ) -> Optional[dict[str, Any]]:
        cur = self._cursor(conn)
        try:
            cur.execute(self._adapt_sql(sql), tuple(params))
            row = cur.fetchone()
            return dict(row) if row is not None else None
        finally:
            cur.close()

    def _fetchall_raw(
        self, conn: Any, sql: str, params: Sequence[Any] = ()
    ) -> list[dict[str, Any]]:
        cur = self._cursor(conn)
        try:
            cur.execute(self._adapt_sql(sql), tuple(params))
            return [dict(row) for row in cur.fetchall()]
        finally:
            cur.close()

    @contextmanager
    def _sqlite_transaction(self) -> Iterator[Transaction]:
        with self._lock:
            conn = self.connect()
            depth = self._sqlite_tx_depth
            sp_name = f"sp_{depth}"

            if depth == 0:
                self._execute_raw(conn, "BEGIN IMMEDIATE")
            else:
                self._execute_raw(conn, f"SAVEPOINT {sp_name}")

            self._sqlite_tx_depth += 1
            try:
                yield Transaction(self, conn)
            except BaseException:
                self._sqlite_tx_depth -= 1
                if depth == 0:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                else:
                    try:
                        self._execute_raw(conn, f"ROLLBACK TO SAVEPOINT {sp_name}")
                        self._execute_raw(conn, f"RELEASE SAVEPOINT {sp_name}")
                    except Exception:
                        pass
                raise
            else:
                self._sqlite_tx_depth -= 1
                if depth == 0:
                    conn.commit()
                else:
                    self._execute_raw(conn, f"RELEASE SAVEPOINT {sp_name}")

    @contextmanager
    def _postgres_transaction(self) -> Iterator[Transaction]:
        active_conn = getattr(self._pg_local, "conn", None)
        depth = int(getattr(self._pg_local, "tx_depth", 0))

        if depth == 0:
            conn = self._checkout_pg_conn()
            self._pg_local.conn = conn
            self._pg_local.tx_depth = 1
            broken = False
            try:
                yield Transaction(self, conn)
                conn.commit()
            except BaseException:
                broken = self._is_postgres_closed(conn)
                if not broken:
                    try:
                        conn.rollback()
                    except Exception:
                        broken = True
                raise
            finally:
                self._pg_local.conn = None
                self._pg_local.tx_depth = 0
                self._release_pg_conn(conn, close=broken)
            return

        assert active_conn is not None
        sp_name = f"sp_{depth}"
        self._execute_raw(active_conn, f"SAVEPOINT {sp_name}")
        self._pg_local.tx_depth = depth + 1
        try:
            yield Transaction(self, active_conn)
        except BaseException:
            self._pg_local.tx_depth = depth
            try:
                self._execute_raw(active_conn, f"ROLLBACK TO SAVEPOINT {sp_name}")
                self._execute_raw(active_conn, f"RELEASE SAVEPOINT {sp_name}")
            except Exception:
                if self._is_postgres_closed(active_conn):
                    self._pg_local.conn = None
                    self._pg_local.tx_depth = 0
            raise
        else:
            self._pg_local.tx_depth = depth
            self._execute_raw(active_conn, f"RELEASE SAVEPOINT {sp_name}")

    @contextmanager
    def transaction(self) -> Iterator[Transaction]:
        """Executes work inside an atomic transaction (with SAVEPOINT nesting)."""
        if self.backend == "postgres":
            with self._postgres_transaction() as tx:
                yield tx
        else:
            with self._sqlite_transaction() as tx:
                yield tx
