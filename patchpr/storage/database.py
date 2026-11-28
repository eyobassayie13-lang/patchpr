"""Database connection and backend resolution for PatchPR persistence."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Iterator, Optional, Sequence
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit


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
    """Dual PostgreSQL (psycopg2) and SQLite database connection manager."""

    def __init__(
        self,
        database_url: Optional[str] = None,
        db_path: Optional[str | Path] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._conn: Any = None
        self._tx_depth = 0
        self._pg_dict_cursor_factory: Any = None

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

    @classmethod
    def from_env(cls) -> "Database":
        """Constructs a Database configured from DATABASE_URL or PATCHPR_DB_PATH."""
        return cls()

    def _is_postgres_closed(self, conn: Any) -> bool:
        if self.backend != "postgres" or conn is None:
            return False
        closed = getattr(conn, "closed", 0)
        return type(closed) is int and closed != 0

    def connect(self) -> Any:
        """Opens (or returns the active) database connection."""
        with self._lock:
            if self._conn is not None:
                if self._is_postgres_closed(self._conn):
                    self._conn = None
                    self._tx_depth = 0
                else:
                    return self._conn

            if self.backend == "sqlite":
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

            try:
                import psycopg2
                from psycopg2.extras import RealDictCursor
            except ImportError as exc:
                raise ImportError(
                    "psycopg2-binary is required for PostgreSQL persistence. "
                    "Install with: pip install 'patchpr[postgres]'"
                ) from exc

            self._pg_dict_cursor_factory = RealDictCursor
            conn = psycopg2.connect(self.database_url)
            conn.autocommit = False
            self._conn = conn
            return conn

    def close(self) -> None:
        """Closes the underlying connection if open."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
                self._tx_depth = 0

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
    def transaction(self) -> Iterator[Transaction]:
        """Executes work inside an atomic transaction (with SAVEPOINT nesting)."""
        with self._lock:
            conn = self.connect()
            depth = self._tx_depth
            sp_name = f"sp_{depth}"

            if depth == 0:
                if self.backend == "sqlite":
                    self._execute_raw(conn, "BEGIN IMMEDIATE")
            else:
                self._execute_raw(conn, f"SAVEPOINT {sp_name}")

            self._tx_depth += 1
            try:
                yield Transaction(self, conn)
            except BaseException:
                self._tx_depth -= 1
                if depth == 0:
                    try:
                        if self._is_postgres_closed(conn):
                            self._conn = None
                        else:
                            conn.rollback()
                    except Exception:
                        self._conn = None
                else:
                    try:
                        self._execute_raw(conn, f"ROLLBACK TO SAVEPOINT {sp_name}")
                        self._execute_raw(conn, f"RELEASE SAVEPOINT {sp_name}")
                    except Exception:
                        if self._is_postgres_closed(conn):
                            self._conn = None
                            self._tx_depth = 0
                raise
            else:
                self._tx_depth -= 1
                if depth == 0:
                    conn.commit()
                else:
                    self._execute_raw(conn, f"RELEASE SAVEPOINT {sp_name}")
