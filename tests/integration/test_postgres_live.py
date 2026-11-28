"""Live PostgreSQL integration tests (opt-in via `pytest -m postgres_live` + PATCHPR_TEST_DATABASE_URL)."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import os
import re
from typing import Iterator, Optional
from urllib.parse import unquote, urlsplit
import uuid

import pytest

from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.storage.database import Database, Transaction, normalize_postgres_url
from patchpr.storage.repositories import MAX_SPEC_SNAPSHOT_BYTES, JobRepository

pytestmark = pytest.mark.postgres_live

_SCHEMA_NAME_RE = re.compile(r"\Apatchpr_test_[0-9a-f]+\Z")


def _extract_pg_dbname(dsn: str) -> str:
    if "://" in dsn:
        return unquote(urlsplit(dsn).path).lstrip("/").split("/", 1)[0]
    match = re.search(r"(?:^|\s)dbname=(?:'([^']*)'|\"([^\"]*)\"|(\S+))", dsn)
    if match:
        return next((grp for grp in match.groups() if grp is not None), "")
    return ""


def _pg_target_identity(dsn: str) -> Optional[tuple[str, str, int, str]]:
    if "://" not in dsn:
        return None
    parts = urlsplit(dsn)
    scheme = (
        "postgresql"
        if parts.scheme in ("postgres", "postgresql", "postgresql+psycopg2")
        else parts.scheme
    )
    host = (parts.hostname or "").lower()
    port = parts.port or 5432
    dbname = unquote(parts.path).lstrip("/").split("/", 1)[0]
    return scheme, host, port, dbname


def validate_test_database_url(
    test_url: str,
    *,
    prod_url: Optional[str] = None,
    confirm_disposable: bool = False,
) -> str:
    """Fails closed if test DB matches DATABASE_URL or lacks disposable test DB confirmation."""
    cleaned_test = test_url.strip()
    if not cleaned_test:
        raise ValueError("PATCHPR_TEST_DATABASE_URL must be non-empty")

    cleaned_prod = (
        os.environ.get("DATABASE_URL", "").strip()
        if prod_url is None
        else prod_url.strip()
    )
    if cleaned_prod:
        if cleaned_test == cleaned_prod or (
            normalize_postgres_url(cleaned_test) == normalize_postgres_url(cleaned_prod)
        ):
            raise RuntimeError(
                "Refusing to run live Postgres tests: PATCHPR_TEST_DATABASE_URL matches DATABASE_URL."
            )
        test_id = _pg_target_identity(cleaned_test)
        prod_id = _pg_target_identity(cleaned_prod)
        if test_id is not None and prod_id is not None and test_id == prod_id:
            raise RuntimeError(
                "Refusing to run live Postgres tests: PATCHPR_TEST_DATABASE_URL targets the same database as DATABASE_URL."
            )

    dbname = _extract_pg_dbname(cleaned_test)
    if "test" not in dbname.lower() and not confirm_disposable:
        raise RuntimeError(
            f"Refusing to run live Postgres tests against database '{dbname or '<unknown>'}': "
            "target database name must contain 'test' (case-insensitive) or set "
            "PATCHPR_CONFIRM_DISPOSABLE_TEST_DB=1."
        )
    return cleaned_test


def _get_test_db_url() -> str:
    url = os.environ.get("PATCHPR_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip("PATCHPR_TEST_DATABASE_URL is not set")
    confirm = os.environ.get("PATCHPR_CONFIRM_DISPOSABLE_TEST_DB", "").strip() == "1"
    return validate_test_database_url(url, confirm_disposable=confirm)


class _SchemaScopedDatabase(Database):
    """Database wrapper pinning every top-level transaction to an isolated test schema."""

    def __init__(self, database_url: str, schema_name: str) -> None:
        super().__init__(database_url=database_url)
        if not _SCHEMA_NAME_RE.fullmatch(schema_name):
            raise ValueError(f"Unsafe test schema name: {schema_name!r}")
        self.schema_name = schema_name

    @contextmanager
    def transaction(self) -> Iterator[Transaction]:
        with super().transaction() as tx:
            # SET LOCAL scopes search_path cleanly on both direct Postgres and pooled connections.
            if self._tx_depth == 1:
                tx.execute(f"SET LOCAL search_path TO {self.schema_name}")
            yield tx


def test_postgres_live_skip_locked_dedup_rollback_and_lease_recovery():
    """Tests real Postgres SKIP LOCKED concurrency, delivery uniqueness, rollback, lease recovery, and snapshots."""
    db_url = _get_test_db_url()
    run_tag = uuid.uuid4().hex[:10]
    schema_name = f"patchpr_test_{run_tag}"

    admin_db = Database(database_url=db_url)
    with admin_db.transaction() as tx:
        tx.execute(f"CREATE SCHEMA {schema_name}")

    db = _SchemaScopedDatabase(database_url=db_url, schema_name=schema_name)
    try:
        repo = JobRepository(db)
        repo.init_schema()
        repo.init_schema()  # Idempotent schema upgrade check
        queue = JobQueue(repo)
        manager = JobManager(repo)

        # 1. Concurrent SKIP LOCKED worker claiming across 4 independent DB connections/threads
        expected_ids: set[str] = set()
        for idx in range(10):
            job, is_dup = queue.enqueue_job(
                repo_slug=f"acme/pg-concurrent-{run_tag}",
                old_spec_source=f"https://example.com/{run_tag}/v1_{idx}.yaml",
                new_spec_source=f"https://example.com/{run_tag}/v2_{idx}.yaml",
                old_commit_sha=f"before-{idx}",
                commit_sha=f"after-{idx}",
            )
            assert is_dup is False
            expected_ids.add(job.id)

        def claim_loop(worker_name: str) -> list[str]:
            worker_db = _SchemaScopedDatabase(database_url=db_url, schema_name=schema_name)
            try:
                worker_queue = JobQueue(JobRepository(worker_db))
                claimed: list[str] = []
                while True:
                    claimed_job = worker_queue.claim_next_job(worker_name, lease_seconds=120)
                    if claimed_job is None:
                        break
                    claimed.append(claimed_job.id)
                return claimed
            finally:
                worker_db.close()

        with ThreadPoolExecutor(max_workers=4) as pool:
            batches = list(pool.map(claim_loop, [f"pg-w-{run_tag}-{i}" for i in range(4)]))

        all_claimed = [jid for batch in batches for jid in batch]
        assert len(all_claimed) == len(expected_ids)
        assert set(all_claimed) == expected_ids

        # 2. Duplicate delivery ID uniqueness
        dup_delivery_id = f"pg-deliv-{run_tag}"
        j1, d1 = manager.enqueue_job(
            repo_slug=f"acme/pg-dup-{run_tag}",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            delivery_id=dup_delivery_id,
            old_commit_sha="sha-before",
            commit_sha="sha-after",
        )
        j2, d2 = manager.enqueue_job(
            repo_slug=f"acme/pg-dup-{run_tag}",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            delivery_id=dup_delivery_id,
        )
        assert d1 is False
        assert d2 is True
        assert j2.id == j1.id
        assert j1.old_commit_sha == "sha-before"

        # 3. Transaction rollback test
        rollback_delivery = f"pg-rollback-{run_tag}"
        with pytest.raises(RuntimeError, match="force rollback"):
            with db.transaction() as tx:
                tx.execute(
                    """
                    INSERT INTO webhook_deliveries (
                        delivery_id, event_type, payload_summary, outcome, received_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        rollback_delivery,
                        "push",
                        "{}",
                        "accepted",
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                raise RuntimeError("force rollback")
        assert repo.get_webhook_delivery(rollback_delivery) is None

        # 4. Expired lease recovery + spec snapshots persistence
        # Drain dup job first so isolated test schema queue contains only our lease recovery job
        claimed_dup = queue.claim_next_job(f"pg-drain-{run_tag}")
        assert claimed_dup is not None and claimed_dup.id == j1.id

        lease_job, _ = queue.enqueue_job(
            repo_slug=f"acme/pg-lease-{run_tag}",
            old_spec_source="https://example.com/lease_v1.yaml",
            new_spec_source="https://example.com/lease_v2.yaml",
        )

        t0 = datetime(2026, 11, 29, 0, 0, 0, tzinfo=timezone.utc)
        c1 = queue.claim_next_job("pg-crashed", lease_seconds=30, now=t0)
        assert c1 is not None and c1.id == lease_job.id

        # Not expired yet
        assert queue.claim_next_job("pg-healthy", lease_seconds=30, now=t0 + timedelta(seconds=10)) is None

        # Expired -> recovered by second worker
        c2 = queue.claim_next_job("pg-healthy", lease_seconds=120, now=t0 + timedelta(seconds=31))
        assert c2 is not None and c2.id == lease_job.id
        assert c2.claimed_by == "pg-healthy"
        events = manager.get_job_events(lease_job.id)
        assert events[-1].event_type == "job_claimed"
        assert events[-1].details.get("recovered") is True
        assert events[-1].details.get("previous_claimed_by") == "pg-crashed"

        # Spec snapshots (normal + >5MB cap)
        small_snap = manager.save_spec_snapshot(
            content_text="openapi: 3.0.3\ninfo:\n  title: PG\n  version: '1'\npaths: {}\n",
            source_url="https://example.com/pg.yaml",
        )
        assert small_snap.content_text is not None

        oversized = "y" * (MAX_SPEC_SNAPSHOT_BYTES + 64)
        big_snap = manager.save_spec_snapshot(
            content_text=oversized,
            source_url="https://example.com/big_pg.yaml",
        )
        assert big_snap.content_text is None
    finally:
        db.close()
        try:
            with admin_db.transaction() as tx:
                tx.execute(f"DROP SCHEMA IF EXISTS {schema_name} CASCADE")
        finally:
            admin_db.close()
