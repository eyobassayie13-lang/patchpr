"""Live PostgreSQL integration tests (opt-in via `pytest -m postgres_live` + PATCHPR_TEST_DATABASE_URL)."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
import uuid

import pytest

from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.models import JobStatus
from patchpr.storage.database import Database
from patchpr.storage.repositories import MAX_SPEC_SNAPSHOT_BYTES, JobRepository

pytestmark = pytest.mark.postgres_live


def _get_test_db_url() -> str:
    url = os.environ.get("PATCHPR_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip("PATCHPR_TEST_DATABASE_URL is not set")
    return url


def _cleanup_test_records(db: Database, job_ids: list[str], delivery_ids: list[str], snapshot_shas: list[str]) -> None:
    with db.transaction() as tx:
        for jid in job_ids:
            tx.execute("DELETE FROM migration_jobs WHERE id = ?", (jid,))
        for did in delivery_ids:
            tx.execute("DELETE FROM webhook_deliveries WHERE delivery_id = ?", (did,))
        for sha in snapshot_shas:
            tx.execute("DELETE FROM spec_snapshots WHERE sha256 = ?", (sha,))


def test_postgres_live_skip_locked_dedup_rollback_and_lease_recovery():
    """Tests real Postgres SKIP LOCKED concurrency, delivery uniqueness, rollback, lease recovery, and snapshots."""
    db_url = _get_test_db_url()
    run_tag = uuid.uuid4().hex[:10]
    created_job_ids: list[str] = []
    created_delivery_ids: list[str] = []
    created_snapshot_shas: list[str] = []

    db = Database(database_url=db_url)
    repo = JobRepository(db)
    repo.init_schema()
    repo.init_schema()  # Idempotent schema upgrade check
    queue = JobQueue(repo)
    manager = JobManager(repo)

    try:
        # Clear any stray pre-existing queued rows in the test DB before concurrent claim test
        with db.transaction() as tx:
            tx.execute(
                "DELETE FROM migration_jobs WHERE status IN (?, ?)",
                (JobStatus.QUEUED.value, JobStatus.RUNNING.value),
            )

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
            created_job_ids.append(job.id)

        def claim_loop(worker_name: str) -> list[str]:
            worker_db = Database(database_url=db_url)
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
        created_delivery_ids.append(dup_delivery_id)
        j1, d1 = manager.enqueue_job(
            repo_slug=f"acme/pg-dup-{run_tag}",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            delivery_id=dup_delivery_id,
            old_commit_sha="sha-before",
            commit_sha="sha-after",
        )
        created_job_ids.append(j1.id)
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
        # Drain dup job first so queue contains only our lease recovery job
        claimed_dup = queue.claim_next_job(f"pg-drain-{run_tag}")
        assert claimed_dup is not None and claimed_dup.id == j1.id

        lease_job, _ = queue.enqueue_job(
            repo_slug=f"acme/pg-lease-{run_tag}",
            old_spec_source="https://example.com/lease_v1.yaml",
            new_spec_source="https://example.com/lease_v2.yaml",
        )
        created_job_ids.append(lease_job.id)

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
        created_snapshot_shas.append(small_snap.sha256)
        assert small_snap.content_text is not None

        oversized = "y" * (MAX_SPEC_SNAPSHOT_BYTES + 64)
        big_snap = manager.save_spec_snapshot(
            content_text=oversized,
            source_url="https://example.com/big_pg.yaml",
        )
        created_snapshot_shas.append(big_snap.sha256)
        assert big_snap.content_text is None
    finally:
        _cleanup_test_records(db, created_job_ids, created_delivery_ids, created_snapshot_shas)
        db.close()
