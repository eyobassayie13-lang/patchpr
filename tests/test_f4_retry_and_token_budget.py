"""F-4: bounded retries, and a token budget that retries and crashes cannot reset.

Staging finding F-4 (docs/staging-readiness.md): a job that crashed its worker was reclaimed after
every lease expiry with no limit, and each claim built a fresh in-memory TokenBudget, so
max_tokens_per_job did not bound a job's total spend.

Policy under test:
- Every claim increments migration_jobs.attempts atomically. A job that already used
  max_attempts claims is failed (stage `retry_limit`) instead of being run again. The explicit
  retry endpoint is bounded by the same limit.
- Token use is persisted in migration_jobs.tokens_used. Before each AI call its worst case
  (prompt + output cap) is reserved with one atomic, claim-fenced UPDATE that cannot exceed the
  limit; afterwards it is settled to actual use. A crash between the two leaves the reservation
  charged (over-count, never under-count). A new claim starts from the persisted total.
"""

from __future__ import annotations

import base64
import os
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.budget import MIN_OUTPUT_TOKENS, TokenBudgetExceededError
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.token_ledger import JobTokenLedger
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import GitHubMigrationResult, GitHubRunStatus, JobStatus
from patchpr.security.vault import KeyVault
from patchpr.storage import migrations
from patchpr.storage.database import Database
from patchpr.storage.repositories import REPO_VERIFICATION_VERIFIED, JobRepository

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ADMIN = "admin_f4_" + "0" * 16


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    db = Database(db_path=tmp_path / "f4.db")
    repo = JobRepository(db)
    repo.init_schema()
    vault = KeyVault()
    tenant = repo.create_tenant("T", slug="t", github_installation_id="4004", max_tokens_per_job=10_000)
    repo.save_tenant_provider_key(tenant["id"], "groq", "gsk_fake_tenant_key_" + "0" * 12, vault=vault)
    repo.create_tenant_repository(tenant["id"], "acme/r", verification_status=REPO_VERIFICATION_VERIFIED)
    yield {"db": db, "repo": repo, "vault": vault, "tenant": tenant, "queue": JobQueue(repo)}
    db.close()


def _enqueue(env, delivery="d1", tenant=True):
    job, _ = env["queue"].enqueue_job(
        repo_slug="acme/r", old_spec_source="https://spec.invalid/1", new_spec_source="https://spec.invalid/2",
        tenant_id=env["tenant"]["id"] if tenant else None, installation_id="4004" if tenant else None,
        delivery_id=delivery, record_delivery=False)
    return job


def _row(env, job_id):
    with env["db"].transaction() as tx:
        return tx.fetchone("SELECT status, error_stage, attempts, tokens_used FROM migration_jobs WHERE id = ?", (job_id,))


def _worker(env, runner, **kw):
    return MigrationWorker(queue=env["queue"], manager=JobManager(env["repo"]), runner=runner, worker_id=kw.pop("worker_id", "w"),
                           sandbox_mode="docker", vault=env["vault"], **kw)


# --- Bounded retries ----------------------------------------------------------------------------

def test_repeated_worker_crashes_end_in_retry_limit(env):
    job = _enqueue(env)
    t = T0
    for attempt in (1, 2, 3):
        claimed = env["queue"].claim_next_job(f"crashing-{attempt}", lease_seconds=10, now=t, max_attempts=3)
        assert claimed is not None and claimed.id == job.id
        assert _row(env, job.id)["attempts"] == attempt
        t += timedelta(seconds=11)  # the worker died; its lease expires
    assert env["queue"].claim_next_job("w4", lease_seconds=10, now=t, max_attempts=3) is None
    row = _row(env, job.id)
    assert row["status"] == "failed" and row["error_stage"] == "retry_limit" and row["attempts"] == 3
    events = [e.event_type for e in JobManager(env["repo"]).get_job_events(job.id)]
    assert events.count("job_claimed") == 3 and events[-1] == "job_failed"


def test_worker_never_runs_a_job_past_the_limit(env):
    job = _enqueue(env)
    for i in range(2):
        env["queue"].claim_next_job(f"c{i}", lease_seconds=10, now=T0 + timedelta(seconds=20 * i), max_attempts=2)
    calls: list[str] = []
    worker = _worker(env, lambda **_k: calls.append("runner"), max_attempts=2)
    assert worker.process_once(now=T0 + timedelta(seconds=100)) is None
    assert calls == [] and _row(env, job.id)["error_stage"] == "retry_limit"


def test_limit_failure_does_not_block_other_jobs(env):
    stuck = _enqueue(env, "stuck")
    for i in range(2):
        env["queue"].claim_next_job(f"c{i}", lease_seconds=10, now=T0 + timedelta(seconds=20 * i), max_attempts=2)
    fresh = _enqueue(env, "fresh")
    claimed = env["queue"].claim_next_job("w", lease_seconds=10, now=T0 + timedelta(seconds=100), max_attempts=2)
    assert claimed is not None and claimed.id == fresh.id
    assert _row(env, stuck.id)["error_stage"] == "retry_limit"


def test_lease_recovery_below_the_limit_still_works(env):
    job = _enqueue(env)
    env["queue"].claim_next_job("dead", lease_seconds=10, now=T0, max_attempts=3)
    recovered = env["queue"].claim_next_job("alive", lease_seconds=10, now=T0 + timedelta(seconds=11), max_attempts=3)
    assert recovered.id == job.id and recovered.claimed_by == "alive" and recovered.attempts == 2


def test_explicit_retry_is_bounded_and_keeps_token_usage(env, tmp_path):
    app = create_app(db=env["db"], webhook_secret="w" * 20, api_key=ADMIN)
    job = _enqueue(env, tenant=False)
    auth = {"Authorization": f"Bearer {ADMIN}"}
    with TestClient(app) as client:
        for i in range(3):
            claimed = env["queue"].claim_next_job("w", lease_seconds=10, now=T0 + timedelta(seconds=20 * i), max_attempts=3)
            JobManager(env["repo"]).mark_failed(claimed.id, stage="clone", error_message="transient")
            with env["db"].transaction() as tx:
                tx.execute("UPDATE migration_jobs SET tokens_used = tokens_used + 1000 WHERE id = ?", (job.id,))
            resp = client.post(f"/jobs/{job.id}/retry", headers=auth)
            if i < 2:
                assert resp.status_code == 202, resp.text
                assert resp.json()["tokens_used"] == 1000 * (i + 1)  # a retry never resets usage
            else:
                assert resp.status_code == 409 and "retry limit" in resp.json()["detail"]
    assert _row(env, job.id)["status"] == "failed"


# --- Persistent, crash-safe token accounting ---------------------------------------------------

def _budget_for(env, job, worker_id="w"):
    """The budget the worker attaches to the job's credentials for this claim."""
    worker = _worker(env, lambda **_k: None, worker_id=worker_id)
    creds = env["repo"].load_tenant_credentials(env["tenant"]["id"], env["vault"])
    return worker._with_token_budget(job, creds).token_budget


def test_reservation_survives_a_crash_and_is_not_reset_by_reclaim(env):
    job = _enqueue(env)
    first = env["queue"].claim_next_job("w1", lease_seconds=10, now=T0, max_attempts=3)
    budget = _budget_for(env, first)
    cap = budget.output_cap(1000, 8192)  # reserved: 1000 + 8192 = 9192, then the worker dies
    assert cap == 8192 and _row(env, job.id)["tokens_used"] == 9192
    second = env["queue"].claim_next_job("w2", lease_seconds=10, now=T0 + timedelta(seconds=11), max_attempts=3)
    fresh = _budget_for(env, second, "w2")
    assert fresh.used == 9192 and fresh.remaining == 808
    with pytest.raises(TokenBudgetExceededError):
        fresh.output_cap(1000, 8192)  # 808 left cannot cover a 1000-token prompt


def test_partial_execution_then_retry_continues_from_persisted_usage(env):
    job = _enqueue(env)
    claimed = env["queue"].claim_next_job("w1", lease_seconds=60, now=T0, max_attempts=3)
    budget = _budget_for(env, claimed)
    budget.output_cap(1000, 8192)
    budget.charge(6000)  # settled to the provider-reported usage
    assert _row(env, job.id)["tokens_used"] == 6000
    JobManager(env["repo"]).mark_failed(job.id, stage="migration", error_message="boom")
    JobManager(env["repo"]).requeue_job(job.id)
    again = env["queue"].claim_next_job("w2", lease_seconds=60, now=T0 + timedelta(seconds=5), max_attempts=3)
    budget2 = _budget_for(env, again, "w2")
    assert budget2.used == 6000
    assert budget2.output_cap(1000, 8192) == 3000  # only what is left of 10 000


def test_failed_provider_request_is_refunded(env):
    job = _enqueue(env)
    claimed = env["queue"].claim_next_job("w1", lease_seconds=60, now=T0, max_attempts=3)
    budget = _budget_for(env, claimed)
    budget.output_cap(500, 2000)
    budget.release()  # provider answered with an HTTP error: nothing was billed
    assert _row(env, job.id)["tokens_used"] == 0 and budget.used == 0


def test_job_whose_budget_is_spent_ends_without_running(env):
    job = _enqueue(env)
    with env["db"].transaction() as tx:
        tx.execute("UPDATE migration_jobs SET tokens_used = ? WHERE id = ?", (10_000 - MIN_OUTPUT_TOKENS + 1, job.id))
    calls: list[str] = []
    done = _worker(env, lambda **_k: calls.append("runner")).process_once(now=T0)
    assert calls == [] and done.status == JobStatus.FAILED and done.error_stage == "token_budget"


def test_worker_run_persists_usage_and_metrics_count_only_this_claim(env):
    job = _enqueue(env)
    with env["db"].transaction() as tx:
        tx.execute("UPDATE migration_jobs SET tokens_used = 2000 WHERE id = ?", (job.id,))

    def runner(**kwargs):
        b = kwargs["creds"].token_budget
        b.output_cap(100, 1000)
        b.charge(700)
        return GitHubMigrationResult(repo_slug="acme/r", base_branch="main", status=GitHubRunStatus.NO_CHANGES)

    from patchpr.observability.metrics import METRICS

    before = METRICS.ai_tokens.value(tenant=env["tenant"]["id"])
    _worker(env, runner).process_once(now=T0)
    assert _row(env, job.id)["tokens_used"] == 2700
    assert METRICS.ai_tokens.value(tenant=env["tenant"]["id"]) == before + 700


# --- Concurrency --------------------------------------------------------------------------------

def test_concurrent_claims_claim_each_job_once(env):
    ids = {_enqueue(env, f"c{i}").id for i in range(6)}
    got: list[str] = []
    lock = threading.Lock()
    barrier = threading.Barrier(10)

    def claim(i):
        barrier.wait()
        job = env["queue"].claim_next_job(f"w{i}", lease_seconds=60, now=T0, max_attempts=3)
        if job is not None:
            with lock:
                got.append(job.id)

    threads = [threading.Thread(target=claim, args=(i,)) for i in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(got) == sorted(ids)
    with env["db"].transaction() as tx:
        assert {r["attempts"] for r in tx.fetchall("SELECT attempts FROM migration_jobs")} == {1}


def test_concurrent_reservations_never_exceed_the_limit(env):
    job = _enqueue(env)
    claimed = env["queue"].claim_next_job("w", lease_seconds=60, now=T0, max_attempts=3)
    ledger = JobTokenLedger(env["repo"], job.id, claimed.claim_token)
    results: list[int | None] = []
    barrier = threading.Barrier(16)

    def reserve():
        barrier.wait()
        results.append(ledger.reserve(1000, 10_000))

    threads = [threading.Thread(target=reserve) for _ in range(16)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(r is not None for r in results) == 10
    assert _row(env, job.id)["tokens_used"] == 10_000


def test_zombie_worker_cannot_reserve_after_its_lease_was_reclaimed(env):
    job = _enqueue(env)
    first = env["queue"].claim_next_job("zombie", lease_seconds=10, now=T0, max_attempts=3)
    zombie_budget = _budget_for(env, first, "zombie")
    env["queue"].claim_next_job("new", lease_seconds=10, now=T0 + timedelta(seconds=11), max_attempts=3)
    with pytest.raises(TokenBudgetExceededError):
        zombie_budget.output_cap(100, 1000)
    assert _row(env, job.id)["tokens_used"] == 0


def test_zombie_settlement_is_still_counted(env):
    """Tokens a zombie really spent are recorded even though it lost the lease."""
    job = _enqueue(env)
    first = env["queue"].claim_next_job("zombie", lease_seconds=10, now=T0, max_attempts=3)
    zombie_budget = _budget_for(env, first, "zombie")
    zombie_budget.output_cap(100, 1000)  # reserved 1100 while it still held the lease
    env["queue"].claim_next_job("new", lease_seconds=10, now=T0 + timedelta(seconds=11), max_attempts=3)
    zombie_budget.charge(1500)  # provider reported more than reserved
    assert _row(env, job.id)["tokens_used"] == 1500


# --- Migration ----------------------------------------------------------------------------------

def test_migration_backfills_attempts_from_claim_history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = Database(db_path=tmp_path / "f4m.db")
    try:
        full = migrations.MIGRATIONS
        index = next(i for i, m in enumerate(full) if m.version.startswith("0011"))
        monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
        migrations.run_migrations(db)
        repo = JobRepository(db)
        queue = JobQueue(repo)
        job, _ = queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://s/1", new_spec_source="https://s/2",
                                   record_delivery=False)
        with db.transaction() as tx:  # four claims recorded by an older worker, before the column existed
            tx.execute("UPDATE migration_jobs SET status = 'running', lease_expires_at = ? WHERE id = ?",
                       ("2026-12-01T12:01:00+00:00", job.id))
            for i in range(4):
                repo._append_event_tx(tx, job.id, "job_claimed", details={"worker_id": f"old{i}"},
                                      created_at=T0 + timedelta(seconds=20 * i))
        monkeypatch.setattr(migrations, "MIGRATIONS", full)
        migrations.run_migrations(db)
        with db.transaction() as tx:
            row = tx.fetchone("SELECT attempts, tokens_used FROM migration_jobs WHERE id = ?", (job.id,))
        assert row["attempts"] == 4 and row["tokens_used"] == 0
        # Already past the default limit of 3: the next claim fails it instead of running it.
        assert queue.claim_next_job("w9", lease_seconds=10, now=T0 + timedelta(seconds=200), max_attempts=3) is None
    finally:
        db.close()
