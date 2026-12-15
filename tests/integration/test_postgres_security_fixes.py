"""Live PostgreSQL checks for the staging security fixes F-1, F-3 and F-4.

Opt-in: `pytest -m postgres_live` with PATCHPR_TEST_DATABASE_URL pointing at a disposable database
(its name must contain "test", and it must differ from DATABASE_URL). Every test works in its own
throwaway schema, dropped afterwards.
"""

from __future__ import annotations

import os
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest

from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import JobStatus
from patchpr.storage import migrations
from patchpr.storage.database import Database, Transaction
from patchpr.storage.repositories import (
    REPO_VERIFICATION_REJECTED,
    REPO_VERIFICATION_VERIFIED,
    JobRepository,
)

pytestmark = pytest.mark.postgres_live

# Concurrent threads stay below the default connection pool (10): every thread's exception is
# collected and fails the test, so a thread that died can never make a check pass vacuously.
_THREADS = 8


def _run_concurrently(targets) -> None:
    barrier = threading.Barrier(len(targets))
    errors: list[BaseException] = []

    def wrap(fn):
        def run():
            barrier.wait()
            try:
                fn()
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)
        return run

    threads = [threading.Thread(target=wrap(fn)) for fn in targets]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == [], errors


class _SchemaScopedDatabase(Database):
    def __init__(self, database_url: str, schema_name: str) -> None:
        super().__init__(database_url=database_url)
        self.schema_name = schema_name

    @contextmanager
    def transaction(self) -> Iterator[Transaction]:
        with super().transaction() as tx:
            if self._tx_depth == 1:
                tx.execute(f"SET LOCAL search_path TO {self.schema_name}")
            yield tx


@pytest.fixture()
def pg_db():
    url = os.environ.get("PATCHPR_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip("PATCHPR_TEST_DATABASE_URL is not set")
    if url == os.environ.get("DATABASE_URL", "").strip():
        pytest.fail("Refusing to run: PATCHPR_TEST_DATABASE_URL equals DATABASE_URL")
    if "test" not in url.rsplit("/", 1)[-1].lower():
        pytest.fail("Refusing to run: test database name must contain 'test'")
    schema = f"patchpr_test_{uuid.uuid4().hex[:10]}"
    admin = Database(database_url=url)
    with admin.transaction() as tx:
        tx.execute(f"CREATE SCHEMA {schema}")
    db = _SchemaScopedDatabase(url, schema)
    try:
        yield db
    finally:
        db.close()
        with admin.transaction() as tx:
            tx.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
        admin.close()


def test_f3_migration_redacts_legacy_test_cmd_rows_on_postgres(pg_db, monkeypatch):
    full = migrations.MIGRATIONS
    index = next(i for i, m in enumerate(full) if m.version.startswith("0010"))
    monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
    migrations.run_migrations(pg_db)
    secret = "ghp_" + "PgLegacy" + "A1b2C3d4E5f6G7h8I9j0K1"
    now = datetime.now(UTC)
    with pg_db.transaction() as tx:
        for job_id, cmd in (("l1", f"pytest --token {secret}"), ("l2", "pytest --api-key opaque9988zz"), ("l3", "pytest -q")):
            tx.execute(
                "INSERT INTO migration_jobs (id, repo_slug, old_spec_source, new_spec_source, status, test_cmd,"
                " created_at, updated_at) VALUES (?, 'acme/c', 'https://s/1', 'https://s/2', 'queued', ?, ?, ?)",
                (job_id, cmd, now, now))
    monkeypatch.setattr(migrations, "MIGRATIONS", full)
    assert any(v.startswith("0010") for v in migrations.run_migrations(pg_db))
    with pg_db.transaction() as tx:
        rows = {r["id"]: r["test_cmd"] for r in tx.fetchall("SELECT id, test_cmd FROM migration_jobs")}
    assert rows == {"l1": "pytest --token [REDACTED]", "l2": "pytest --api-key [REDACTED]", "l3": "pytest -q"}
    assert {j.id for j in JobManager(pg_db).list_jobs()} == {"l1", "l2", "l3"}


def test_f1_revocation_racing_enqueues_never_runs_a_job_on_postgres(pg_db):
    repo = JobRepository(pg_db)
    repo.init_schema()
    tenant = repo.create_tenant("A", slug="a", github_installation_id="1001")
    repo.create_tenant_repository(tenant["id"], "org-a/api", verification_status=REPO_VERIFICATION_VERIFIED)
    queue = JobQueue(repo)

    def enqueue(i):
        if repo.find_tenant_repository(tenant["id"], "org-a/api") is not None:  # what the API checks
            queue.enqueue_job(repo_slug="org-a/api", old_spec_source="https://spec.invalid/1",
                              new_spec_source="https://spec.invalid/2", tenant_id=tenant["id"],
                              installation_id="1001", delivery_id=f"race-{i}")

    def revoke():
        repo.revoke_tenant_repositories(tenant["id"], REPO_VERIFICATION_REJECTED, "installation removed")

    _run_concurrently([lambda i=i: enqueue(i) for i in range(_THREADS - 1)] + [revoke])
    calls: list[str] = []

    def runner(**_kw):
        calls.append("runner")
        raise AssertionError("must not run")

    worker = MigrationWorker(queue=queue, manager=JobManager(repo), runner=runner, worker_id="pg-w", sandbox_mode="docker")
    worker.manager.repository.load_tenant_credentials = lambda *a, **k: calls.append("credentials")  # type: ignore[method-assign]
    processed = 0
    while (done := worker.process_once()) is not None:
        processed += 1
        assert done.status == JobStatus.FAILED and done.error_stage == "ownership"
    assert calls == []
    with pg_db.transaction() as tx:
        assert processed == int(tx.fetchone("SELECT count(*) AS n FROM migration_jobs")["n"])


def _pg_job(repo, delivery):
    job, _ = JobQueue(repo).enqueue_job(repo_slug="acme/r", old_spec_source="https://spec.invalid/1",
                                        new_spec_source="https://spec.invalid/2", delivery_id=delivery,
                                        record_delivery=False)
    return job


def test_f4_concurrent_claims_and_retry_limit_on_postgres(pg_db):
    from datetime import timedelta

    repo = JobRepository(pg_db)
    repo.init_schema()
    ids = {_pg_job(repo, f"c{i}").id for i in range(6)}
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    got: list[str] = []
    lock = threading.Lock()

    def claim(i):
        job = JobQueue(repo).claim_next_job(f"w{i}", lease_seconds=10, now=t0, max_attempts=2)
        if job is not None:
            with lock:
                got.append(job.id)

    _run_concurrently([lambda i=i: claim(i) for i in range(_THREADS)])  # 8 claimers, 6 jobs
    assert sorted(got) == sorted(ids)
    # Every worker "crashed": leases expire twice more; the second recovery hits the limit.
    t1 = t0 + timedelta(seconds=11)
    while JobQueue(repo).claim_next_job("w-recover", lease_seconds=10, now=t1, max_attempts=2) is not None:
        pass
    t2 = t1 + timedelta(seconds=11)
    assert JobQueue(repo).claim_next_job("w-final", lease_seconds=10, now=t2, max_attempts=2) is None
    with pg_db.transaction() as tx:
        rows = tx.fetchall("SELECT status, error_stage, attempts FROM migration_jobs")
    assert {(r["status"], r["error_stage"], r["attempts"]) for r in rows} == {("failed", "retry_limit", 2)}


def test_f4_concurrent_reservations_and_zombie_fencing_on_postgres(pg_db):
    from patchpr.jobs.token_ledger import JobTokenLedger

    repo = JobRepository(pg_db)
    repo.init_schema()
    job = _pg_job(repo, "r1")
    claimed = JobQueue(repo).claim_next_job("w", lease_seconds=60, max_attempts=3)
    ledger = JobTokenLedger(repo, job.id, claimed.claim_token)
    results: list = []

    def reserve():
        results.append(ledger.reserve(3000, 10_000))

    _run_concurrently([reserve] * _THREADS)  # 8 x 3000 against 10 000: exactly 3 fit
    assert len(results) == _THREADS and sum(r is not None for r in results) == 3
    zombie = JobTokenLedger(repo, job.id, "stale-claim-token")
    assert zombie.reserve(1, 1_000_000) is None
    assert zombie.adjust(-500) == 8_500  # real usage settles even without the claim
    with pg_db.transaction() as tx:
        assert int(tx.fetchone("SELECT tokens_used FROM migration_jobs")["tokens_used"]) == 8_500


def test_f4_migration_backfills_attempts_on_postgres(pg_db, monkeypatch):
    full = migrations.MIGRATIONS
    index = next(i for i, m in enumerate(full) if m.version.startswith("0011"))
    monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
    migrations.run_migrations(pg_db)
    repo = JobRepository(pg_db)
    job = _pg_job(repo, "m1")
    with pg_db.transaction() as tx:
        for i in range(3):
            repo._append_event_tx(tx, job.id, "job_claimed", details={"worker_id": f"old{i}"},
                                  created_at=datetime.now(UTC))
    monkeypatch.setattr(migrations, "MIGRATIONS", full)
    migrations.run_migrations(pg_db)
    with pg_db.transaction() as tx:
        row = tx.fetchone("SELECT attempts, tokens_used FROM migration_jobs")
    assert int(row["attempts"]) == 3 and int(row["tokens_used"]) == 0


def test_n1_pool_saturation_waits_instead_of_failing_on_postgres(pg_db, monkeypatch):
    """8 concurrent transactions on a 2-connection pool: all succeed (they wait); a caller that
    cannot get a connection within PATCHPR_DB_POOL_TIMEOUT gets DatabaseBusyError, not PoolError."""
    from patchpr.storage.database import DatabaseBusyError

    small = _SchemaScopedDatabase(pg_db.database_url, pg_db.schema_name)
    small.max_pool_size = 2
    small._pg_slots = threading.BoundedSemaphore(2)
    try:
        def hold():
            with small.transaction() as tx:
                tx.fetchone("SELECT pg_sleep(0.1) AS slept")

        _run_concurrently([hold] * _THREADS)

        monkeypatch.setenv("PATCHPR_DB_POOL_TIMEOUT", "0.3")
        release = threading.Event()

        def occupy():
            with small.transaction() as tx:
                tx.fetchone("SELECT 1 AS one")
                release.wait(5)

        holders = [threading.Thread(target=occupy) for _ in range(2)]
        [t.start() for t in holders]
        import time as _time
        _time.sleep(0.2)
        try:
            with pytest.raises(DatabaseBusyError), small.transaction():
                pass
        finally:
            release.set()
            [t.join() for t in holders]
        with small.transaction() as tx:  # usable again once connections come back
            assert tx.fetchone("SELECT 1 AS one")["one"] == 1
    finally:
        small.close()


def test_sprint1_migration_0012_repository_test_cmd_on_postgres(pg_db, monkeypatch):
    full = migrations.MIGRATIONS
    index = next(i for i, m in enumerate(full) if m.version.startswith("0012"))
    monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
    migrations.run_migrations(pg_db)
    repo = JobRepository(pg_db)
    tenant = repo.create_tenant("A", slug="a", github_installation_id="1001")
    monkeypatch.setattr(migrations, "MIGRATIONS", full)
    assert migrations.run_migrations(pg_db)[0] == "0012_repository_test_cmd"
    with pg_db.transaction() as tx:
        full[index].apply(tx, pg_db.backend)  # idempotent re-run
    row = repo.create_tenant_repository(tenant["id"], "org-a/api", test_cmd="pytest -q")
    assert row["test_cmd"] == "pytest -q"
    assert repo.update_tenant_repository(tenant["id"], row["id"], {"test_cmd": None})["test_cmd"] is None


def test_sprint1_cancel_racing_claims_never_runs_a_cancelled_job_on_postgres(pg_db):
    repo = JobRepository(pg_db)
    repo.init_schema()
    queue = JobQueue(repo)
    manager = JobManager(repo)
    job, _ = queue.enqueue_job(repo_slug="org-a/api", old_spec_source="https://spec.invalid/1",
                               new_spec_source="https://spec.invalid/2", delivery_id="cancel-race")
    outcomes: list[str] = []

    def cancel():
        try:
            manager.cancel_job(job.id)
            outcomes.append("cancelled")
        except Exception as exc:  # noqa: BLE001 - InvalidJobTransitionError when the claim won
            outcomes.append(type(exc).__name__)

    def claim():
        if queue.claim_next_job("worker-race") is not None:
            outcomes.append("claimed")

    _run_concurrently([cancel, claim])
    final = manager.get_job(job.id).status
    if "cancelled" in outcomes:
        assert "claimed" not in outcomes and final == JobStatus.CANCELLED
    else:
        assert "claimed" in outcomes and final == JobStatus.RUNNING


def test_sprint2_migration_0013_more_byok_providers_on_postgres(pg_db, monkeypatch):
    import base64

    from patchpr.security.vault import KeyVault

    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    full = migrations.MIGRATIONS
    index = next(i for i, m in enumerate(full) if m.version.startswith("0013"))
    monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
    migrations.run_migrations(pg_db)
    repo, vault = JobRepository(pg_db), KeyVault()
    tenant = repo.create_tenant("A", slug="a", github_installation_id="1001")
    repo.save_tenant_provider_key(tenant["id"], "groq", "gsk_" + "PgSprint2" + "x" * 30, vault=vault)
    monkeypatch.setattr(migrations, "MIGRATIONS", full)
    assert migrations.run_migrations(pg_db)[0] == "0013_more_byok_providers"
    with pg_db.transaction() as tx:
        full[index].apply(tx, pg_db.backend)  # idempotent re-run
    for provider in ("openai", "anthropic", "openrouter"):
        repo.save_tenant_provider_key(tenant["id"], provider, f"sk-{provider}-pg-sprint2-fake-key-0001", vault=vault)
    assert repo.load_tenant_credentials(tenant["id"], vault).provider == "groq"
    with pytest.raises(Exception, match="check"), pg_db.transaction() as tx:  # noqa: B017 - driver-specific class
        tx.execute(
            "INSERT INTO tenant_provider_keys (id, tenant_id, provider, ciphertext, nonce, wrapped_dek, kek_version,"
            " last4, created_at) VALUES ('y', ?, 'foo', '\\x00', '\\x00', '\\x00', '1', 'abcd', now())",
            (tenant["id"],),
        )
