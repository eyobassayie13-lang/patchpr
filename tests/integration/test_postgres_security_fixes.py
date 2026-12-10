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
    barrier = threading.Barrier(9)

    def enqueue(i):
        barrier.wait()
        if repo.find_tenant_repository(tenant["id"], "org-a/api") is not None:  # what the API checks
            queue.enqueue_job(repo_slug="org-a/api", old_spec_source="https://spec.invalid/1",
                              new_spec_source="https://spec.invalid/2", tenant_id=tenant["id"],
                              installation_id="1001", delivery_id=f"race-{i}")

    def revoke():
        barrier.wait()
        repo.revoke_tenant_repositories(tenant["id"], REPO_VERIFICATION_REJECTED, "installation removed")

    threads = [threading.Thread(target=enqueue, args=(i,)) for i in range(8)] + [threading.Thread(target=revoke)]
    [t.start() for t in threads]
    [t.join() for t in threads]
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
