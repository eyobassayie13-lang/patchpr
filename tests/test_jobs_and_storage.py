"""Offline tests for Milestone 2C-1: storage, job manager, queue, and worker."""

import ast
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import subprocess
import sys
import types
from unittest.mock import MagicMock

import pytest

from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker, main as worker_main
from patchpr.models import (
    BreakingChange,
    ChangeType,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    MigrationResult,
    PatchEdit,
)
from patchpr.storage.database import Database, normalize_postgres_url
from patchpr.storage.repositories import JobRepository


def _setup_sqlite(tmp_path: Path, filename: str = "patchpr.db") -> tuple[Database, JobRepository, JobQueue, JobManager]:
    db_file = tmp_path / filename
    db = Database(db_path=db_file)
    repo = JobRepository(db)
    repo.init_schema()
    return db, repo, JobQueue(repo), JobManager(repo)


def _sample_migration_result() -> MigrationResult:
    return MigrationResult(
        changes=[
            BreakingChange(
                change_type=ChangeType.ENDPOINT_REMOVED,
                method="GET",
                path="/v1/users",
                summary="Endpoint removed in v2",
            )
        ],
        targets_found=1,
        edits_applied=[
            PatchEdit(
                file_path="client.py",
                search_block="/v1/users",
                replace_block="/v2/users",
            )
        ],
        verification_passed=True,
        verification_output="1 passed",
        unified_diff="--- a/client.py\n+++ b/client.py\n",
    )


def test_delivery_deduplication_creates_at_most_one_job(tmp_path: Path):
    """Repeated delivery_id returns existing job with is_duplicate=True and one DB row."""
    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        job1, dup1 = queue.enqueue_job(
            repo_slug="acme/sample-repo",
            base_branch="main",
            old_spec_source="specs/v1.yaml",
            new_spec_source="specs/v2.yaml",
            commit_sha="abc123",
            delivery_id="gh-delivery-001",
            event_type="push",
            payload_summary={"ref": "refs/heads/main"},
        )
        assert dup1 is False
        assert job1.status == JobStatus.QUEUED
        assert job1.delivery_id == "gh-delivery-001"

        # Duplicate delivery ID (e.g. GitHub retry)
        job2, dup2 = manager.enqueue_job(
            repo_slug="acme/sample-repo",
            base_branch="main",
            old_spec_source="specs/v1.yaml",
            new_spec_source="specs/v2.yaml",
            commit_sha="abc123",
            delivery_id="gh-delivery-001",
            event_type="push",
            payload_summary={"ref": "refs/heads/main"},
        )
        assert dup2 is True
        assert job2.id == job1.id

        # Manual jobs with delivery_id=None must NOT conflict with each other
        manual1, mdup1 = manager.enqueue_job(
            repo_slug="acme/sample-repo",
            base_branch="main",
            old_spec_source="v1.yaml",
            new_spec_source="v2.yaml",
            delivery_id=None,
        )
        manual2, mdup2 = manager.enqueue_job(
            repo_slug="acme/sample-repo",
            base_branch="main",
            old_spec_source="v1.yaml",
            new_spec_source="v2.yaml",
            delivery_id=None,
        )
        assert mdup1 is False
        assert mdup2 is False
        assert manual1.id != manual2.id

        # Verify SQLite row counts directly
        conn = sqlite3.connect(str(tmp_path / "patchpr.db"))
        try:
            deliveries_count = conn.execute("SELECT COUNT(*) FROM webhook_deliveries").fetchone()[0]
            jobs_count = conn.execute(
                "SELECT COUNT(*) FROM migration_jobs WHERE delivery_id = ?",
                ("gh-delivery-001",),
            ).fetchone()[0]
            assert deliveries_count == 1
            assert jobs_count == 1
        finally:
            conn.close()
    finally:
        db.close()


def test_worker_claims_and_processes_pr_created_lifecycle(tmp_path: Path):
    """Verifies append-only job_events trail (queued -> running -> verified -> pr_created) and pull_requests row."""
    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        job, _ = queue.enqueue_job(
            repo_slug="acme/client-repo",
            base_branch="main",
            old_spec_source="old.yaml",
            new_spec_source="new.yaml",
            delivery_id="deliv-pr-1",
        )

        seen_calls: list[dict] = []

        def fake_runner(
            old_spec_source: str,
            new_spec_source: str,
            repo_slug: str,
            base_branch: str | None = None,
            branch_name_override: str | None = None,
        ) -> GitHubMigrationResult:
            seen_calls.append(
                {
                    "old": old_spec_source,
                    "new": new_spec_source,
                    "repo": repo_slug,
                    "base": base_branch,
                    "branch": branch_name_override,
                }
            )
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=base_branch or "main",
                base_commit_sha="deadbeef1234",
                migration_branch=branch_name_override or "patchpr/api-migration-123",
                status=GitHubRunStatus.PR_CREATED,
                pr_url="https://github.com/acme/client-repo/pull/77",
                pr_number=77,
                migration_result=_sample_migration_result(),
            )

        worker = MigrationWorker(queue=queue, manager=manager, runner=fake_runner, worker_id="worker-a", sandbox_mode="local")
        processed = worker.process_once()

        assert processed is not None
        assert processed.id == job.id
        assert processed.status == JobStatus.PR_CREATED
        assert processed.commit_sha == "deadbeef1234"
        assert processed.claimed_by == "worker-a"
        assert processed.lease_expires_at is None
        assert len(seen_calls) == 1
        assert seen_calls[0]["branch"] == f"patchpr/api-migration-{job.id[:8]}"

        # Verify exact append-only audit trail
        events = manager.get_job_events(job.id)
        assert [e.event_type for e in events] == [
            "job_created",
            "job_queued",
            "job_claimed",
            "job_verified",
            "pr_created",
        ]
        assert [e.details["status"] for e in events] == [
            "pending",
            "queued",
            "running",
            "verified",
            "pr_created",
        ]
        assert events[3].details["verification_passed"] is True
        assert events[3].details["modified_files"] == ["client.py"]
        assert events[4].details["github_pr_url"] == "https://github.com/acme/client-repo/pull/77"

        # Verify pull_requests row
        pr_record = manager.get_pull_request(job.id)
        assert pr_record is not None
        assert pr_record.job_id == job.id
        assert pr_record.github_pr_url == "https://github.com/acme/client-repo/pull/77"
        assert pr_record.pr_number == 77
        assert pr_record.branch_name == f"patchpr/api-migration-{job.id[:8]}"
        assert pr_record.status == "open"

        # Empty queue returns None
        assert worker.process_once() is None
    finally:
        db.close()


def test_verified_preserved_when_github_push_or_pr_fails(tmp_path: Path):
    """VERIFIED_PUSH_FAILED and PUSHED_PR_FAILED record verified event before failing."""
    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        # Case 1: VERIFIED_PUSH_FAILED
        job_push, _ = queue.enqueue_job(
            repo_slug="acme/repo",
            base_branch="main",
            old_spec_source="v1.yaml",
            new_spec_source="v2.yaml",
        )

        def push_fail_runner(old_spec_source, new_spec_source, repo_slug, base_branch=None):
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=base_branch or "main",
                base_commit_sha="sha-push-fail",
                status=GitHubRunStatus.VERIFIED_PUSH_FAILED,
                error_stage="push",
                error_message="remote rejected branch push",
                migration_result=_sample_migration_result(),
            )

        worker_push = MigrationWorker(queue=queue, manager=manager, runner=push_fail_runner, worker_id="w-push", sandbox_mode="local")
        res_push = worker_push.process_once()

        assert res_push is not None
        assert res_push.status == JobStatus.FAILED
        assert res_push.error_stage == "push"
        assert res_push.error_message == "remote rejected branch push"
        assert res_push.commit_sha == "sha-push-fail"
        assert manager.get_pull_request(job_push.id) is None

        push_events = manager.get_job_events(job_push.id)
        assert [e.event_type for e in push_events] == [
            "job_created",
            "job_queued",
            "job_claimed",
            "job_verified",
            "job_failed",
        ]
        assert push_events[3].details["status"] == "verified"
        assert push_events[4].details["status"] == "failed"
        assert push_events[4].details["error_stage"] == "push"

        # Case 2: PUSHED_PR_FAILED
        job_pr, _ = queue.enqueue_job(
            repo_slug="acme/repo",
            base_branch="main",
            old_spec_source="v1.yaml",
            new_spec_source="v2.yaml",
        )

        def pr_fail_runner(old_spec_source, new_spec_source, repo_slug, base_branch=None):
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=base_branch or "main",
                base_commit_sha="sha-pr-fail",
                migration_branch="patchpr/api-migration-xyz",
                status=GitHubRunStatus.PUSHED_PR_FAILED,
                error_stage="pull_request",
                error_message="HTTP 422 from GitHub API",
                migration_result=_sample_migration_result(),
            )

        worker_pr = MigrationWorker(queue=queue, manager=manager, runner=pr_fail_runner, worker_id="w-pr", sandbox_mode="local")
        res_pr = worker_pr.process_once()

        assert res_pr is not None
        assert res_pr.status == JobStatus.FAILED
        assert res_pr.error_stage == "pull_request"
        assert manager.get_pull_request(job_pr.id) is None

        pr_events = manager.get_job_events(job_pr.id)
        assert [e.event_type for e in pr_events] == [
            "job_created",
            "job_queued",
            "job_claimed",
            "job_verified",
            "job_failed",
        ]
        assert pr_events[3].details["status"] == "verified"
        assert pr_events[4].details["error_stage"] == "pull_request"
    finally:
        db.close()


def test_expired_lease_recovery(tmp_path: Path):
    """Crashed worker's expired lease is safely re-claimed and completed by a second worker."""
    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        job, _ = queue.enqueue_job(
            repo_slug="acme/recovery",
            base_branch="main",
            old_spec_source="v1.yaml",
            new_spec_source="v2.yaml",
        )

        t0 = datetime(2026, 11, 27, 1, 0, 0, tzinfo=timezone.utc)
        claimed_by_w1 = queue.claim_next_job("worker-crashed", lease_seconds=60, now=t0)
        assert claimed_by_w1 is not None
        assert claimed_by_w1.status == JobStatus.RUNNING
        assert claimed_by_w1.claimed_by == "worker-crashed"

        # Before lease expires (t0 + 30s), a second worker must NOT steal the active lease
        assert queue.claim_next_job("worker-healthy", lease_seconds=60, now=t0 + timedelta(seconds=30)) is None

        # After lease expires (t0 + 61s), second worker recovers and finishes the job
        def recovery_runner(old_spec_source, new_spec_source, repo_slug, base_branch=None):
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch=base_branch or "main",
                base_commit_sha="recovered-sha",
                migration_branch="patchpr/recovered",
                status=GitHubRunStatus.PR_CREATED,
                pr_url="https://github.com/acme/recovery/pull/99",
                pr_number=99,
                migration_result=_sample_migration_result(),
            )

        worker2 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=recovery_runner,
            worker_id="worker-healthy",
            lease_seconds=300,
            sandbox_mode="local",
        )
        finished = worker2.process_once(now=t0 + timedelta(seconds=61))

        assert finished is not None
        assert finished.id == job.id
        assert finished.status == JobStatus.PR_CREATED
        assert finished.claimed_by == "worker-healthy"
        assert finished.lease_expires_at is None

        events = manager.get_job_events(job.id)
        assert [e.event_type for e in events] == [
            "job_created",
            "job_queued",
            "job_claimed",
            "job_claimed",
            "job_verified",
            "pr_created",
        ]
        assert events[2].details["worker_id"] == "worker-crashed"
        assert events[3].details["worker_id"] == "worker-healthy"
        assert events[3].details["recovered"] is True
        assert events[3].details["previous_claimed_by"] == "worker-crashed"
    finally:
        db.close()


def test_jobs_survive_db_reconnection(tmp_path: Path):
    """Closing and reopening the SQLite file preserves jobs, events, and PR records."""
    db_path = tmp_path / "persistent.db"

    db1 = Database(db_path=db_path)
    repo1 = JobRepository(db1)
    repo1.init_schema()
    queue1 = JobQueue(repo1)
    manager1 = JobManager(repo1)

    job, _ = queue1.enqueue_job(
        repo_slug="acme/durable",
        base_branch="main",
        old_spec_source="old.yaml",
        new_spec_source="new.yaml",
        delivery_id="deliv-durable-1",
    )

    def ok_runner(old_spec_source, new_spec_source, repo_slug, base_branch=None):
        return GitHubMigrationResult(
            repo_slug=repo_slug,
            base_branch=base_branch or "main",
            base_commit_sha="cafebabe",
            migration_branch="patchpr/durable",
            status=GitHubRunStatus.PR_CREATED,
            pr_url="https://github.com/acme/durable/pull/12",
            pr_number=12,
            migration_result=_sample_migration_result(),
        )

    MigrationWorker(queue=queue1, manager=manager1, runner=ok_runner, worker_id="w1", sandbox_mode="local").process_once()
    db1.close()

    # Reconnect from scratch using a fresh Database instance
    db2 = Database(db_path=db_path)
    try:
        repo2 = JobRepository(db2)
        manager2 = JobManager(repo2)

        loaded = manager2.get_job(job.id)
        assert loaded is not None
        assert loaded.status == JobStatus.PR_CREATED
        assert loaded.commit_sha == "cafebabe"
        assert manager2.get_job_by_delivery_id("deliv-durable-1") is not None

        events = manager2.get_job_events(job.id)
        assert [e.event_type for e in events] == [
            "job_created",
            "job_queued",
            "job_claimed",
            "job_verified",
            "pr_created",
        ]

        pr = manager2.get_pull_request(job.id)
        assert pr is not None
        assert pr.github_pr_url == "https://github.com/acme/durable/pull/12"
        assert pr.pr_number == 12
    finally:
        db2.close()


def test_needs_review_no_changes_and_exception_secret_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verifies NEEDS_REVIEW, NO_CHANGES, and secret redaction on unhandled exceptions."""
    monkeypatch.setenv("GROQ_API_KEY", "gsk_live_secret_groq_value_123456")
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_secret_installation_token_9876543210")

    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        # 1. NEEDS_REVIEW
        j1, _ = queue.enqueue_job("acme/r", "v1.yaml", "v2.yaml")
        w1 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=lambda **kw: GitHubMigrationResult(
                repo_slug="acme/r",
                base_branch="main",
                status=GitHubRunStatus.NEEDS_REVIEW,
                error_stage="verification",
                error_message="Tests failed in sandbox",
            ),
            sandbox_mode="local",
        )
        r1 = w1.process_once()
        assert r1 is not None and r1.id == j1.id
        assert r1.status == JobStatus.NEEDS_REVIEW
        assert r1.error_stage == "verification"
        assert manager.get_job_events(j1.id)[-1].event_type == "job_needs_review"

        # 2. NO_CHANGES
        j2, _ = queue.enqueue_job("acme/r", "v1.yaml", "v2.yaml")
        w2 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=lambda **kw: GitHubMigrationResult(
                repo_slug="acme/r",
                base_branch="main",
                status=GitHubRunStatus.NO_CHANGES,
            ),
            sandbox_mode="local",
        )
        r2 = w2.process_once()
        assert r2 is not None and r2.id == j2.id
        # Phase 3: an unchanged spec is its own status; nothing was verified.
        assert r2.status == JobStatus.NO_CHANGES
        assert manager.get_pull_request(j2.id) is None
        last_ev = manager.get_job_events(j2.id)[-1]
        assert last_ev.event_type == "job_no_changes"
        assert last_ev.details["outcome"] == "no_changes"

        # 3. Unhandled exception with leaked tokens, API keys, and PEM key
        j3, _ = queue.enqueue_job(
            "acme/r",
            "v1.yaml",
            "v2.yaml",
            delivery_id="deliv-secret-test",
            payload_summary={"token": "ghs_should_not_persist_1234567890", "ref": "main"},
        )

        def exploding_runner(**kw):
            raise RuntimeError(
                "Crash with ghs_secret_installation_token_9876543210, "
                "gsk_live_secret_groq_value_123456, "
                "AIzaSySecretGeminiApiKey1234567890, "
                "postgresql://user:supersecretpass@db.example.com/patchpr, "
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
            )

        w3 = MigrationWorker(queue=queue, manager=manager, runner=exploding_runner, sandbox_mode="local")
        r3 = w3.process_once()
        assert r3 is not None and r3.id == j3.id
        assert r3.status == JobStatus.FAILED
        assert r3.error_stage == "worker"

        conn = sqlite3.connect(str(tmp_path / "patchpr.db"))
        try:
            dump = "\n".join(
                str(row)
                for table in ("webhook_deliveries", "migration_jobs", "job_events")
                for row in conn.execute(f"SELECT * FROM {table}").fetchall()
            )
        finally:
            conn.close()

        for secret in (
            "ghs_secret_installation_token_9876543210",
            "ghs_should_not_persist_1234567890",
            "gsk_live_secret_groq_value_123456",
            "AIzaSySecretGeminiApiKey1234567890",
            "supersecretpass",
            "MIIEowIBAAKCAQEA",
        ):
            assert secret not in dump
        assert "[REDACTED]" in dump
    finally:
        db.close()


def test_state_transition_guards_enforce_adr004(tmp_path: Path):
    """Invalid state transitions (like jumping straight to pr_created without verified) are rejected."""
    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        job, _ = queue.enqueue_job("acme/r", "v1.yaml", "v2.yaml")
        with pytest.raises(ValueError, match="Invalid transition"):
            manager.mark_pr_created(
                job.id,
                pr_url="https://github.com/acme/r/pull/1",
                pr_number=1,
                branch_name="patchpr/bad",
            )

        claimed = queue.claim_next_job("w1")
        assert claimed is not None
        with pytest.raises(ValueError, match="Invalid transition"):
            manager.mark_pr_created(
                job.id,
                pr_url="https://github.com/acme/r/pull/1",
                pr_number=1,
                branch_name="patchpr/bad",
            )

        manager.mark_failed(job.id, stage="worker", error_message="boom")
        with pytest.raises(ValueError, match="Invalid transition"):
            manager.mark_verified(job.id)
    finally:
        db.close()


def _patch_psycopg2_connect(monkeypatch: pytest.MonkeyPatch, connect_fn) -> None:
    """Patches psycopg2.connect whether or not psycopg2-binary is installed."""
    try:
        import psycopg2  # noqa: F401
    except ImportError:
        fake_pg = types.ModuleType("psycopg2")
        fake_pg.connect = connect_fn  # type: ignore[attr-defined]
        fake_extras = types.ModuleType("psycopg2.extras")
        fake_extras.RealDictCursor = object  # type: ignore[attr-defined]
        fake_pool = types.ModuleType("psycopg2.pool")

        class _FallbackPool:
            def __init__(self, minconn, maxconn, dsn):
                self._dsn = dsn

            def getconn(self):
                return connect_fn(self._dsn)

            def putconn(self, conn, key=None, close=False):
                if close and hasattr(conn, "close"):
                    conn.close()

            def closeall(self):
                pass

        fake_pool.ThreadedConnectionPool = _FallbackPool  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "psycopg2", fake_pg)
        monkeypatch.setitem(sys.modules, "psycopg2.extras", fake_extras)
        monkeypatch.setitem(sys.modules, "psycopg2.pool", fake_pool)
    else:
        monkeypatch.setattr("psycopg2.connect", connect_fn)


def test_postgres_url_normalization_and_skip_locked_query(monkeypatch: pytest.MonkeyPatch):
    """Strips whitespace & channel_binding safely and uses FOR UPDATE SKIP LOCKED on Postgres."""
    raw = "  postgresql://neondb_owner:p%40ss@ep-test.neon.tech/neondb?sslmode=require&channel_binding=require&application_name=patchpr  \n"
    normalized = normalize_postgres_url(raw)
    assert normalized == "postgresql://neondb_owner:p%40ss@ep-test.neon.tech/neondb?sslmode=require&application_name=patchpr"
    assert "channel_binding" not in normalized

    only_cb = "postgres://user:pass@localhost:5432/db?channel_binding=require"
    assert normalize_postgres_url(only_cb) == "postgres://user:pass@localhost:5432/db"

    executed_sql: list[str] = []
    mock_cursor = MagicMock()
    mock_cursor.fetchone.return_value = None

    def capture_execute(sql, params=()):
        executed_sql.append(sql)

    mock_cursor.execute.side_effect = capture_execute
    mock_conn = MagicMock()
    mock_conn.cursor.return_value = mock_cursor

    monkeypatch.setenv("DATABASE_URL", raw)
    _patch_psycopg2_connect(monkeypatch, lambda dsn: mock_conn)

    db = Database.from_env()
    assert db.backend == "postgres"
    assert db.database_url == normalized

    queue = JobQueue(JobRepository(db))
    assert queue.claim_next_job("pg-worker") is None
    assert any("FOR UPDATE SKIP LOCKED" in sql for sql in executed_sql)
    assert any("%s" in sql for sql in executed_sql)
    db.close()


def test_worker_cli_once_and_adr001_engine_independence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Tests `python -m patchpr.jobs.worker --once` and verifies ADR-001 engine independence."""
    db_file = tmp_path / "cli_worker.db"
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("PATCHPR_DB_PATH", str(db_file))

    # 1. Direct main() invocation with --once on empty queue
    assert worker_main(["--once", "--poll-interval", "0.1"]) == 0
    assert db_file.is_file()

    # 2. Subprocess invocation via `python -m patchpr.jobs.worker --once`
    proc = subprocess.run(
        [sys.executable, "-m", "patchpr.jobs.worker", "--once", "--poll-interval", "0.1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "RuntimeWarning" not in proc.stderr

    from patchpr.jobs import MigrationWorker as ExportedWorker

    assert ExportedWorker is MigrationWorker

    # 3. ADR-001 boundary check: core engine modules must NOT import storage or jobs
    core_files = [
        Path("patchpr/differ.py"),
        Path("patchpr/locator.py"),
        Path("patchpr/patcher.py"),
        Path("patchpr/verifier.py"),
        Path("patchpr/pipeline.py"),
    ]
    forbidden_prefixes = ("patchpr.storage", "patchpr.jobs", "fastapi", "psycopg2")
    for path in core_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"ADR-001 violation in {path}: imports {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden_prefixes), (
                    f"ADR-001 violation in {path}: imports from {node.module}"
                )


def test_concurrent_sqlite_claims_never_double_claim(tmp_path: Path):
    """Concurrent workers claiming from the same SQLite DB never claim the same job twice."""
    db_file = tmp_path / "concurrent.db"
    db_init, _, queue_init, _ = _setup_sqlite(tmp_path, filename="concurrent.db")
    try:
        expected_ids = {
            queue_init.enqueue_job("acme/r", "v1.yaml", "v2.yaml")[0].id
            for _ in range(10)
        }
    finally:
        db_init.close()

    def worker_loop(worker_name: str) -> list[str]:
        db = Database(db_path=db_file)
        try:
            q = JobQueue(JobRepository(db))
            claimed: list[str] = []
            while True:
                job = q.claim_next_job(worker_name)
                if job is None:
                    break
                claimed.append(job.id)
            return claimed
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(worker_loop, [f"w-{i}" for i in range(4)]))

    all_claimed = [jid for batch in results for jid in batch]
    assert len(all_claimed) == 10
    assert set(all_claimed) == expected_ids


def test_stale_worker_cannot_clobber_reclaimed_job(tmp_path: Path):
    """Fences stale workers so a recovered lease cannot be overwritten by the original worker."""
    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        job, _ = queue.enqueue_job("acme/fenced", "v1.yaml", "v2.yaml")
        t0 = datetime(2026, 11, 27, 2, 0, 0, tzinfo=timezone.utc)

        def slow_runner_losing_lease(**kw):
            # Simulate lease expiring and healthy worker-2 reclaiming & finishing the job
            worker2 = MigrationWorker(
                queue=queue,
                manager=manager,
                runner=lambda **inner_kw: GitHubMigrationResult(
                    repo_slug="acme/fenced",
                    base_branch="main",
                    base_commit_sha="healthy-sha",
                    migration_branch="patchpr/healthy-branch",
                    status=GitHubRunStatus.PR_CREATED,
                    pr_url="https://github.com/acme/fenced/pull/88",
                    pr_number=88,
                    migration_result=_sample_migration_result(),
                ),
                worker_id="worker-2",
                lease_seconds=300,
                sandbox_mode="local",
            )
            res2 = worker2.process_once(now=t0 + timedelta(seconds=61))
            assert res2 is not None and res2.status == JobStatus.PR_CREATED
            raise RuntimeError("stale worker-1 late failure should not overwrite worker-2")

        worker1 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=slow_runner_losing_lease,
            worker_id="worker-1",
            lease_seconds=60,
            sandbox_mode="local",
        )
        # worker-1 returns None because fencing rejected its late failure write
        assert worker1.process_once(now=t0) is None

        final_job = manager.get_job(job.id)
        assert final_job is not None
        assert final_job.status == JobStatus.PR_CREATED
        assert final_job.claimed_by == "worker-2"
        pr = manager.get_pull_request(job.id)
        assert pr is not None and pr.pr_number == 88
    finally:
        db.close()


def test_worker_run_forever_processes_queue_and_survives_exception(tmp_path: Path):
    """Background worker loop drains multiple jobs, survives exceptions, and stops on stop_event."""
    import threading

    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        j_fail, _ = queue.enqueue_job("acme/loop", "v1.yaml", "v2.yaml")
        j_ok, _ = queue.enqueue_job("acme/loop", "v1.yaml", "v2.yaml")

        stop_event = threading.Event()
        calls = {"count": 0}

        def loop_runner(**kw):
            calls["count"] += 1
            if calls["count"] == 1:
                raise RuntimeError("transient crash with gsk_secret_value_1234567890")
            stop_event.set()
            return GitHubMigrationResult(
                repo_slug="acme/loop",
                base_branch="main",
                base_commit_sha="loop-sha",
                migration_branch="patchpr/loop-branch",
                status=GitHubRunStatus.PR_CREATED,
                pr_url="https://github.com/acme/loop/pull/5",
                pr_number=5,
                migration_result=_sample_migration_result(),
            )

        worker = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=loop_runner,
            worker_id="w-loop",
            poll_interval=0.01,
            sandbox_mode="local",
        )
        worker.run_forever(stop_event=stop_event)

        failed_job = manager.get_job(j_fail.id)
        ok_job = manager.get_job(j_ok.id)
        assert failed_job is not None and failed_job.status == JobStatus.FAILED
        assert failed_job.error_message is not None
        assert "gsk_secret_value_1234567890" not in failed_job.error_message
        assert ok_job is not None and ok_job.status == JobStatus.PR_CREATED
    finally:
        db.close()


def test_postgres_conninfo_normalization_and_closed_reconnect(monkeypatch: pytest.MonkeyPatch):
    """Normalizes key=value DSN & URI spaces, and reconnects when Postgres connection closes."""
    kv = "host=ep-test.neon.tech  dbname=neondb   channel_binding=require  sslmode=require "
    assert normalize_postgres_url(kv) == "host=ep-test.neon.tech dbname=neondb sslmode=require"

    with_spaces = "postgresql://u:p@host/db?options=-c%20search_path%3Dpublic&channel_binding=require"
    assert (
        normalize_postgres_url(with_spaces)
        == "postgresql://u:p@host/db?options=-c%20search_path%3Dpublic"
    )

    class FakeConn:
        def __init__(self) -> None:
            self.closed = 0
            self.autocommit = False
            self.info = type("_FakeInfo", (), {"transaction_status": 0})()

        def cursor(self, cursor_factory=None):
            cur = MagicMock()
            cur.fetchone.return_value = None
            return cur

        def commit(self) -> None:
            pass

        def rollback(self) -> None:
            pass

        def close(self) -> None:
            self.closed = 1

    created: list[FakeConn] = []

    def fake_connect(dsn: str):
        c = FakeConn()
        created.append(c)
        return c

    monkeypatch.setenv("DATABASE_URL", with_spaces)
    _patch_psycopg2_connect(monkeypatch, fake_connect)

    db = Database.from_env()
    q = JobQueue(JobRepository(db))
    assert q.claim_next_job("pg-1") is None
    assert len(created) == 1

    # Simulate Neon closing the idle connection
    created[0].closed = 1
    assert q.claim_next_job("pg-1") is None
    assert len(created) == 2
    db.close()


def test_scope_guardrail_no_saas_tables_and_validation_errors(tmp_path: Path):
    """Verifies only expected Milestone 2C + Migration 0006 multi-tenant BYOK tables exist and invalid inputs fail fast."""
    db, repo, queue, manager = _setup_sqlite(tmp_path)
    try:
        conn = sqlite3.connect(str(tmp_path / "patchpr.db"))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        finally:
            conn.close()

        assert tables == {
            "schema_migrations",
            "webhook_deliveries",
            "migration_jobs",
            "job_events",
            "pull_requests",
            "spec_snapshots",
            "tenants",
            "tenant_repositories",
            "tenant_provider_keys",
            "rate_limit_counters",  # 0009: shared API rate limits across replicas
            "user_sessions",  # 0014: GitHub sign-in dashboard sessions
            # 0015 (Phase 2A, explicitly requested): spec sources and their client subscriptions.
            "api_sources",
            "api_source_targets",
        }
        # api_sources left this list in Phase 2A, where it became a required, tenant-scoped table.
        for saas_table in ("users", "organizations", "organization_members", "repositories", "subscriptions"):
            assert saas_table not in tables

        with pytest.raises(ValueError):
            queue.enqueue_job("", "v1.yaml", "v2.yaml")
        with pytest.raises(ValueError):
            queue.enqueue_job("acme/r", "v1.yaml", "v2.yaml", delivery_id="   ")
        with pytest.raises(ValueError):
            queue.claim_next_job("   ")
        with pytest.raises(ValueError):
            queue.claim_next_job("w1", lease_seconds=-1)
        with pytest.raises(ValueError):
            MigrationWorker(queue=queue, poll_interval=-0.5)
    finally:
        db.close()


def test_worker_cli_loads_dotenv_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Worker CLI calls load_dotenv() so .env credentials load automatically without manual export."""
    import os

    db_file = tmp_path / "dotenv_worker.db"
    (tmp_path / ".env").write_text(
        f"DATABASE_URL=sqlite:///{db_file}\n"
        "GROQ_API_KEY=gsk_worker_dotenv_test_key_123\n"
        "GITHUB_APP_ID=654321\n"
        "GITHUB_APP_INSTALLATION_ID=987654\n"
        "GITHUB_APP_PRIVATE_KEY_PATH=~/.secrets/worker-app.pem\n",
        encoding="utf-8",
    )

    dotenv_keys = (
        "DATABASE_URL",
        "PATCHPR_DB_PATH",
        "GROQ_API_KEY",
        "GITHUB_APP_ID",
        "GITHUB_APP_INSTALLATION_ID",
        "GITHUB_APP_PRIVATE_KEY",
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "PYTHON_DOTENV_DISABLED",
    )
    for var in dotenv_keys:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)

    try:
        assert worker_main(["--once", "--poll-interval", "0.1"]) == 0
        assert db_file.is_file()
        assert os.environ.get("DATABASE_URL") == f"sqlite:///{db_file}"
        assert os.environ.get("GROQ_API_KEY") == "gsk_worker_dotenv_test_key_123"
        assert os.environ.get("GITHUB_APP_ID") == "654321"
        assert os.environ.get("GITHUB_APP_INSTALLATION_ID") == "987654"
        assert os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH") == "~/.secrets/worker-app.pem"
    finally:
        for var in dotenv_keys:
            os.environ.pop(var, None)


def test_spec_provenance_snapshots_size_cap_and_idempotent_schema_upgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Tests idempotent SQLite ALTER TABLE upgrade, <=5MB snapshot retention cap, and worker provenance persistence."""
    import hashlib
    from patchpr.storage.repositories import MAX_SPEC_SNAPSHOT_BYTES

    # 1. Create legacy SQLite table without H3 provenance columns or spec_snapshots table
    legacy_db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(legacy_db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE migration_jobs (
                id TEXT PRIMARY KEY,
                delivery_id TEXT UNIQUE,
                repo_slug TEXT NOT NULL,
                base_branch TEXT,
                old_spec_source TEXT NOT NULL,
                new_spec_source TEXT NOT NULL,
                commit_sha TEXT,
                status TEXT NOT NULL,
                error_stage TEXT,
                error_message TEXT,
                claimed_by TEXT,
                lease_expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT INTO migration_jobs (
                id, delivery_id, repo_slug, base_branch, old_spec_source, new_spec_source,
                commit_sha, status, created_at, updated_at
            ) VALUES (
                'legacy-job-1', NULL, 'acme/legacy', 'main', 'https://example.com/v1.yaml',
                'https://example.com/v2.yaml', 'abc123', 'verified',
                '2026-11-28T00:00:00+00:00', '2026-11-28T00:00:00+00:00'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    db = Database(db_path=legacy_db_path)
    try:
        repo = JobRepository(db)
        repo.init_schema()
        repo.init_schema()  # Second call must be a safe idempotent no-op

        migrated = repo.get_job("legacy-job-1")
        assert migrated is not None
        assert migrated.repo_slug == "acme/legacy"
        assert migrated.old_spec_sha256 is None
        assert migrated.new_spec_sha256 is None
        assert migrated.old_commit_sha is None
        assert migrated.spec_retrieved_at is None

        # 2. Snapshot size cap: <= 5 MB persists content_text; > 5 MB omits content_text but stores sha256 & size
        small_spec = "openapi: 3.0.3\ninfo:\n  title: Small\n  version: '1'\npaths: {}\n"
        small_snap = repo.save_spec_snapshot(
            content_text=small_spec,
            source_url="https://example.com/v1.yaml?token=ghp_secret_value_1234567890",
        )
        assert small_snap.sha256 == hashlib.sha256(small_spec.encode("utf-8")).hexdigest()
        assert small_snap.content_text == small_spec
        assert small_snap.size_bytes == len(small_spec.encode("utf-8"))
        assert "ghp_secret_value_1234567890" not in (small_snap.source_url or "")

        large_spec = "x" * (MAX_SPEC_SNAPSHOT_BYTES + 128)
        large_snap = repo.save_spec_snapshot(
            content_text=large_spec,
            source_url="https://example.com/huge.yaml",
        )
        assert large_snap.sha256 == hashlib.sha256(large_spec.encode("utf-8")).hexdigest()
        assert large_snap.size_bytes == len(large_spec.encode("utf-8"))
        assert large_snap.content_text is None
        fetched_large = repo.get_spec_snapshot(large_snap.sha256)
        assert fetched_large is not None and fetched_large.content_text is None

        # 3. Worker running real run_github_pr_migration persists spec provenance & snapshots
        old_yaml = "openapi: 3.0.3\ninfo:\n  title: API\n  version: '1'\npaths:\n  /v1/a:\n    get:\n      responses:\n        '200':\n          description: OK\n"
        new_yaml = old_yaml
        monkeypatch.setenv("GITHUB_TOKEN", "ghs_test_worker_prov_tok")
        monkeypatch.setattr(
            "patchpr.integrations.github.client.GitHubClient.fetch_spec",
            lambda self, source, allow_local_files=False: old_yaml if "v1" in source else new_yaml,
        )

        queue = JobQueue(repo)
        manager = JobManager(repo)
        job, _ = queue.enqueue_job(
            repo_slug="acme/prov",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            old_commit_sha="before111",
            commit_sha="after222",
        )
        worker = MigrationWorker(queue=queue, manager=manager, worker_id="w-prov", sandbox_mode="local")
        done = worker.process_once()
        assert done is not None and done.id == job.id
        expected_sha = hashlib.sha256(old_yaml.encode("utf-8")).hexdigest()
        assert done.old_commit_sha == "before111"
        assert done.commit_sha == "after222"
        assert done.old_spec_sha256 == expected_sha
        assert done.new_spec_sha256 == expected_sha
        assert done.spec_retrieved_at is not None
        snap = manager.get_spec_snapshot(expected_sha)
        assert snap is not None and snap.content_text == old_yaml
    finally:
        db.close()


def test_postgres_live_safety_guards_and_no_global_delete(monkeypatch: pytest.MonkeyPatch):
    """Verify postgres_live test refuses DATABASE_URL, requires test DB name or confirmation, and has no global DELETE."""
    from tests.integration.test_postgres_live import (
        _get_test_db_url,
        validate_test_database_url,
    )

    pg_test_source = Path("tests/integration/test_postgres_live.py").read_text(encoding="utf-8")
    assert "DELETE FROM migration_jobs" not in pg_test_source
    assert "CREATE SCHEMA" in pg_test_source
    assert "DROP SCHEMA IF EXISTS" in pg_test_source

    # 1. Refuses if PATCHPR_TEST_DATABASE_URL matches DATABASE_URL (exact or normalized)
    with pytest.raises(RuntimeError, match="matches DATABASE_URL"):
        validate_test_database_url(
            "postgresql://u:p@db.example.com/patchpr_test?sslmode=require",
            prod_url="postgresql://u:p@db.example.com/patchpr_test?sslmode=require",
        )
    with pytest.raises(RuntimeError, match="same database as DATABASE_URL"):
        validate_test_database_url(
            "postgres://u:p@db.example.com:5432/patchpr_test",
            prod_url="postgresql://u:p@db.example.com/patchpr_test?channel_binding=require",
        )

    # 2. Refuses non-'test' database name without explicit confirmation
    with pytest.raises(RuntimeError, match="PATCHPR_CONFIRM_DISPOSABLE_TEST_DB=1"):
        validate_test_database_url(
            "postgresql://u:p@db.example.com/neondb",
            prod_url="postgresql://u:p@other.example.com/prod",
            confirm_disposable=False,
        )

    # 3. Allows case-insensitive 'test' DB name or explicit confirmation (when distinct from DATABASE_URL)
    assert (
        validate_test_database_url(
            "postgresql://u:p@db.example.com/PatchPR_TeSt_DB",
            prod_url="postgresql://u:p@db.example.com/neondb",
        )
        == "postgresql://u:p@db.example.com/PatchPR_TeSt_DB"
    )
    assert (
        validate_test_database_url(
            "postgresql://u:p@db.example.com/staging_scratch",
            prod_url="postgresql://u:p@db.example.com/neondb",
            confirm_disposable=True,
        )
        == "postgresql://u:p@db.example.com/staging_scratch"
    )

    # 4. _get_test_db_url enforces env-based guards too
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db.example.com/neondb")
    monkeypatch.setenv("PATCHPR_TEST_DATABASE_URL", "postgresql://u:p@db.example.com/neondb")
    monkeypatch.setenv("PATCHPR_CONFIRM_DISPOSABLE_TEST_DB", "1")
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        _get_test_db_url()

    monkeypatch.setenv("PATCHPR_TEST_DATABASE_URL", "postgresql://u:p@db.example.com/patchpr_test")
    monkeypatch.delenv("PATCHPR_CONFIRM_DISPOSABLE_TEST_DB", raising=False)
    assert _get_test_db_url() == "postgresql://u:p@db.example.com/patchpr_test"
