"""Pre-SaaS Hardening Sprint (v0.6.2) verification tests."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import types
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

import patchpr
from patchpr.api.app import create_app
from patchpr.integrations.github.clone import clone_workspace
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker, resolve_worker_concurrency
from patchpr.models import (
    DependencyPrepResult,
    GitHubMigrationResult,
    GitHubRunStatus,
    MigrationOutcome,
    PatchEdit,
    WorkspaceQuotaExceededError,
)
from patchpr.sandbox.workspace import (
    enforce_workspace_quotas,
    inspect_dependency_support,
)
from patchpr.storage.database import Database
from patchpr.storage.migrations import (
    EXPECTED_MIGRATION_VERSIONS,
    LATEST_SCHEMA_VERSION,
    run_migrations,
)
from patchpr.storage.repositories import JobRepository
from patchpr.verifier import verify_in_sandbox

TEST_API_KEY = "test-hardening-api-key"
TEST_WEBHOOK_SECRET = "test-hardening-webhook-secret"
AUTH_HEADERS = {"Authorization": f"Bearer {TEST_API_KEY}"}


def _init_bare_repo(root: Path, files: dict[str, str]) -> Path:
    bare_path = root / "bare.git"
    seed_dir = root / "seed"
    seed_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--bare", str(bare_path)], check=True, capture_output=True)
    subprocess.run(["git", "init", str(seed_dir)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_dir), "config", "user.name", "Seeder"], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "config", "user.email", "seed@example.com"], check=True)
    for rel_path, content in files.items():
        fpath = seed_dir / rel_path
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_dir), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "remote", "add", "origin", str(bare_path)], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "push", "-u", "origin", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(bare_path), "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    return bare_path


def test_proprietary_license_and_version_062_sync():
    """Asserts LICENSE, pyproject.toml, README, CHANGELOG, and app version match Proprietary v0.7.1."""
    license_text = Path("LICENSE").read_text(encoding="utf-8")
    assert "Copyright (c) 2026 Eyob Assayie / PatchPR. All Rights Reserved." in license_text
    assert "proprietary" in license_text.lower()
    assert "customer cli & agent skill execution grant" in license_text.lower()
    assert "MIT License" not in license_text

    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    # Unreleased work after v0.8.0 carries a dev version (see CHANGELOG [Unreleased]).
    assert project["version"] == "0.9.0.dev0"
    assert project["license"] == {"text": "Proprietary"}
    classifiers = project.get("classifiers", [])
    assert not any("MIT" in str(c) for c in classifiers)

    assert patchpr.__version__ == "0.9.0.dev0"
    assert create_app().version == "0.9.0.dev0"

    readme_text = Path("README.md").read_text(encoding="utf-8")
    assert "## License" in readme_text
    assert "Proprietary" in readme_text

    changelog_text = Path("CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.8.0]" in changelog_text
    assert "## [0.7.1]" in changelog_text
    assert "## [0.7.0]" in changelog_text
    assert "## [0.6.2]" in changelog_text


def test_workspace_disk_and_file_count_quotas(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Asserts workspace/clone disk & file count quotas fail closed as NEEDS_REVIEW and clean up."""
    # 1. Direct enforce_workspace_quotas excludes .git and rejects > max_files / > max_bytes
    sample = tmp_path / "sample_repo"
    sample.mkdir()
    git_dir = sample / ".git"
    git_dir.mkdir()
    (git_dir / "huge.pack").write_bytes(b"x" * 10_000)
    (sample / "a.py").write_text("x = 1\n", encoding="utf-8")
    (sample / "b.py").write_text("y = 2\n", encoding="utf-8")

    total_bytes, total_files = enforce_workspace_quotas(
        sample,
        max_bytes=1024,
        max_files=5,
        stage="unit",
    )
    assert total_files == 2
    assert total_bytes == 12

    with pytest.raises(WorkspaceQuotaExceededError, match="file count quota exceeded"):
        enforce_workspace_quotas(sample, max_bytes=1024, max_files=1, stage="unit")

    with pytest.raises(WorkspaceQuotaExceededError, match="disk quota exceeded"):
        enforce_workspace_quotas(sample, max_bytes=8, max_files=10, stage="unit")

    # 2. Pre-verify and post-verify quota checks inside verify_in_sandbox map to NEEDS_REVIEW
    repo = tmp_path / "runaway_repo"
    repo.mkdir()
    (repo / "client.py").write_text("def v(): return 'v1'\n", encoding="utf-8")
    (repo / "test_runaway.py").write_text(
        "from pathlib import Path\n\n"
        "def test_create_many_files():\n"
        "    for i in range(15):\n"
        "        Path(f'gen_{i}.txt').write_text('data' * 10, encoding='utf-8')\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("PATCHPR_MAX_FILE_COUNT", "10")
    res_post = verify_in_sandbox(repo, edits=[], sandbox_mode="local", max_retries=0)
    assert res_post.verification_passed is False
    assert res_post.outcome == MigrationOutcome.NEEDS_REVIEW
    assert any(c.name == "quota_exceeded" and c.status == "failed" for c in res_post.checks)

    monkeypatch.setenv("PATCHPR_MAX_FILE_COUNT", "1")
    res_pre = verify_in_sandbox(repo, edits=[], sandbox_mode="local", max_retries=0)
    assert res_pre.verification_passed is False
    assert res_pre.outcome == MigrationOutcome.NEEDS_REVIEW
    assert any(c.name == "quota_exceeded" and c.status == "failed" for c in res_pre.checks)

    # 3. clone_workspace uses --depth 1 --single-branch --no-tags and cleans up temp dir on quota failure
    bare_path = _init_bare_repo(
        tmp_path / "git_seed",
        {"a.py": "x = 1\n", "b.py": "y = 2\n", "c.py": "z = 3\n"},
    )
    monkeypatch.setenv("PATCHPR_MAX_FILE_COUNT", "2")
    monkeypatch.setenv("PATCHPR_MAX_WORKSPACE_BYTES", "1048576")
    monkeypatch.setenv("PATCHPR_MAX_REPO_BYTES", "1048576")

    temp_root = Path(tempfile.gettempdir())
    before_clone_dirs = {p.name for p in temp_root.glob("patchpr-gh-*")}
    captured_cmds: list[list[str]] = []
    real_run = subprocess.run

    def spy_clone_run(cmd, **kwargs):
        captured_cmds.append(list(cmd))
        return real_run(cmd, **kwargs)

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.clone.subprocess.run", spy_clone_run)
        with pytest.raises(WorkspaceQuotaExceededError):
            clone_workspace(
                repo_slug="acme/too-many-files",
                clone_url_override=str(bare_path),
            )

    after_clone_dirs = {p.name for p in temp_root.glob("patchpr-gh-*")}
    assert after_clone_dirs - before_clone_dirs == set()
    clone_cmd = captured_cmds[0]
    assert "--depth" in clone_cmd and "1" in clone_cmd
    assert "--single-branch" in clone_cmd
    assert "--no-tags" in clone_cmd

    # 4. Worker bounded concurrency configuration
    monkeypatch.delenv("PATCHPR_WORKER_CONCURRENCY", raising=False)
    assert resolve_worker_concurrency() == 1
    monkeypatch.setenv("PATCHPR_WORKER_CONCURRENCY", "3")
    assert resolve_worker_concurrency() == 3
    monkeypatch.setenv("PATCHPR_WORKER_CONCURRENCY", "0")
    with pytest.raises(ValueError, match="PATCHPR_WORKER_CONCURRENCY"):
        resolve_worker_concurrency()

    db = Database(db_path=tmp_path / "conc_worker.db")
    try:
        repo_store = JobRepository(db)
        repo_store.init_schema()
        queue = JobQueue(repo_store)
        manager = JobManager(repo_store)
        for i in range(3):
            queue.enqueue_job(
                repo_slug=f"acme/conc-{i}",
                old_spec_source="https://example.com/v1.yaml",
                new_spec_source="https://example.com/v2.yaml",
            )
        stop_event = threading.Event()
        processed_count = 0
        lock = threading.Lock()

        def fast_runner(**kw):
            nonlocal processed_count
            time.sleep(0.05)
            with lock:
                processed_count += 1
                if processed_count >= 3:
                    stop_event.set()
            return GitHubMigrationResult(
                repo_slug=kw["repo_slug"],
                base_branch="main",
                status=GitHubRunStatus.NO_CHANGES,
            )

        monkeypatch.setenv("PATCHPR_WORKER_CONCURRENCY", "2")
        worker = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=fast_runner,
            poll_interval=0.02,
            sandbox_mode="local",
        )
        assert worker.concurrency == 2
        worker.run_forever(stop_event=stop_event)
        assert processed_count == 3
    finally:
        db.close()


def test_incomplete_dependency_prep_returns_needs_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Unsupported managers, failed --ignore-scripts/--only-binary prep, and missing pkg failures return NEEDS_REVIEW."""
    # 1. Unsupported dependency manager (yarn.lock)
    yarn_repo = tmp_path / "yarn_repo"
    yarn_repo.mkdir()
    (yarn_repo / "package.json").write_text('{"name": "yarn-app"}\n', encoding="utf-8")
    (yarn_repo / "yarn.lock").write_text("# yarn lockfile v1\n", encoding="utf-8")
    support = inspect_dependency_support(yarn_repo)
    assert support.supported is False
    assert support.detected_format == "yarn"

    yarn_res = verify_in_sandbox(yarn_repo, edits=[], sandbox_mode="local", max_retries=0)
    assert yarn_res.verification_passed is False
    assert yarn_res.outcome == MigrationOutcome.NEEDS_REVIEW
    assert any(
        c.name == "dependency_preparation" and c.status == "skipped"
        for c in yarn_res.checks
    )

    # 2. Failed controlled --ignore-scripts dependency preparation via GitHub runner
    bare_path = _init_bare_repo(
        tmp_path / "npm_fail_seed",
        {
            "package.json": '{"name": "ts-app", "scripts": {"test": "node -e \\"process.exit(0)\\""}}\n',
            "package-lock.json": '{"lockfileVersion": 3}\n',
            "src/client.ts": 'export async function fetchUser() { return fetch("https://api.example.com/v1/users"); }\n',
        },
    )
    old_spec = {
        "openapi": "3.0.3",
        "info": {"title": "API", "version": "1.0.0"},
        "paths": {
            "/v1/users": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    new_spec = {
        "openapi": "3.0.3",
        "info": {"title": "API", "version": "2.0.0"},
        "paths": {},
    }
    (tmp_path / "old.json").write_text(__import__("json").dumps(old_spec), encoding="utf-8")
    (tmp_path / "new.json").write_text(__import__("json").dumps(new_spec), encoding="utf-8")

    real_run = subprocess.run

    def fail_npm_ci(cmd, **kwargs):
        if cmd[:2] == ["npm", "ci"]:
            assert "--ignore-scripts" in cmd
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="npm ERR! E404")
        return real_run(cmd, **kwargs)

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.clone.subprocess.run", fail_npm_ci)
        gh_res = run_github_pr_migration(
            old_spec_source=str(tmp_path / "old.json"),
            new_spec_source=str(tmp_path / "new.json"),
            repo_slug="acme/npm-fail",
            token="ghs_dummy_token",
            clone_url_override=str(bare_path),
            allow_dependency_install=True,
            allow_local_files=True,
            dry_run=True,
            sandbox_mode="local",
        )

    assert gh_res.status == GitHubRunStatus.NEEDS_REVIEW
    assert gh_res.error_stage == "dependency_preparation"
    assert gh_res.migration_result is not None
    assert gh_res.migration_result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert any(
        c.name == "dependency_preparation" and c.status == "failed"
        for c in gh_res.migration_result.checks
    )

    # 3. Missing third-party package during verification when dependency prep was skipped
    py_repo = tmp_path / "missing_pkg_repo"
    py_repo.mkdir()
    (py_repo / "requirements.txt").write_text("nonexistent-thirdparty-pkg==1.0.0\n", encoding="utf-8")
    (py_repo / "client.py").write_text("import nonexistent_thirdparty_pkg\n", encoding="utf-8")
    (py_repo / "test_client.py").write_text("import client\n\ndef test_ok(): pass\n", encoding="utf-8")

    missing_res = verify_in_sandbox(
        py_repo,
        edits=[
            PatchEdit(
                file_path="client.py",
                search_block="import nonexistent_thirdparty_pkg",
                replace_block="import nonexistent_thirdparty_pkg  # updated",
            )
        ],
        sandbox_mode="local",
        max_retries=1,
    )
    assert missing_res.verification_passed is False
    assert missing_res.outcome == MigrationOutcome.NEEDS_REVIEW
    assert any(
        c.name == "dependency_preparation" and c.status == "skipped"
        for c in missing_res.checks
    )


def test_versioned_schema_migrations_and_readiness_endpoint(tmp_path: Path):
    """Verifies schema_migrations records 0001..0003 and GET /health/ready handles 200 & 503."""
    db_file = tmp_path / "migrations.db"
    db = Database(db_path=db_file)
    try:
        applied_first = run_migrations(db)
        assert tuple(applied_first) == EXPECTED_MIGRATION_VERSIONS
        assert run_migrations(db) == []  # Idempotent no-op on repeat

        with db.transaction() as tx:
            rows = tx.fetchall("SELECT version, description, applied_at FROM schema_migrations ORDER BY version ASC")
        assert tuple(r["version"] for r in rows) == EXPECTED_MIGRATION_VERSIONS

        conn = sqlite3.connect(str(db_file))
        try:
            indexes = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
        finally:
            conn.close()
        assert "idx_migration_jobs_created_at_id_desc" in indexes

        app = create_app(db=db, webhook_secret=TEST_WEBHOOK_SECRET, api_key=TEST_API_KEY)
        with TestClient(app) as client:
            live_resp = client.get("/health")
            assert live_resp.status_code == 200
            assert live_resp.json() == {"status": "ok", "version": "0.9.0.dev0"}  # dev version until the next release

            ready_resp = client.get("/health/ready")
            assert ready_resp.status_code == 200
            assert ready_resp.json() == {
                "status": "ready",
                "database": "ok",
                "schema_version": LATEST_SCHEMA_VERSION,
            }
    finally:
        db.close()

    # Unmigrated DB returns 503 not_ready
    unmigrated_db = Database(db_path=tmp_path / "unmigrated.db")
    try:
        app_unmigrated = create_app(
            db=unmigrated_db, webhook_secret=TEST_WEBHOOK_SECRET, api_key=TEST_API_KEY
        )
        # Call without triggering lifespan init_schema to verify pre-migration 503
        client_unmigrated = TestClient(app_unmigrated)
        resp_unmigrated = client_unmigrated.get("/health/ready")
        assert resp_unmigrated.status_code == 503
        assert resp_unmigrated.json()["status"] == "not_ready"
    finally:
        unmigrated_db.close()

    # Failing DB connection returns 503 database=error
    broken_db = MagicMock(spec=Database)
    broken_db.transaction.side_effect = RuntimeError("connection refused")
    app_broken = create_app(db=broken_db, webhook_secret=TEST_WEBHOOK_SECRET, api_key=TEST_API_KEY)
    client_broken = TestClient(app_broken)
    resp_broken = client_broken.get("/health/ready")
    assert resp_broken.status_code == 503
    assert resp_broken.json() == {
        "status": "not_ready",
        "database": "error",
        "schema_version": None,
    }


def test_jobs_cursor_pagination_no_duplicates_or_gaps(tmp_path: Path):
    """Enqueues 5 jobs, paginates with limit=2 and next_cursor, and verifies all 5 in exact order."""
    db = Database(db_path=tmp_path / "pagination.db")
    app = create_app(db=db, webhook_secret=TEST_WEBHOOK_SECRET, api_key=TEST_API_KEY)
    try:
        repo = JobRepository(db)
        repo.init_schema()
        manager = JobManager(repo)

        created_ids: list[str] = []
        base_ts = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
        with db.transaction() as tx:
            for idx in range(5):
                # Give jobs 1 & 2 identical created_at timestamps to exercise (created_at, id) tie-breaking
                ts_offset = 1 if idx in (1, 2) else idx
                ts_str = (base_ts + timedelta(seconds=ts_offset)).isoformat(timespec="microseconds")
                job_id = f"job-{idx:04d}"
                tx.execute(
                    """
                    INSERT INTO migration_jobs (
                        id, delivery_id, repo_slug, base_branch,
                        old_spec_source, new_spec_source, commit_sha,
                        old_commit_sha, old_spec_sha256, new_spec_sha256, spec_retrieved_at,
                        migration_branch, status, error_stage, error_message,
                        claimed_by, lease_expires_at, created_at, updated_at
                    )
                    VALUES (?, NULL, ?, 'main', 'https://example.com/v1.yaml', 'https://example.com/v2.yaml',
                            NULL, NULL, NULL, NULL, NULL, NULL, 'queued', NULL, NULL, NULL, NULL, ?, ?)
                    """,
                    (job_id, f"acme/page-{idx}", ts_str, ts_str),
                )
                created_ids.append(job_id)

        expected_order = [j.id for j in manager.list_jobs(limit=10)]
        assert len(expected_order) == 5

        with TestClient(app) as client:
            seen: list[str] = []
            cursor = None
            page_sizes: list[int] = []

            for _ in range(5):
                params: dict[str, object] = {"limit": 2}
                if cursor is not None:
                    params["cursor"] = cursor
                resp = client.get("/jobs", headers=AUTH_HEADERS, params=params)
                assert resp.status_code == 200
                body = resp.json()
                page_sizes.append(body["count"])
                assert body["count"] == len(body["jobs"])
                seen.extend(j["id"] for j in body["jobs"])
                cursor = body["next_cursor"]
                if cursor is None:
                    break

            assert page_sizes == [2, 2, 1]
            assert cursor is None
            assert seen == expected_order
            assert len(set(seen)) == 5

            # Status filter across cursor pagination pages
            status_resp = client.get(
                "/jobs",
                headers=AUTH_HEADERS,
                params={"status": "queued", "limit": 2},
            )
            assert status_resp.status_code == 200
            assert status_resp.json()["count"] == 2
            assert status_resp.json()["next_cursor"] is not None

            # Limit cap > 100 rejected, invalid cursor returns 400
            assert client.get("/jobs", headers=AUTH_HEADERS, params={"limit": 101}).status_code == 422
            assert client.get("/jobs", headers=AUTH_HEADERS, params={"cursor": "not-valid-base64!!!"}).status_code == 400
    finally:
        db.close()


def test_postgres_threaded_connection_pool_checkout_and_return(
    monkeypatch: pytest.MonkeyPatch,
):
    """Verifies Database uses ThreadedConnectionPool for Postgres and returns/discards connections in finally."""
    try:
        import psycopg2.pool as pg_pool_mod
    except ImportError:
        fake_pg = types.ModuleType("psycopg2")
        fake_extras = types.ModuleType("psycopg2.extras")
        fake_extras.RealDictCursor = object  # type: ignore[attr-defined]
        pg_pool_mod = types.ModuleType("psycopg2.pool")
        monkeypatch.setitem(sys.modules, "psycopg2", fake_pg)
        monkeypatch.setitem(sys.modules, "psycopg2.extras", fake_extras)
        monkeypatch.setitem(sys.modules, "psycopg2.pool", pg_pool_mod)

    pool_instances: list[object] = []

    class FakePooledConn:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.closed = 0
            self.autocommit = True
            self.commits = 0
            self.rollbacks = 0
            self.info = type("_Info", (), {"transaction_status": 0})()

        def cursor(self, cursor_factory=None):
            cur = MagicMock()
            cur.fetchone.return_value = {"ok": 1}
            cur.fetchall.return_value = []
            return cur

        def commit(self) -> None:
            self.commits += 1

        def rollback(self) -> None:
            self.rollbacks += 1

        def close(self) -> None:
            self.closed = 1

    class SpyPool:
        def __init__(self, minconn, maxconn, dsn) -> None:
            self.minconn = minconn
            self.maxconn = maxconn
            self.dsn = dsn
            self.conns = [FakePooledConn(1)]
            self.get_calls = 0
            self.put_calls: list[tuple[int, bool]] = []
            self.closed_all = False
            pool_instances.append(self)

        def getconn(self):
            self.get_calls += 1
            if self.conns:
                return self.conns.pop()
            return FakePooledConn(self.get_calls + 1)

        def putconn(self, conn, key=None, close=False) -> None:
            self.put_calls.append((conn.idx, bool(close)))
            if not close and not conn.closed:
                self.conns.append(conn)
            else:
                conn.close()

        def closeall(self) -> None:
            self.closed_all = True

    monkeypatch.setattr(pg_pool_mod, "ThreadedConnectionPool", SpyPool, raising=False)
    monkeypatch.setenv("PATCHPR_DB_POOL_MAX", "7")

    db = Database(database_url="postgresql://user:pass@db.example.com/patchpr")
    assert db.backend == "postgres"
    assert db.max_pool_size == 7

    # 1. Commit path returns connection cleanly with close=False
    with db.transaction() as tx:
        assert tx.fetchone("SELECT 1 AS ok") == {"ok": 1}
        assert db._tx_depth == 1

    assert len(pool_instances) == 1
    pool = pool_instances[0]
    assert isinstance(pool, SpyPool)
    assert pool.minconn == 1
    assert pool.maxconn == 7
    assert pool.get_calls == 1
    assert pool.put_calls == [(1, False)]
    assert pool.conns[0].commits == 1

    # 2. Exception path rolls back and returns connection cleanly
    with pytest.raises(RuntimeError, match="boom"):
        with db.transaction() as tx:
            tx.execute("SELECT 1")
            raise RuntimeError("boom")

    assert pool.get_calls == 2
    assert pool.put_calls[-1] == (1, False)
    assert pool.conns[0].rollbacks == 1

    # 3. Closed/broken connection during exception is discarded with close=True
    with pytest.raises(RuntimeError, match="dropped"):
        with db.transaction() as tx:
            db._pg_local.conn.closed = 1
            raise RuntimeError("dropped")

    assert pool.put_calls[-1][1] is True

    db.close()
    assert pool.closed_all is True
