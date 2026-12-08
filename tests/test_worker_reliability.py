"""Worker reliability, lease heartbeat, idempotent recovery, and retry API tests (Sprint H2)."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
import pytest

from patchpr.api.app import create_app
from patchpr.integrations.github.branches import prepare_and_push_migration_branch
from patchpr.integrations.github.client import GitHubClient
from patchpr.integrations.github.runner import LeaseLostError, run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    BreakingChange,
    ChangeType,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    MigrationResult,
    PatchEdit,
)
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

# Phase 4: fixture moves carry a matching operationId, so the /v1 -> /v2 move is deterministic
# (inferred moves now require review; these tests exercise PR/worker paths, not inference).

OLD_SPEC = """
openapi: 3.0.3
info:
  title: Test API
  version: 1.0.0
paths:
  /v1/users:
    get:
      operationId: listUsers
      responses:
        '200':
          description: OK
"""

NEW_SPEC = """
openapi: 3.0.3
info:
  title: Test API
  version: 2.0.0
paths:
  /v2/users:
    get:
      operationId: listUsers
      responses:
        '200':
          description: OK
"""


def _setup_db(tmp_path: Path) -> tuple[Database, JobRepository, JobQueue, JobManager]:
    db = Database(db_path=tmp_path / "reliability.db")
    repo = JobRepository(db)
    repo.init_schema()
    return db, repo, JobQueue(repo), JobManager(repo)


def _create_bare_repo(tmp_path: Path) -> tuple[Path, str]:
    bare_path = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare_path)], check=True, capture_output=True)

    seed_path = tmp_path / "seed"
    seed_path.mkdir()
    subprocess.run(["git", "init", str(seed_path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_path), "config", "user.name", "Seeder"], check=True)
    subprocess.run(["git", "-C", str(seed_path), "config", "user.email", "seed@example.com"], check=True)
    (seed_path / "client.py").write_text(
        'def get_users():\n    return "/v1/users"\n',
        encoding="utf-8",
    )
    (seed_path / "test_client.py").write_text(
        'from client import get_users\n\ndef test_users():\n    assert get_users() == "/v2/users"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(seed_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(seed_path), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_path), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "-C", str(seed_path), "remote", "add", "origin", str(bare_path)], check=True)
    subprocess.run(["git", "-C", str(seed_path), "push", "-u", "origin", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(bare_path), "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    head_sha = subprocess.run(
        ["git", "-C", str(seed_path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return bare_path, head_sha


def test_lease_renewal_heartbeat_and_stale_worker_aborts_before_push(tmp_path: Path):
    """Verify renew_job_lease, worker heartbeat thread, and LeaseLostError pre-action guards."""
    db, _repo, queue, manager = _setup_db(tmp_path)
    try:
        # 1. renew_job_lease extends expiry for active worker, returns False after reclaim
        job, _ = queue.enqueue_job("acme/hb", "https://example.com/v1.yaml", "https://example.com/v2.yaml")
        t0 = datetime.now(timezone.utc)
        claimed = queue.claim_next_job("worker-1", lease_seconds=30, now=t0)
        assert claimed is not None and claimed.claim_token is not None
        assert claimed.lease_expires_at == t0 + timedelta(seconds=30)
        assert manager.verify_lease_ownership(job.id, "worker-1", claimed.claim_token, now=t0 + timedelta(seconds=5)) is True

        assert manager.renew_job_lease(job.id, "worker-1", claimed.claim_token, lease_seconds=60, now=t0 + timedelta(seconds=10)) is True
        renewed_job = manager.get_job(job.id)
        assert renewed_job is not None
        assert renewed_job.lease_expires_at == t0 + timedelta(seconds=70)

        # Worker-2 reclaims after lease expires at t0 + 71s
        reclaimed = queue.claim_next_job("worker-2", lease_seconds=120, now=t0 + timedelta(seconds=71))
        assert reclaimed is not None and reclaimed.claimed_by == "worker-2"
        assert reclaimed.claim_token is not None and reclaimed.claim_token != claimed.claim_token
        assert manager.verify_lease_ownership(job.id, "worker-1", claimed.claim_token) is False
        assert manager.verify_lease_ownership(job.id, "worker-2", reclaimed.claim_token) is True
        assert manager.renew_job_lease(job.id, "worker-1", claimed.claim_token, lease_seconds=60) is False

        # 2. Worker daemon heartbeat thread actively renews lease while job runs and stops cleanly
        hb_job, _ = queue.enqueue_job("acme/hb2", "https://example.com/v1.yaml", "https://example.com/v2.yaml")
        renew_spy_calls: list[str] = []
        orig_renew = manager.renew_job_lease

        def spy_renew(job_id: str, worker_id: str, claim_token: str, lease_seconds: int = 300, now=None) -> bool:
            renew_spy_calls.append(worker_id)
            return orig_renew(job_id, worker_id, claim_token, lease_seconds=lease_seconds, now=now)

        manager.renew_job_lease = spy_renew  # type: ignore[method-assign]
        try:
            seen_leases: list[bool] = []

            def slow_runner(**kw):
                lease_check = kw["lease_check"]
                time.sleep(0.16)
                seen_leases.append(lease_check())
                return GitHubMigrationResult(
                    repo_slug="acme/hb2",
                    base_branch="main",
                    base_commit_sha="sha-hb",
                    migration_branch="patchpr/hb2",
                    status=GitHubRunStatus.PR_CREATED,
                    pr_url="https://github.com/acme/hb2/pull/9",
                    pr_number=9,
                )

            w_hb = MigrationWorker(
                queue=queue,
                manager=manager,
                runner=slow_runner,
                worker_id="worker-hb",
                lease_seconds=30,
                sandbox_mode="local",
                heartbeat_interval=0.04,
            )
            # Claim hb_job (worker-2 still owns job, which is running with active lease)
            finished = w_hb.process_once()
            assert finished is not None and finished.id == hb_job.id
            assert finished.status == JobStatus.PR_CREATED
            assert len(renew_spy_calls) >= 2
            assert seen_leases == [True]
            assert not any(
                t.name.startswith(f"patchpr-hb-{hb_job.id[:8]}") and t.is_alive()
                for t in threading.enumerate()
            )
        finally:
            manager.renew_job_lease = orig_renew  # type: ignore[method-assign]
    finally:
        db.close()

    # 3. lease_check=lambda: False aborts runner BEFORE git push AND before PR API!
    bare_path, _ = _create_bare_repo(tmp_path)
    pr_calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pulls") and request.method == "POST":
            pr_calls.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(201, json={"number": 1, "html_url": "url"})
        return httpx.Response(200, json=[])

    mock_client = GitHubClient(
        token="ghs_lease_test_token",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    mock_edits = [
        PatchEdit(
            file_path="client.py",
            search_block='    return "/v1/users"',
            replace_block='    return "/v2/users"',
        )
    ]

    with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
        with pytest.raises(LeaseLostError, match="git push"):
            run_github_pr_migration(
                old_spec_source=OLD_SPEC,
                new_spec_source=NEW_SPEC,
                repo_slug="acme/lease-abort",
                token="ghs_lease_test_token",
                base_branch="main",
                test_cmd=f"{sys.executable} -m pytest",
                clone_url_override=str(bare_path),
                client=mock_client,
                branch_name_override="patchpr/should-never-push",
                sandbox_mode="local",
                lease_check=lambda: False,
            )

    # Zero branches pushed and zero PR API calls made
    assert (
        subprocess.run(
            ["git", "-C", str(bare_path), "branch", "--list", "patchpr/*"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        == ""
    )
    assert pr_calls == []

    # 4. Also verify lease loss AFTER push but BEFORE create_or_find_pull_request aborts with LeaseLostError
    checks = iter([True, True, False])  # runner pre-push, branches pre-push, runner pre-PR
    with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
        with pytest.raises(LeaseLostError, match="pull request"):
            run_github_pr_migration(
                old_spec_source=OLD_SPEC,
                new_spec_source=NEW_SPEC,
                repo_slug="acme/lease-abort",
                token="ghs_lease_test_token",
                base_branch="main",
                test_cmd=f"{sys.executable} -m pytest",
                clone_url_override=str(bare_path),
                client=mock_client,
                branch_name_override="patchpr/pushed-then-lost",
                sandbox_mode="local",
                lease_check=lambda: next(checks, False),
            )
    assert pr_calls == []
    assert (
        subprocess.run(
            ["git", "-C", str(bare_path), "rev-parse", "patchpr/pushed-then-lost"],
            check=True,
            capture_output=True,
            text=True,
        ).returncode
        == 0
    )

    # 5. Stale MigrationWorker hitting LeaseLostError after another worker reclaims does NOT overwrite active worker
    db2, _repo2, q2, m2 = _setup_db(tmp_path / "stale_fence")
    try:
        j_fence, _ = q2.enqueue_job("acme/fence", "https://example.com/v1.yaml", "https://example.com/v2.yaml")
        t_start = datetime(2026, 11, 29, 0, 0, 0, tzinfo=timezone.utc)

        def stale_runner(**kw):
            w_fresh = MigrationWorker(
                queue=q2,
                manager=m2,
                runner=lambda **ikw: GitHubMigrationResult(
                    repo_slug="acme/fence",
                    base_branch="main",
                    base_commit_sha="fresh-sha",
                    migration_branch="patchpr/fresh",
                    status=GitHubRunStatus.PR_CREATED,
                    pr_url="https://github.com/acme/fence/pull/7",
                    pr_number=7,
                ),
                worker_id="worker-fresh",
                lease_seconds=120,
                sandbox_mode="local",
            )
            assert w_fresh.process_once(now=t_start + timedelta(seconds=61)) is not None
            if not kw["lease_check"]():
                raise LeaseLostError("Worker lease lost before git push; aborting.")
            raise AssertionError("Should have raised LeaseLostError")

        w_stale = MigrationWorker(
            queue=q2,
            manager=m2,
            runner=stale_runner,
            worker_id="worker-stale",
            lease_seconds=30,
            sandbox_mode="local",
        )
        assert w_stale.process_once(now=t_start) is None
        final = m2.get_job(j_fence.id)
        assert final is not None
        assert final.status == JobStatus.PR_CREATED
        assert final.claimed_by == "worker-fresh"
    finally:
        db2.close()


def test_idempotent_remote_branch_recovery_skips_duplicate_push(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Pre-pushed matching remote branch skips duplicate push and creates PR; conflicting remote branch aborts safely."""
    bare_path, base_sha = _create_bare_repo(tmp_path)
    branch_name = "patchpr/api-migration-idemp"

    edit = PatchEdit(
        file_path="client.py",
        search_block='    return "/v1/users"',
        replace_block='    return "/v2/users"',
    )

    # Pre-push the exact verified migration commit to bare remote repo
    seed_clone = tmp_path / "prepush_ws"
    subprocess.run(["git", "clone", str(bare_path), str(seed_clone)], check=True, capture_output=True)
    pushed_branch = prepare_and_push_migration_branch(
        workspace_path=seed_clone,
        base_commit_sha=base_sha,
        edits=[edit],
        repo_slug="acme/idemp",
        token="ghs_prepush_tok",
        branch_name_override=branch_name,
    )
    assert pushed_branch == branch_name
    pre_pushed_sha = subprocess.run(
        ["git", "-C", str(bare_path), "rev-parse", branch_name],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Spy on branches.subprocess.run to prove ls-remote + fetch run and git push is SKIPPED
    real_run = subprocess.run
    observed_git_subcommands: list[str] = []

    def spy_branches_run(cmd, **kwargs):
        if len(cmd) >= 4 and cmd[0] == "git" and cmd[1] == "-C":
            observed_git_subcommands.append(cmd[3])
        return real_run(cmd, **kwargs)

    pr_calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/idemp/pulls":
            if request.method == "GET":
                return httpx.Response(200, json=[])
            if request.method == "POST":
                pr_calls.append(json.loads(request.content.decode("utf-8")))
                return httpx.Response(
                    201,
                    json={"number": 55, "html_url": "https://github.com/acme/idemp/pull/55"},
                )
        return httpx.Response(404)

    mock_client = GitHubClient(
        token="ghs_recover_tok",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )

    with (
        monkeypatch.context() as m,
        patch("patchpr.pipeline.generate_patches", return_value=[edit]),
    ):
        m.setattr("patchpr.integrations.github.branches.subprocess.run", spy_branches_run)
        result = run_github_pr_migration(
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            repo_slug="acme/idemp",
            token="ghs_recover_tok",
            base_branch="main",
            test_cmd=f"{sys.executable} -m pytest",
            clone_url_override=str(bare_path),
            client=mock_client,
            branch_name_override=branch_name,
            sandbox_mode="local",
        )

    assert result.status == GitHubRunStatus.PR_CREATED
    assert result.migration_branch == branch_name
    assert result.pr_number == 55
    assert "ls-remote" in observed_git_subcommands
    assert "fetch" in observed_git_subcommands
    assert "push" not in observed_git_subcommands
    assert len(pr_calls) == 1

    post_recovery_sha = subprocess.run(
        ["git", "-C", str(bare_path), "rev-parse", branch_name],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert post_recovery_sha == pre_pushed_sha

    # Conflicting remote branch with different content fails safely without force-pushing
    conflict_branch = "patchpr/api-migration-conflict"
    conflict_ws = tmp_path / "conflict_seed"
    subprocess.run(["git", "clone", str(bare_path), str(conflict_ws)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(conflict_ws), "checkout", "-b", conflict_branch], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(conflict_ws), "config", "user.name", "Other"], check=True)
    subprocess.run(["git", "-C", str(conflict_ws), "config", "user.email", "other@example.com"], check=True)
    (conflict_ws / "client.py").write_text("CONFLICTING = True\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(conflict_ws), "add", "client.py"], check=True)
    subprocess.run(["git", "-C", str(conflict_ws), "commit", "-m", "conflict"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(conflict_ws), "push", "origin", conflict_branch], check=True, capture_output=True)
    conflict_remote_sha = subprocess.run(
        ["git", "-C", str(bare_path), "rev-parse", conflict_branch],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    local_ws = tmp_path / "local_conflict"
    subprocess.run(["git", "clone", str(bare_path), str(local_ws)], check=True, capture_output=True)
    with pytest.raises(RuntimeError, match="conflicting content"):
        prepare_and_push_migration_branch(
            workspace_path=local_ws,
            base_commit_sha=base_sha,
            edits=[edit],
            repo_slug="acme/idemp",
            token="ghs_recover_tok",
            branch_name_override=conflict_branch,
        )
    assert (
        subprocess.run(
            ["git", "-C", str(bare_path), "rev-parse", conflict_branch],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        == conflict_remote_sha
    )


def test_requeue_job_api_and_pr_only_resume_skips_llm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """POST /jobs/{id}/retry enforces auth & 409 conflicts, and worker resumes at PR creation without calling LLM."""
    db, _repo, queue, manager = _setup_db(tmp_path)
    api_key = "h2_retry_secret_key"
    auth_headers = {"Authorization": f"Bearer {api_key}"}
    app = create_app(db=db, webhook_secret="wh_sec", api_key=api_key)

    try:
        with TestClient(app) as client:
            job, _ = queue.enqueue_job(
                repo_slug="acme/resume-repo",
                old_spec_source="https://example.com/v1.yaml",
                new_spec_source="https://example.com/v2.yaml",
                base_branch="main",
            )

            # Unauthenticated -> 401; unknown job -> 404; queued job -> 409
            assert client.post(f"/jobs/{job.id}/retry").status_code == 401
            assert client.post("/jobs/does-not-exist/retry", headers=auth_headers).status_code == 404
            assert client.post(f"/jobs/{job.id}/retry", headers=auth_headers).status_code == 409

            # Claim, verify, then fail with error_stage="pr_creation" and recorded migration_branch
            claimed = queue.claim_next_job("worker-crash", lease_seconds=300)
            assert claimed is not None
            # Running job -> 409
            assert client.post(f"/jobs/{job.id}/retry", headers=auth_headers).status_code == 409

            branch_name = f"patchpr/api-migration-{job.id[:8]}"
            sample_change = BreakingChange(
                change_type=ChangeType.ENDPOINT_REMOVED,
                method="GET",
                path="/v1/users",
                summary="Endpoint removed",
            )
            manager.mark_verified(
                job.id,
                commit_sha="abc123base",
                migration_branch=branch_name,
                details={
                    "base_branch": "main",
                    "migration_branch": branch_name,
                    "modified_files": ["client.py"],
                    "changes": [sample_change.model_dump(mode="json")],
                },
                expected_claimed_by="worker-crash",
            )
            failed = manager.mark_failed(
                job.id,
                stage="pr_creation",
                error_message="GitHub 502 Bad Gateway",
                commit_sha="abc123base",
                migration_branch=branch_name,
                expected_claimed_by="worker-crash",
            )
            assert failed.status == JobStatus.FAILED
            assert failed.migration_branch == branch_name

            # Requeue via authenticated POST /jobs/{id}/retry -> 202 Accepted
            retry_resp = client.post(f"/jobs/{job.id}/retry", headers=auth_headers)
            assert retry_resp.status_code == 202
            requeued = retry_resp.json()
            assert requeued["status"] == "queued"
            assert requeued["claimed_by"] is None
            assert requeued["lease_expires_at"] is None
            assert requeued["migration_branch"] == branch_name

            # Poison LLM, sandbox, clone, and push: PR-only resume must skip them all
            def poison(*args, **kwargs):
                raise AssertionError("PR-only resume must NOT invoke LLM, sandbox, clone, or push!")

            monkeypatch.setattr("patchpr.pipeline.generate_patches", poison)
            monkeypatch.setattr("patchpr.patcher.generate_patches", poison)
            monkeypatch.setattr("patchpr.verifier.verify_in_sandbox", poison)
            monkeypatch.setattr("patchpr.integrations.github.clone.clone_workspace", poison)
            monkeypatch.setattr("patchpr.integrations.github.branches.prepare_and_push_migration_branch", poison)
            monkeypatch.setenv("GITHUB_TOKEN", "ghs_resume_pr_token_123")

            pr_resume_calls: list[dict] = []

            def fake_create_or_find_pr(**kwargs):
                pr_resume_calls.append(kwargs)
                return 101, "https://github.com/acme/resume-repo/pull/101"

            monkeypatch.setattr(
                "patchpr.integrations.github.pull_requests.create_or_find_pull_request",
                fake_create_or_find_pr,
            )

            worker = MigrationWorker(
                queue=queue,
                manager=manager,
                worker_id="worker-resumer",
                sandbox_mode="local",
            )
            resumed = worker.process_once()
            assert resumed is not None
            assert resumed.status == JobStatus.PR_CREATED
            assert resumed.migration_branch == branch_name

            assert len(pr_resume_calls) == 1
            assert pr_resume_calls[0]["repo_slug"] == "acme/resume-repo"
            assert pr_resume_calls[0]["migration_branch"] == branch_name
            assert pr_resume_calls[0]["base_branch"] == "main"
            assert [e.file_path for e in pr_resume_calls[0]["edits"]] == ["client.py"]
            assert len(pr_resume_calls[0]["changes"]) == 1

            pr_record = manager.get_pull_request(job.id)
            assert pr_record is not None
            assert pr_record.pr_number == 101
            assert pr_record.github_pr_url == "https://github.com/acme/resume-repo/pull/101"

            # Completed pr_created job cannot be retried -> 409 Conflict
            assert client.post(f"/jobs/{job.id}/retry", headers=auth_headers).status_code == 409

            events = manager.get_job_events(job.id)
            assert [e.event_type for e in events] == [
                "job_created",
                "job_queued",
                "job_claimed",
                "job_verified",
                "job_failed",
                "job_requeued",
                "job_claimed",
                "job_verified",
                "pr_created",
            ]

            # needs_review jobs can also be requeued via POST /jobs/{id}/retry -> 202
            nr_job, _ = queue.enqueue_job(
                repo_slug="acme/nr-repo",
                old_spec_source="https://example.com/v1.yaml",
                new_spec_source="https://example.com/v2.yaml",
            )
            queue.claim_next_job("worker-nr")
            manager.mark_needs_review(
                nr_job.id,
                reason="Sandbox unavailable",
                stage="sandbox",
                expected_claimed_by="worker-nr",
            )
            nr_retry = client.post(f"/jobs/{nr_job.id}/retry", headers=auth_headers)
            assert nr_retry.status_code == 202
            assert nr_retry.json()["status"] == "queued"
            assert nr_retry.json()["claimed_by"] is None
    finally:
        db.close()


def test_retry_replays_immutable_spec_snapshots_after_remote_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Attempt 1 persists snapshots then fails push; retry uses stored snapshots even after remote URLs mutate."""
    import hashlib
    import socket
    from patchpr.storage.repositories import SpecProvenanceMismatchError

    db, repo, queue, manager = _setup_db(tmp_path)
    bare_path, _ = _create_bare_repo(tmp_path)

    old_url = "https://specs.example.com/v1/openapi.yaml"
    new_url = "https://specs.example.com/v2/openapi.yaml"
    remote_specs: dict[str, str] = {
        old_url: OLD_SPEC,
        new_url: NEW_SPEC,
    }
    fetch_calls: list[str] = []

    monkeypatch.setattr(
        "patchpr.integrations.github.client.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_snapshot_replay_tok_123")

    real_httpx_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/snap-replay/pulls":
            if request.method == "GET":
                return httpx.Response(200, json=[])
            if request.method == "POST":
                return httpx.Response(
                    201,
                    json={"number": 88, "html_url": "https://github.com/acme/snap-replay/pull/88"},
                )
        raise AssertionError(f"Unexpected GitHub API call: {request.method} {request.url}")

    def spy_fetch(self, source: str, *, allow_local_files: bool = True) -> str:
        assert allow_local_files is False
        fetch_calls.append(source)
        return remote_specs[source]

    monkeypatch.setattr("patchpr.integrations.github.client.GitHubClient.fetch_spec", spy_fetch)
    monkeypatch.setattr(
        "patchpr.integrations.github.runner.GitHubClient",
        lambda token=None, api_base="https://api.github.com": GitHubClient(
            token=token,
            api_base=api_base,
            client=real_httpx_client(
                transport=httpx.MockTransport(handler),
                headers={"Authorization": f"Bearer {token}"} if token else {},
            ),
        ),
    )

    edit = PatchEdit(
        file_path="client.py",
        search_block='    return "/v1/users"',
        replace_block='    return "/v2/users"',
    )

    try:
        job, _ = queue.enqueue_job(
            repo_slug="acme/snap-replay",
            old_spec_source=old_url,
            new_spec_source=new_url,
            base_branch="main",
        )

        # Attempt 1: fetches specs, records snapshots, verifies patch, then fails at git push
        worker1 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=lambda **kw: run_github_pr_migration(
                **kw,
                test_cmd=f"{sys.executable} -m pytest",
                clone_url_override=str(bare_path),
            ),
            worker_id="worker-attempt-1",
            sandbox_mode="local",
        )
        with (
            patch("patchpr.pipeline.generate_patches", return_value=[edit]),
            patch(
                "patchpr.integrations.github.runner.prepare_and_push_migration_branch",
                side_effect=RuntimeError("simulated git push failure"),
            ),
        ):
            res1 = worker1.process_once()

        assert res1 is not None
        assert res1.status == JobStatus.FAILED
        assert res1.error_stage == "push"
        expected_old_sha = hashlib.sha256(OLD_SPEC.encode("utf-8")).hexdigest()
        expected_new_sha = hashlib.sha256(NEW_SPEC.encode("utf-8")).hexdigest()
        assert res1.old_spec_sha256 == expected_old_sha
        assert res1.new_spec_sha256 == expected_new_sha
        assert fetch_calls == [old_url, new_url]

        # record_spec_provenance must NEVER silently overwrite recorded hashes
        with pytest.raises(SpecProvenanceMismatchError):
            repo.record_spec_provenance(
                job.id,
                old_spec_sha256="0" * 64,
                new_spec_sha256=expected_new_sha,
            )

        # Mutate remote URLs to completely different OpenAPI content before retry!
        mutated_old = OLD_SPEC.replace("/v1/users", "/v1/completely_different")
        mutated_new = NEW_SPEC.replace("/v2/users", "/v2/completely_different")
        remote_specs[old_url] = mutated_old
        remote_specs[new_url] = mutated_new
        fetch_calls.clear()

        # Requeue and retry
        requeued = manager.requeue_job(job.id)
        assert requeued.status == JobStatus.QUEUED

        worker2 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=lambda **kw: run_github_pr_migration(
                **kw,
                test_cmd=f"{sys.executable} -m pytest",
                clone_url_override=str(bare_path),
            ),
            worker_id="worker-attempt-2",
            sandbox_mode="local",
        )
        with patch("patchpr.pipeline.generate_patches", return_value=[edit]):
            res2 = worker2.process_once()

        assert res2 is not None
        assert res2.status == JobStatus.PR_CREATED
        assert res2.old_spec_sha256 == expected_old_sha
        assert res2.new_spec_sha256 == expected_new_sha
        assert fetch_calls == []  # Never hit mutated remote URLs on retry!
        pr = manager.get_pull_request(job.id)
        assert pr is not None and pr.pr_number == 88
    finally:
        db.close()


def test_retry_oversized_spec_without_snapshot_fails_closed_when_remote_mutates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """When >5 MB spec has hash recorded without stored snapshot, remote mutation on retry fails closed."""
    import hashlib
    from patchpr.storage.repositories import MAX_SPEC_SNAPSHOT_BYTES

    db, _repo, queue, manager = _setup_db(tmp_path)
    bare_path, _ = _create_bare_repo(tmp_path)

    oversized_old = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Oversized API", "version": "1.0.0"},
            "paths": {"/v1/users": {"get": {"operationId": "listUsers", "responses": {"200": {"description": "OK"}}}}},
            "x-padding": "a" * (MAX_SPEC_SNAPSHOT_BYTES + 1024),
        }
    )
    assert len(oversized_old.encode("utf-8")) > MAX_SPEC_SNAPSHOT_BYTES

    old_url = "https://specs.example.com/big/v1.json"
    new_url = "https://specs.example.com/big/v2.yaml"
    remote_specs: dict[str, str] = {
        old_url: oversized_old,
        new_url: NEW_SPEC,
    }
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_oversized_replay_tok_123")
    monkeypatch.setattr(
        "patchpr.integrations.github.client.GitHubClient.fetch_spec",
        lambda self, source, *, allow_local_files=True: remote_specs[source],
    )

    edit = PatchEdit(
        file_path="client.py",
        search_block='    return "/v1/users"',
        replace_block='    return "/v2/users"',
    )

    try:
        job, _ = queue.enqueue_job(
            repo_slug="acme/big-replay",
            old_spec_source=old_url,
            new_spec_source=new_url,
            base_branch="main",
        )

        worker1 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=lambda **kw: run_github_pr_migration(
                **kw,
                test_cmd=f"{sys.executable} -m pytest",
                clone_url_override=str(bare_path),
            ),
            worker_id="worker-big-1",
            sandbox_mode="local",
        )
        with (
            patch("patchpr.pipeline.generate_patches", return_value=[edit]),
            patch(
                "patchpr.integrations.github.runner.prepare_and_push_migration_branch",
                side_effect=RuntimeError("push timeout"),
            ),
        ):
            res1 = worker1.process_once()

        assert res1 is not None
        assert res1.status == JobStatus.FAILED
        assert res1.error_stage == "push"
        expected_old_sha = hashlib.sha256(oversized_old.encode("utf-8")).hexdigest()
        assert res1.old_spec_sha256 == expected_old_sha
        snap_row = manager.get_spec_snapshot(expected_old_sha)
        assert snap_row is not None and snap_row.content_text is None

        # Mutate oversized remote spec before retry
        remote_specs[old_url] = oversized_old.replace("/v1/users", "/v1/mutated_users")
        manager.requeue_job(job.id)

        def fail_if_called(*args, **kwargs):
            raise AssertionError("Must fail closed on provenance mismatch without cloning or patching!")

        monkeypatch.setattr("patchpr.integrations.github.runner.clone_workspace", fail_if_called)
        monkeypatch.setattr("patchpr.pipeline.generate_patches", fail_if_called)

        worker2 = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=lambda **kw: run_github_pr_migration(
                **kw,
                test_cmd=f"{sys.executable} -m pytest",
                clone_url_override=str(bare_path),
            ),
            worker_id="worker-big-2",
            sandbox_mode="local",
        )
        res2 = worker2.process_once()
        assert res2 is not None
        assert res2.status == JobStatus.NEEDS_REVIEW
        assert res2.error_stage == "spec_provenance"
        assert res2.old_spec_sha256 == expected_old_sha
        assert res2.error_message is not None
        assert "snapshot" in res2.error_message.lower()
    finally:
        db.close()


def test_same_worker_two_threads_fencing_claim_token_rejects_stale_thread(
    tmp_path: Path,
):
    """Two threads in the same worker process (same worker_id): expired Thread 1 is fenced by claim_token."""
    db, _repo, queue, manager = _setup_db(tmp_path / "same_worker_fence")
    bare_path, _ = _create_bare_repo(tmp_path / "same_worker_git")
    try:
        job, _ = queue.enqueue_job(
            "acme/same-worker-fence",
            "https://example.com/v1.yaml",
            "https://example.com/v2.yaml",
            base_branch="main",
        )
        t0 = datetime.now(timezone.utc)
        claim1 = queue.claim_next_job("shared-worker", lease_seconds=20, now=t0)
        assert claim1 is not None and claim1.claim_token is not None

        # Simulate lease expiry and Thread 2 in the SAME worker_id reclaiming the job
        claim2 = queue.claim_next_job(
            "shared-worker",
            lease_seconds=120,
            now=t0 + timedelta(seconds=25),
        )
        assert claim2 is not None and claim2.claim_token is not None
        assert claim2.claimed_by == "shared-worker"
        assert claim2.claim_token != claim1.claim_token

        # Thread 1 (old claim_token) is rejected by lease renewal, ownership verify, and DB transition
        assert manager.verify_lease_ownership(job.id, "shared-worker", claim1.claim_token) is False
        assert manager.verify_lease_ownership(job.id, "shared-worker", claim2.claim_token) is True
        assert manager.renew_job_lease(job.id, "shared-worker", claim1.claim_token, lease_seconds=60) is False

        with pytest.raises(LeaseLostError):
            manager.mark_verified(
                job.id,
                expected_claimed_by="shared-worker",
                expected_claim_token=claim1.claim_token,
            )

        # Also prove Thread 1 running run_github_pr_migration is blocked before git push and PR creation
        pr_calls: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/pulls") and request.method == "POST":
                pr_calls.append(json.loads(request.content.decode("utf-8")))
                return httpx.Response(201, json={"number": 1, "html_url": "url"})
            return httpx.Response(200, json=[])

        mock_client = GitHubClient(
            token="ghs_same_worker_tok",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
        )
        mock_edits = [
            PatchEdit(
                file_path="client.py",
                search_block='    return "/v1/users"',
                replace_block='    return "/v2/users"',
            )
        ]
        stale_lease_check = lambda: manager.verify_lease_ownership(
            job.id, "shared-worker", claim1.claim_token  # type: ignore[arg-type]
        )
        with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
            with pytest.raises(LeaseLostError, match="git push"):
                run_github_pr_migration(
                    old_spec_source=OLD_SPEC,
                    new_spec_source=NEW_SPEC,
                    repo_slug="acme/same-worker-fence",
                    token="ghs_same_worker_tok",
                    base_branch="main",
                    test_cmd=f"{sys.executable} -m pytest",
                    clone_url_override=str(bare_path),
                    client=mock_client,
                    branch_name_override="patchpr/stale-thread-should-not-push",
                    sandbox_mode="local",
                    lease_check=stale_lease_check,
                )

        assert (
            subprocess.run(
                ["git", "-C", str(bare_path), "branch", "--list", "patchpr/*"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            == ""
        )
        assert pr_calls == []

        # Thread 2 (active claim_token) completes verified + PR_CREATED cleanly
        verified2 = manager.mark_verified(
            job.id,
            commit_sha="sha-2",
            migration_branch="patchpr/fresh-thread-2",
            expected_claimed_by="shared-worker",
            expected_claim_token=claim2.claim_token,
        )
        assert verified2.status == JobStatus.VERIFIED
        created2 = manager.mark_pr_created(
            job.id,
            pr_url="https://github.com/acme/same-worker-fence/pull/12",
            pr_number=12,
            branch_name="patchpr/fresh-thread-2",
            expected_claimed_by="shared-worker",
            expected_claim_token=claim2.claim_token,
        )
        assert created2.status == JobStatus.PR_CREATED
    finally:
        db.close()


def test_verify_lease_ownership_rejects_expired_lease_even_before_reclaim(tmp_path: Path):
    """verify_lease_ownership returns False when now >= lease_expires_at even before reclaim."""
    db, _repo, queue, manager = _setup_db(tmp_path / "expired_ownership")
    try:
        job, _ = queue.enqueue_job(
            "acme/expiry",
            "https://example.com/v1.yaml",
            "https://example.com/v2.yaml",
        )
        t0 = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
        claimed = queue.claim_next_job("worker-1", lease_seconds=30, now=t0)
        assert claimed is not None and claimed.claim_token is not None

        assert (
            manager.verify_lease_ownership(
                job.id,
                "worker-1",
                claimed.claim_token,
                now=t0 + timedelta(seconds=29),
            )
            is True
        )
        assert (
            manager.verify_lease_ownership(
                job.id,
                "worker-1",
                claimed.claim_token,
                now=t0 + timedelta(seconds=30),
            )
            is False
        )
        assert (
            manager.verify_lease_ownership(
                job.id,
                "worker-1",
                claimed.claim_token,
                now=t0 + timedelta(seconds=31),
            )
            is False
        )
        assert (
            manager.renew_job_lease(
                job.id,
                "worker-1",
                claimed.claim_token,
                lease_seconds=60,
                now=t0 + timedelta(seconds=30),
            )
            is False
        )
    finally:
        db.close()


def test_stale_base_commit_aborts_push_and_returns_needs_review(tmp_path: Path):
    """Advancing bare remote base branch mid-run aborts push/PR and returns NEEDS_REVIEW (stale_base_commit)."""
    bare_path, old_sha = _create_bare_repo(tmp_path / "stale_base")

    pr_calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pulls") and request.method == "POST":
            pr_calls.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(201, json={"number": 1, "html_url": "url"})
        return httpx.Response(200, json=[])

    mock_client = GitHubClient(
        token="ghs_stale_base_tok",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    mock_edits = [
        PatchEdit(
            file_path="client.py",
            search_block='    return "/v1/users"',
            replace_block='    return "/v2/users"',
        )
    ]

    advanced_sha_holder: list[str] = []

    def advance_remote_during_patch(*args, **kwargs):
        pusher = tmp_path / "concurrent_pusher"
        subprocess.run(["git", "clone", str(bare_path), str(pusher)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(pusher), "config", "user.name", "Other"], check=True)
        subprocess.run(["git", "-C", str(pusher), "config", "user.email", "other@example.com"], check=True)
        (pusher / "README.md").write_text("concurrent base advance\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(pusher), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(pusher), "commit", "-m", "advance base"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(pusher), "push", "origin", "main"], check=True, capture_output=True)
        new_sha = subprocess.run(
            ["git", "-C", str(pusher), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        advanced_sha_holder.append(new_sha)
        return mock_edits

    with patch("patchpr.pipeline.generate_patches", side_effect=advance_remote_during_patch):
        res = run_github_pr_migration(
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            repo_slug="acme/stale-base",
            token="ghs_stale_base_tok",
            base_branch="main",
            test_cmd=f"{sys.executable} -m pytest",
            clone_url_override=str(bare_path),
            client=mock_client,
            branch_name_override="patchpr/should-not-push-stale",
            sandbox_mode="local",
        )

    assert len(advanced_sha_holder) == 1
    new_sha = advanced_sha_holder[0]
    assert new_sha != old_sha
    assert res.status == GitHubRunStatus.NEEDS_REVIEW
    assert res.error_stage == "stale_base_commit"
    assert res.error_message is not None
    assert old_sha in res.error_message
    assert new_sha in res.error_message
    assert (
        subprocess.run(
            ["git", "-C", str(bare_path), "branch", "--list", "patchpr/*"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        == ""
    )
    assert pr_calls == []


def test_worker_does_not_mutate_os_environ_sandbox_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """MigrationWorker passes sandbox_mode explicitly and never mutates os.environ['PATCHPR_SANDBOX_MODE']."""
    import os

    db, _repo, queue, manager = _setup_db(tmp_path / "env_immut")
    try:
        for i in range(4):
            queue.enqueue_job(
                f"acme/env-{i}",
                "https://example.com/v1.yaml",
                "https://example.com/v2.yaml",
            )

        monkeypatch.setenv("PATCHPR_SANDBOX_MODE", "sentinel_mode")
        seen_env_during_run: list[tuple[str | None, str | None]] = []
        stop_event = threading.Event()
        lock = threading.Lock()

        def spy_runner(**kw):
            time.sleep(0.03)
            with lock:
                seen_env_during_run.append(
                    (os.environ.get("PATCHPR_SANDBOX_MODE"), kw.get("sandbox_mode"))
                )
                if len(seen_env_during_run) >= 4:
                    stop_event.set()
            return GitHubMigrationResult(
                repo_slug=kw["repo_slug"],
                base_branch="main",
                status=GitHubRunStatus.NO_CHANGES,
            )

        worker = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=spy_runner,
            worker_id="w-env-safe",
            poll_interval=0.01,
            sandbox_mode="docker",
            concurrency=2,
        )
        worker.run_forever(stop_event=stop_event)

        assert len(seen_env_during_run) == 4
        assert all(env_val == "sentinel_mode" and kw_val == "docker" for env_val, kw_val in seen_env_during_run)
        assert os.environ.get("PATCHPR_SANDBOX_MODE") == "sentinel_mode"
    finally:
        db.close()
