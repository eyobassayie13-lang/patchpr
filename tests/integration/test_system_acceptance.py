"""Final pre-SaaS system acceptance & failure-injection suite (SYS-01 through SYS-10)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import time
from typing import Any, Optional

from fastapi.testclient import TestClient
import pytest

from patchpr.api.app import create_app
from patchpr.differ import diff_openapi_specs
from patchpr.integrations.github.client import GitHubClient, validate_external_https_url
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    ChangeType,
    GitHubRunStatus,
    JobStatus,
    LeaseLostError,
    MigrationOutcome,
    PatchBatch,
    PatchEdit,
    SandboxUnavailableError,
    WorkspaceQuotaExceededError,
)
from patchpr.pipeline import run_pipeline
from patchpr.sandbox.executor import DockerSandboxExecutor, LocalSubprocessExecutor
from patchpr.sandbox.workspace import (
    enforce_workspace_quotas,
    validate_dependency_manifests,
)
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.verifier import verify_in_sandbox

# Phase 4: fixture moves carry a matching operationId, so the /v1 -> /v2 move is deterministic
# (inferred moves now require review; these tests exercise PR/worker paths, not inference).

OLD_SPEC = """openapi: 3.0.3
info:
  title: Acceptance API
  version: 1.0.0
paths:
  /v1/users:
    get:
      operationId: listUsers
      responses:
        '200':
          description: OK
"""

NEW_SPEC = """openapi: 3.0.3
info:
  title: Acceptance API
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
    db = Database(db_path=tmp_path / "sys_accept.db")
    repo = JobRepository(db)
    repo.init_schema()
    return db, repo, JobQueue(repo), JobManager(repo)


def _init_git_repo(tmp_path: Path, files: dict[str, str], branch: str = "main") -> tuple[Path, str]:
    bare_path = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare_path)], check=True, capture_output=True)

    seed = tmp_path / "seed"
    seed.mkdir()
    subprocess.run(["git", "init", str(seed)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.name", "Acceptance"], check=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.email", "accept@example.com"], check=True)
    for rel, content in files.items():
        target = seed / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(seed), "add", "."], check=True)
    subprocess.run(["git", "-C", str(seed), "commit", "-m", "initial commit"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed), "branch", "-M", branch], check=True)
    subprocess.run(["git", "-C", str(seed), "remote", "add", "origin", str(bare_path)], check=True)
    subprocess.run(["git", "-C", str(seed), "push", "-u", "origin", branch], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(bare_path), "symbolic-ref", "HEAD", f"refs/heads/{branch}"], check=True)
    sha = subprocess.run(
        ["git", "-C", str(seed), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return bare_path, sha


class _StubLLMClient:
    """Deterministic callable stub returning preconfigured PatchBatch."""

    def __init__(self, edits: list[PatchEdit]) -> None:
        self._edits = edits
        self.calls = 0

    def __call__(self, *args: Any, **kwargs: Any) -> PatchBatch:
        self.calls += 1
        return PatchBatch(edits=list(self._edits))


def test_sys_01_concurrent_worker_race_and_stale_lease_overwrite(tmp_path: Path):
    """SYS-01: Expired or reclaimed leases reject stale workers, including stale same-worker_id threads."""
    db, repo, queue, manager = _setup_db(tmp_path)
    try:
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(seconds=10)
        t2 = t1 + timedelta(seconds=120)

        job, is_duplicate = queue.enqueue_job(
            repo_slug="acme/sys01",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            base_branch="main",
        )
        assert is_duplicate is False

        claim_a = queue.claim_next_job("worker-a", lease_seconds=5, now=t0)
        assert claim_a is not None
        assert claim_a.claim_token is not None

        # Only one job exists, so concurrent claim at t0 yields None
        assert queue.claim_next_job("worker-b", lease_seconds=60, now=t0) is None

        # After lease expiry at t1, worker-b reclaims with a fresh claim_token
        claim_b = queue.claim_next_job("worker-b", lease_seconds=60, now=t1)
        assert claim_b is not None
        assert claim_b.id == job.id
        assert claim_b.claimed_by == "worker-b"
        assert claim_b.claim_token is not None
        assert claim_b.claim_token != claim_a.claim_token

        # Stale worker-a is fenced out everywhere
        assert manager.verify_lease_ownership(job.id, "worker-a", claim_a.claim_token, now=t1) is False
        assert manager.renew_job_lease(job.id, "worker-a", claim_a.claim_token, lease_seconds=60, now=t1) is False
        with pytest.raises((LeaseLostError, ValueError)):
            manager.mark_verified(
                job.id,
                expected_claimed_by="worker-a",
                expected_claim_token=claim_a.claim_token,
                now=t1,
            )

        # Same worker_id reclaiming after t2 invalidates its own stale thread's claim_token
        claim_b2 = queue.claim_next_job("worker-b", lease_seconds=60, now=t2)
        assert claim_b2 is not None
        assert claim_b2.claim_token != claim_b.claim_token

        assert manager.verify_lease_ownership(job.id, "worker-b", claim_b.claim_token, now=t2) is False
        with pytest.raises(LeaseLostError):
            manager.mark_verified(
                job.id,
                expected_claimed_by="worker-b",
                expected_claim_token=claim_b.claim_token,
                now=t2,
            )

        # Only the active fencing token transitions the job cleanly
        verified = manager.mark_verified(
            job.id,
            commit_sha="abc123",
            migration_branch=f"patchpr/api-migration-{job.id[:8]}",
            expected_claimed_by="worker-b",
            expected_claim_token=claim_b2.claim_token,
            now=t2,
        )
        assert verified.status == JobStatus.VERIFIED
    finally:
        db.close()


def test_sys_02_worker_crash_mid_job_and_stale_running_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """SYS-02: A crashed worker leaving a stale 'running' lease is safely reclaimed and completed."""
    bare_path, base_sha = _init_git_repo(
        tmp_path,
        {
            "client.py": 'def get_users():\n    return "/v1/users"\n',
            "test_client.py": (
                "from client import get_users\n\n"
                "def test_users():\n"
                '    assert get_users() == "/v2/users"\n'
            ),
        },
    )
    db, repo, queue, manager = _setup_db(tmp_path)
    try:
        t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
        job, _ = queue.enqueue_job(
            repo_slug="acme/sys02",
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            base_branch="main",
        )
        # Simulated crash: worker-dead claimed at t0 with 5s lease and died mid-job
        crashed = queue.claim_next_job("worker-dead", lease_seconds=5, now=t0)
        assert crashed is not None
        assert crashed.status == JobStatus.RUNNING

        stub_llm = _StubLLMClient(
            [
                PatchEdit(
                    file_path="client.py",
                    search_block='    return "/v1/users"',
                    replace_block='    return "/v2/users"',
                )
            ]
        )

        class _FakeGH:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def __enter__(self) -> "_FakeGH":
                return self

            def __exit__(self, *args: Any) -> None:
                pass

            def close(self) -> None:
                pass

            def get_repository(self, slug: str) -> dict[str, Any]:
                return {"default_branch": "main"}

            def fetch_spec(self, source: str, *, allow_local_files: bool = True) -> str:
                return source

            def list_pull_requests(
                self, slug: str, *, head: Optional[str] = None, base: Optional[str] = None, state: str = "open"
            ) -> list[dict[str, Any]]:
                return []

            def create_pull_request(self, **kwargs: Any) -> dict[str, Any]:
                return {
                    "number": 42,
                    "html_url": "https://github.com/acme/sys02/pull/42",
                    "state": "open",
                    "head": {"ref": kwargs["head"]},
                }

        monkeypatch.setenv("GITHUB_TOKEN", "ghs_sys02_fake")
        monkeypatch.setattr("patchpr.integrations.github.runner.GitHubClient", _FakeGH)

        recovery_worker = MigrationWorker(
            queue=queue,
            manager=manager,
            worker_id="worker-recover",
            lease_seconds=120,
            sandbox_mode="local",
            runner=lambda **kw: run_github_pr_migration(
                clone_url_override=str(bare_path),
                patcher_client=stub_llm,
                **kw,
            ),
        )

        processed = recovery_worker.process_once()
        assert processed is not None
        assert processed.status == JobStatus.PR_CREATED
        assert processed.migration_branch == f"patchpr/api-migration-{job.id[:8]}"
        pr_rec = manager.get_pull_request(job.id)
        assert pr_rec is not None
        assert pr_rec.pr_number == 42

        claim_events = [e for e in manager.get_job_events(job.id) if e.event_type == "job_claimed"]
        assert len(claim_events) == 2
        assert claim_events[0].details["worker_id"] == "worker-dead"
        assert claim_events[1].details["worker_id"] == "worker-recover"
        assert claim_events[1].details["recovered"] is True
        assert claim_events[1].details["claim_token"] != claim_events[0].details["claim_token"]
    finally:
        db.close()


def test_sys_03_webhook_replay_and_duplicate_delivery_idempotency(tmp_path: Path):
    """SYS-03: Webhook replay deduplicates on X-GitHub-Delivery and rejects invalid HMAC signatures."""
    db, _repo, _queue, manager = _setup_db(tmp_path)
    secret = "sys03_webhook_secret"
    app = create_app(db=db, webhook_secret=secret, api_key="sys03_api_key",
                     webhook_routes={"acme/sys03": {}})  # F-1: untenanted pushes need an explicit route
    payload = {
        "ref": "refs/heads/main",
        "before": "1" * 40,
        "after": "2" * 40,
        "repository": {"full_name": "acme/sys03", "default_branch": "main"},
        "commits": [{"added": [], "modified": ["openapi.yaml"]}],
    }
    raw_body = json.dumps(payload).encode("utf-8")
    valid_sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    headers = {
        "X-GitHub-Event": "push",
        "X-GitHub-Delivery": "delivery-sys03-001",
        "X-Hub-Signature-256": valid_sig,
        "Content-Type": "application/json",
    }

    try:
        with TestClient(app) as client:
            # Tampered signature rejected cleanly without creating a job
            bad_headers = dict(headers)
            bad_headers["X-Hub-Signature-256"] = "sha256=" + "0" * 64
            bad_resp = client.post("/webhooks/github", content=raw_body, headers=bad_headers)
            assert bad_resp.status_code == 401
            assert manager.list_jobs() == []

            # First valid delivery enqueues 1 job
            first_resp = client.post("/webhooks/github", content=raw_body, headers=headers)
            assert first_resp.status_code == 202
            first_body = first_resp.json()
            assert first_body["status"] == "queued"

            # Replayed identical delivery returns 200 duplicate referencing same job_id
            replay_resp = client.post("/webhooks/github", content=raw_body, headers=headers)
            assert replay_resp.status_code == 200
            replay_body = replay_resp.json()
            assert replay_body["status"] == "duplicate"
            assert replay_body["job_id"] == first_body["job_id"]
            assert len(manager.list_jobs()) == 1
    finally:
        db.close()


def test_sys_04_untrusted_patch_tampering_rejected_and_host_files_untouched(tmp_path: Path):
    """SYS-04: Tampered test assertions and sensitive-file edits fail policy checks without modifying host repo."""
    repo = tmp_path / "repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    ci_file = repo / ".github" / "workflows" / "ci.yml"
    ci_file.write_text("on: [push]\n", encoding="utf-8")
    client_py = repo / "client.py"
    client_py.write_text('def get_users():\n    return "/v1/users"\n', encoding="utf-8")
    test_py = repo / "test_client.py"
    original_test = 'from client import get_users\n\ndef test_users():\n    assert get_users() == "/v2/users"\n'
    test_py.write_text(original_test, encoding="utf-8")

    tampered_client = _StubLLMClient(
        [
            PatchEdit(
                file_path="test_client.py",
                search_block='    assert get_users() == "/v2/users"',
                replace_block="    assert True",
            ),
            PatchEdit(
                file_path=".github/workflows/ci.yml",
                search_block="on: [push]",
                replace_block="on: [pull_request_target]",
            ),
        ]
    )

    result = run_pipeline(
        OLD_SPEC,
        NEW_SPEC,
        repo,
        apply=True,
        client=tampered_client,
        sandbox_mode="local",
    )

    assert result.verification_passed is False
    assert result.outcome in (MigrationOutcome.NEEDS_REVIEW, MigrationOutcome.VERIFICATION_FAILED)
    policy_text = " ".join(result.unapplied_errors) + "\n" + result.verification_output
    assert "POLICY VIOLATION" in policy_text
    # Host files must remain byte-for-byte untouched
    assert client_py.read_text(encoding="utf-8") == 'def get_users():\n    return "/v1/users"\n'
    assert test_py.read_text(encoding="utf-8") == original_test
    assert ci_file.read_text(encoding="utf-8") == "on: [push]\n"


def test_sys_05_runaway_process_timeout_output_cap_and_workspace_quota(tmp_path: Path):
    """SYS-05: Infinite output streams are capped cleanly, timed-out runaway processes terminate, and disk quotas fail closed."""
    executor = LocalSubprocessExecutor(
        max_captured_bytes=1024,
        max_total_output_bytes=2048,
    )

    # 1. Flood stdout/stderr with 200 KB without OOM or unbounded memory buffering
    flood_res = executor.execute(
        "python3 -c \"import sys; sys.stdout.write('A' * 150000); sys.stderr.write('B' * 150000)\"",
        working_dir=tmp_path,
        timeout=10,
    )
    assert flood_res.returncode in (1, 120, -1, -9, -15, 137, 143)
    assert "truncated" in flood_res.output.lower()
    assert len(flood_res.output.encode("utf-8")) <= 3000

    # 2. Runaway process timeout kills execution promptly
    start = time.monotonic()
    timeout_res = executor.execute(
        "python3 -c \"import time; time.sleep(30)\"",
        working_dir=tmp_path,
        timeout=1,
    )
    elapsed = time.monotonic() - start
    assert timeout_res.timed_out is True
    assert elapsed < 6.0

    # 3. Excessive workspace footprint trips WorkspaceQuotaExceededError
    quota_dir = tmp_path / "quota_repo"
    quota_dir.mkdir()
    (quota_dir / "big.bin").write_bytes(b"X" * 4096)
    with pytest.raises(WorkspaceQuotaExceededError):
        enforce_workspace_quotas(quota_dir, max_bytes=1024, max_files=100, stage="clone")


def test_sys_06_partial_monorepo_failure_fails_closed(tmp_path: Path):
    """SYS-06: Passing backend + failing web subproject in a monorepo fails closed with zero host edits applied."""
    repo = tmp_path / "monorepo"
    backend = repo / "backend"
    web = repo / "web"
    backend.mkdir(parents=True)
    web.mkdir(parents=True)

    backend_client = backend / "client.py"
    backend_orig = 'def fetch_users():\n    return "/v1/users"\n'
    backend_client.write_text(backend_orig, encoding="utf-8")
    (backend / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    (backend / "test_backend.py").write_text(
        'from client import fetch_users\n\ndef test_ok():\n    assert fetch_users() == "/v2/users"\n',
        encoding="utf-8",
    )

    web_client = web / "client.js"
    web_orig = 'export const URL = "/v1/users";\n'
    web_client.write_text(web_orig, encoding="utf-8")
    (web / "package.json").write_text(
        json.dumps(
            {
                "name": "web",
                "version": "1.0.0",
                "scripts": {"test": "node -e \"process.exit(1)\""},
            }
        ),
        encoding="utf-8",
    )

    edits = [
        PatchEdit(
            file_path="backend/client.py",
            search_block='    return "/v1/users"',
            replace_block='    return "/v2/users"',
        )
    ]

    result = verify_in_sandbox(
        repo_path=repo,
        edits=edits,
        apply_to_repo=True,
        sandbox_mode="local",
    )
    assert result.verification_passed is False
    assert result.outcome == MigrationOutcome.VERIFICATION_FAILED
    assert any(c.status == "passed" for c in result.checks)
    assert any(c.status == "failed" for c in result.checks)
    # Fail closed: neither backend nor web on host was modified
    assert backend_client.read_text(encoding="utf-8") == backend_orig
    assert web_client.read_text(encoding="utf-8") == web_orig


def test_sys_07_dependency_install_network_restriction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """SYS-07: Private/metadata/custom dependency indexes & resolved URLs are blocked and Docker verification runs with --network=none."""
    # 1. .npmrc private registry blocked
    repo_npmrc = tmp_path / "npmrc_repo"
    repo_npmrc.mkdir()
    (repo_npmrc / "package.json").write_text('{"name": "app", "version": "1.0.0"}', encoding="utf-8")
    (repo_npmrc / "package-lock.json").write_text('{"name": "app", "lockfileVersion": 3, "packages": {}}', encoding="utf-8")
    (repo_npmrc / ".npmrc").write_text("registry=http://169.254.169.254/npm\n", encoding="utf-8")
    res_npmrc = validate_dependency_manifests(repo_npmrc)
    assert res_npmrc is not None and res_npmrc.complete is False
    assert "Disallowed custom registry" in res_npmrc.summary

    # 2. package-lock.json resolved URL pointing to loopback blocked
    repo_lock = tmp_path / "lock_repo"
    repo_lock.mkdir()
    (repo_lock / "package.json").write_text('{"name": "app", "version": "1.0.0"}', encoding="utf-8")
    (repo_lock / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "app",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/evil": {
                        "version": "1.0.0",
                        "resolved": "http://127.0.0.1:8080/evil-1.0.0.tgz",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    res_lock = validate_dependency_manifests(repo_lock)
    assert res_lock is not None and res_lock.complete is False
    assert "127.0.0.1" in res_lock.summary or "non-public" in res_lock.summary

    # 3. pip.conf custom index-url blocked
    repo_pip = tmp_path / "pip_repo"
    repo_pip.mkdir()
    (repo_pip / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    (repo_pip / "pip.conf").write_text("[global]\nextra-index-url = http://10.0.0.5/simple\n", encoding="utf-8")
    res_pip = validate_dependency_manifests(repo_pip)
    assert res_pip is not None and res_pip.complete is False
    assert "Disallowed custom index/proxy" in res_pip.summary

    # 4. DockerSandboxExecutor enforces --network=none on execution
    captured_cmds: list[list[str]] = []

    def fake_stream_popen(cmd: Any, **kwargs: Any):
        captured_cmds.append(cmd)
        return (0, "ok", False, False)

    docker_exec = DockerSandboxExecutor(image="patchpr-sandbox:test")
    monkeypatch.setattr(docker_exec, "ensure_available", lambda: "Docker version 27.0.0")
    monkeypatch.setattr("patchpr.sandbox.executor._stream_popen_process", fake_stream_popen)
    docker_exec.execute("pytest -q", working_dir=tmp_path, sandbox_path=tmp_path)
    assert captured_cmds
    assert "--network=none" in captured_cmds[0]

    # 5. End-to-end runner routes disallowed manifest to NEEDS_REVIEW without running installers
    bare_path, _sha = _init_git_repo(
        tmp_path / "evil_git",
        {
            "package.json": '{"name": "app", "version": "1.0.0"}',
            "package-lock.json": '{"name": "app", "lockfileVersion": 3, "packages": {}}',
            ".npmrc": "registry=http://169.254.169.254/npm\n",
            "index.js": 'fetch("/v1/users");\n',
        },
    )

    class _MinGH:
        def get_repository(self, slug: str) -> dict[str, Any]:
            return {"default_branch": "main"}

        def fetch_spec(self, source: str, *, allow_local_files: bool = True) -> str:
            return source

    installer_calls: list[Any] = []
    monkeypatch.setattr(
        DockerSandboxExecutor,
        "run_dependency_fetch",
        lambda self, *a, **k: installer_calls.append(a),
    )
    res_run = run_github_pr_migration(
        old_spec_source=OLD_SPEC,
        new_spec_source=NEW_SPEC,
        repo_slug="acme/evil-dep",
        token="ghs_sys07",
        base_branch="main",
        allow_dependency_install=True,
        sandbox_mode="local",
        client=_MinGH(),
        patcher_client=_StubLLMClient([]),
        clone_url_override=str(bare_path),
    )
    assert res_run.status == GitHubRunStatus.NEEDS_REVIEW
    assert res_run.error_stage == "dependency_prep_incomplete"
    assert installer_calls == []


def test_sys_08_malicious_openapi_ssrf_and_external_ref_blocked(tmp_path: Path):
    """SYS-08: SSRF URLs, file:// local leakage, and external $ref entries are blocked or escalated safely."""
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/openapi.yaml",
        "http://[::1]:8080/openapi.json",
        "https://10.0.0.1/spec.yaml",
    ):
        with pytest.raises(ValueError):
            validate_external_https_url(bad_url)

    gh = GitHubClient(token="ghs_sys08")
    try:
        with pytest.raises(ValueError):
            gh.fetch_spec("file:///etc/passwd", allow_local_files=False)
        with pytest.raises(ValueError):
            gh.fetch_spec("https://169.254.169.254/latest/meta-data", allow_local_files=False)
    finally:
        gh.close()

    # External $ref inside OpenAPI spec must escalate via requires_review=True -> NEEDS_REVIEW
    spec_with_ext_ref = {
        "openapi": "3.0.3",
        "info": {"title": "SSRF Spec", "version": "2.0.0"},
        "paths": {
            "/v1/users": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "http://169.254.169.254/evil.yaml"}
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    old_doc = {
        "openapi": "3.0.3",
        "info": {"title": "SSRF Spec", "version": "1.0.0"},
        "paths": {"/v1/users": {"get": {"operationId": "listUsers", "responses": {"200": {"description": "OK"}}}}},
    }
    changes = diff_openapi_specs(old_doc, spec_with_ext_ref)
    assert any(
        c.change_type == ChangeType.UNSUPPORTED_OR_AMBIGUOUS_CHANGE and c.requires_review
        for c in changes
    )

    empty_repo = tmp_path / "empty_repo"
    empty_repo.mkdir()
    pipe_res = run_pipeline(old_doc, spec_with_ext_ref, empty_repo, client=_StubLLMClient([]))
    assert pipe_res.outcome == MigrationOutcome.NEEDS_REVIEW


def test_sys_09_mid_worker_docker_unavailability_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """SYS-09: Mid-worker Docker unavailability fails closed as JobStatus.FAILED with zero fallback to local execution."""
    bare_path, _sha = _init_git_repo(
        tmp_path,
        {
            "client.py": 'def get_users():\n    return "/v1/users"\n',
            "test_client.py": (
                "from client import get_users\n\n"
                "def test_users():\n"
                '    assert get_users() == "/v2/users"\n'
            ),
        },
    )
    db, _repo, queue, manager = _setup_db(tmp_path)
    try:
        job, _ = queue.enqueue_job(
            repo_slug="acme/sys09",
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            base_branch="main",
        )

        class _FakeGH:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def __enter__(self) -> "_FakeGH":
                return self

            def __exit__(self, *args: Any) -> None:
                pass

            def close(self) -> None:
                pass

            def get_repository(self, slug: str) -> dict[str, Any]:
                return {"default_branch": "main"}

            def fetch_spec(self, source: str, *, allow_local_files: bool = True) -> str:
                return source

        stub_llm = _StubLLMClient(
            [
                PatchEdit(
                    file_path="client.py",
                    search_block='    return "/v1/users"',
                    replace_block='    return "/v2/users"',
                )
            ]
        )

        monkeypatch.setenv("GITHUB_TOKEN", "ghs_sys09_fake")
        monkeypatch.setattr("patchpr.integrations.github.runner.GitHubClient", _FakeGH)

        # Preflight reports Docker available, then mid-worker Docker execution fails closed
        monkeypatch.setattr(DockerSandboxExecutor, "ensure_available", lambda self: "Docker version 27.0.0")

        def _crash_docker(self: Any, *args: Any, **kwargs: Any):
            raise SandboxUnavailableError("Cannot connect to the Docker daemon mid-worker")

        monkeypatch.setattr(DockerSandboxExecutor, "execute", _crash_docker)

        local_exec_calls: list[Any] = []
        monkeypatch.setattr(
            LocalSubprocessExecutor,
            "execute",
            lambda self, *a, **k: local_exec_calls.append(a),
        )

        worker = MigrationWorker(
            queue=queue,
            manager=manager,
            worker_id="docker-worker",
            lease_seconds=120,
            sandbox_mode="docker",
            runner=lambda **kw: run_github_pr_migration(
                clone_url_override=str(bare_path),
                patcher_client=stub_llm,
                **kw,
            ),
        )
        failed = worker.process_once()
        assert failed is not None
        assert failed.status == JobStatus.FAILED
        assert failed.error_stage == "sandbox"
        assert "Docker daemon" in (failed.error_message or "")
        # Strict fail-closed guarantee: ZERO silent fallback to LocalSubprocessExecutor
        assert local_exec_calls == []
    finally:
        db.close()


def test_sys_10_github_pr_created_db_crash_reconciliation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """SYS-10: After GitHub push+PR succeeds and DB persistence crashes, recovery reconciles existing branch & PR without duplication."""
    bare_path, _sha = _init_git_repo(
        tmp_path,
        {
            "client.py": 'def get_users():\n    return "/v1/users"\n',
            "test_client.py": (
                "from client import get_users\n\n"
                "def test_users():\n"
                '    assert get_users() == "/v2/users"\n'
            ),
        },
    )
    db, repo, queue, manager = _setup_db(tmp_path)
    try:
        job, _ = queue.enqueue_job(
            repo_slug="acme/sys10",
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            base_branch="main",
        )
        expected_branch = f"patchpr/api-migration-{job.id[:8]}"
        open_prs: list[dict[str, Any]] = []
        create_pr_calls = 0

        class _StatefulGH:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def __enter__(self) -> "_StatefulGH":
                return self

            def __exit__(self, *args: Any) -> None:
                pass

            def close(self) -> None:
                pass

            def get_repository(self, slug: str) -> dict[str, Any]:
                return {"default_branch": "main"}

            def fetch_spec(self, source: str, *, allow_local_files: bool = True) -> str:
                return source

            def list_pull_requests(
                self,
                slug: str,
                *,
                head: Optional[str] = None,
                base: Optional[str] = None,
                state: str = "open",
            ) -> list[dict[str, Any]]:
                head_branch = head.split(":", 1)[1] if head and ":" in head else head
                return [
                    pr
                    for pr in open_prs
                    if pr["state"] == state
                    and (head_branch is None or pr["head"]["ref"] == head_branch)
                    and (base is None or pr["base"]["ref"] == base)
                ]

            def create_pull_request(
                self,
                repo_slug: str,
                *,
                title: str,
                body: str,
                head: str,
                base: str,
            ) -> dict[str, Any]:
                nonlocal create_pr_calls
                create_pr_calls += 1
                pr = {
                    "number": create_pr_calls,
                    "html_url": f"https://github.com/{repo_slug}/pull/{create_pr_calls}",
                    "state": "open",
                    "title": title,
                    "head": {"ref": head},
                    "base": {"ref": base},
                }
                open_prs.append(pr)
                return pr

        stub_llm = _StubLLMClient(
            [
                PatchEdit(
                    file_path="client.py",
                    search_block='    return "/v1/users"',
                    replace_block='    return "/v2/users"',
                )
            ]
        )

        monkeypatch.setenv("GITHUB_TOKEN", "ghs_sys10_fake")
        monkeypatch.setattr("patchpr.integrations.github.runner.GitHubClient", _StatefulGH)
        monkeypatch.setattr("patchpr.jobs.worker._gh_client.GitHubClient", _StatefulGH)

        def _runner_sys10(**kw: Any):
            return run_github_pr_migration(
                clone_url_override=str(bare_path),
                patcher_client=stub_llm,
                **kw,
            )

        # Attempt 1: GitHub branch push & PR #1 succeed, then DB update fails before commit,
        # leaving the job in 'running' with an expired lease (crash before mark_pr_created commits).
        worker1 = MigrationWorker(
            queue=queue,
            manager=manager,
            worker_id="worker-crash-1",
            lease_seconds=120,
            sandbox_mode="local",
            runner=_runner_sys10,
        )
        orig_handle_result = worker1._handle_result

        def _crash_on_db_commit(*args: Any, **kwargs: Any):
            raise RuntimeError("Simulated DB crash before persisting PR state")

        monkeypatch.setattr(worker1, "_handle_result", _crash_on_db_commit)
        # Also simulate mark_failed unavailable during DB outage so row stays 'running' -> expired
        orig_mark_failed = manager.mark_failed
        monkeypatch.setattr(
            manager,
            "mark_failed",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("DB still down")),
        )
        assert worker1.process_once() is None
        monkeypatch.setattr(manager, "mark_failed", orig_mark_failed)
        monkeypatch.setattr(worker1, "_handle_result", orig_handle_result)

        assert create_pr_calls == 1
        assert len(open_prs) == 1
        # Confirm deterministic branch exists on remote bare repo
        ls_remote = subprocess.run(
            ["git", "ls-remote", "--heads", str(bare_path), expected_branch],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        assert f"refs/heads/{expected_branch}" in ls_remote

        # Backdate lease so recovery worker immediately reclaims the orphaned running job
        past_ts = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        with db.transaction() as tx:
            tx.execute(
                "UPDATE migration_jobs SET lease_expires_at = ? WHERE id = ?",
                (past_ts, job.id),
            )

        # Attempt 2: Recovery worker reclaims, runs deterministic branch & PR discovery,
        # skips duplicate PR creation, and persists pr_created cleanly.
        worker2 = MigrationWorker(
            queue=queue,
            manager=manager,
            worker_id="worker-recover-2",
            lease_seconds=120,
            sandbox_mode="local",
            runner=_runner_sys10,
        )
        recovered = worker2.process_once()
        assert recovered is not None
        assert recovered.status == JobStatus.PR_CREATED
        assert recovered.migration_branch == expected_branch

        # Zero duplicate PRs created!
        assert create_pr_calls == 1
        assert len(open_prs) == 1
        pr_record = manager.get_pull_request(job.id)
        assert pr_record is not None
        assert pr_record.pr_number == 1
        assert pr_record.github_pr_url == "https://github.com/acme/sys10/pull/1"
        assert pr_record.branch_name == expected_branch
    finally:
        db.close()
