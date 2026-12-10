"""GitHub credential paths for tenant jobs (audit 3E).

Existing tests covered token resolution and the first spec fetch. These cover the remaining
paths with platform credentials configured (GITHUB_TOKEN plus a platform installation), which
must never be used for a tenant job:
- run_github_pr_migration: the clone, push, base-commit check and PR API all use the token
  minted for the tenant's own installation;
- worker PR-only resume (a verified, pushed job whose PR creation failed is retried): the PR is
  created with the tenant installation token; a tenant job without an installation fails
  without touching GitHub; and a token echoed in a GitHub error is not stored.
"""

import base64
import json
import os
import sqlite3
import tempfile
from pathlib import Path

import pytest

from patchpr.integrations.github import client as gh_client
from patchpr.integrations.github import runner as gh_runner
from patchpr.integrations.github.client import GitHubAppAuth, GitHubClient
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    BreakingChange,
    ChangeType,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    MigrationOutcome,
    MigrationResult,
    PatchEdit,
)
from patchpr.security.vault import KeyVault
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from tests.test_tenant_credential_isolation import (  # noqa: F401
    PLATFORM_INSTALLATION,
    PLATFORM_PAT,
    platform_credentials,
)

TENANT_INSTALLATION = "8642"
TENANT_TOKEN = f"ghs_minted_for_{TENANT_INSTALLATION}"
CHANGE = BreakingChange(change_type=ChangeType.REQUEST_FIELD_REMOVED, method="POST", path="/users",
                        field_path="name", summary="Request field 'name' was removed")


def _spec(required: list[str]) -> str:
    schema = {"type": "object", "properties": {"name": {"type": "string"}, "fullName": {"type": "string"}},
              "required": required}
    return json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/users": {"post": {
        "requestBody": {"content": {"application/json": {"schema": schema}}},
        "responses": {"200": {"description": "ok"}}}}}})


# ------------------------------------------------------------------ runner: clone/push/PR


def test_runner_uses_tenant_installation_token_for_clone_push_and_pr(
    monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]  # noqa: F811
):
    used: dict[str, list[str]] = {"fetch": [], "clone": [], "push": [], "base_check": [], "pr": []}
    specs = iter([_spec(["name"]), _spec(["fullName"])])

    def fake_fetch(self, source, allow_local_files=False):
        used["fetch"].append(self.token)
        return next(specs)

    def fake_clone(*, token, **_):
        used["clone"].append(token)
        workspace = tempfile.TemporaryDirectory()
        (Path(workspace.name) / "repo").mkdir()
        return workspace, "main", "a" * 40

    def fake_push(*, token, **_):
        used["push"].append(token)
        return "patchpr/api-migration-test"

    def fake_base_check(*, token, **_):
        used["base_check"].append(token)

    def fake_pr(*, client, **_):
        used["pr"].append(client.token)
        return 17, "https://github.com/acme/repo/pull/17"

    verified = MigrationResult(
        changes=[CHANGE], outcome=MigrationOutcome.VERIFIED, verification_passed=True,
        edits_applied=[PatchEdit(file_path="client.py", search_block="name", replace_block="fullName")],
    )
    monkeypatch.setattr(GitHubClient, "fetch_spec", fake_fetch)
    monkeypatch.setattr(gh_runner, "clone_workspace", fake_clone)
    monkeypatch.setattr(gh_runner, "run_pipeline", lambda **_: verified)
    monkeypatch.setattr(gh_runner, "prepare_and_push_migration_branch", fake_push)
    monkeypatch.setattr(gh_runner, "verify_remote_base_commit", fake_base_check)
    monkeypatch.setattr(gh_runner, "create_or_find_pull_request", fake_pr)

    result = gh_runner.run_github_pr_migration(
        old_spec_source="https://specs.example.com/v1.json",
        new_spec_source="https://specs.example.com/v2.json",
        repo_slug="acme/repo",
        token=PLATFORM_PAT,
        sandbox_mode="local",
        installation_id=TENANT_INSTALLATION,
    )

    assert result.status == GitHubRunStatus.PR_CREATED, result.error_message
    assert platform_credentials == [TENANT_INSTALLATION]
    for stage, tokens in used.items():
        assert tokens and set(tokens) == {TENANT_TOKEN}, stage


# ------------------------------------------------------------------- worker: PR resume


def _pr_failed_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, legacy_without_installation: bool = False):
    """A tenant job verified and pushed, whose PR creation failed, then requeued.

    legacy_without_installation clears the job's installation afterwards, as for rows created
    before tenants required one: the resume must then refuse rather than use platform credentials.
    """
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    vault = KeyVault()
    db_path = tmp_path / "resume.db"
    db = Database(db_path=db_path)
    repo = JobRepository(db)
    repo.init_schema()
    tenant = repo.create_tenant("Tenant", slug="tenant", github_installation_id=TENANT_INSTALLATION)
    repo.save_tenant_provider_key(tenant["id"], "groq", "gsk_fake_tenant_key_" + "0" * 12, vault=vault)
    queue, manager = JobQueue(repo), JobManager(repo)
    repo.create_tenant_repository(tenant["id"], "acme/repo", verification_status="verified")  # F-1: worker re-checks ownership
    job, _ = queue.enqueue_job(repo_slug="acme/repo", old_spec_source="https://s/v1", new_spec_source="https://s/v2",
                               tenant_id=tenant["id"], installation_id=TENANT_INSTALLATION)

    def pr_fail_runner(**kwargs):
        return GitHubMigrationResult(
            repo_slug="acme/repo", base_branch="main", base_commit_sha="b" * 40,
            migration_branch="patchpr/api-migration-resume", status=GitHubRunStatus.PUSHED_PR_FAILED,
            error_stage="pull_request", error_message="HTTP 422 from GitHub API",
            migration_result=MigrationResult(changes=[CHANGE], outcome=MigrationOutcome.VERIFIED,
                                             verification_passed=True),
        )

    first = MigrationWorker(queue=queue, manager=manager, runner=pr_fail_runner, worker_id="w1",
                            sandbox_mode="docker", vault=vault)
    failed = first.process_once()
    assert failed is not None and failed.status == JobStatus.FAILED and failed.error_stage == "pull_request"
    if legacy_without_installation:
        conn = sqlite3.connect(db_path)
        with conn:
            conn.execute("UPDATE migration_jobs SET installation_id = NULL WHERE id = ?", (job.id,))
        conn.close()
    manager.requeue_job(job.id)

    def must_not_rerun(**kwargs):
        raise AssertionError("resume must not re-run the migration")

    second = MigrationWorker(queue=queue, manager=manager, runner=must_not_rerun, worker_id="w2",
                             sandbox_mode="docker", vault=vault)
    return db, manager, job, second


def test_pr_resume_uses_tenant_installation_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]  # noqa: F811
):
    seen: list[str] = []

    def fake_pr(*, client, **_):
        seen.append(client.token)
        return 21, "https://github.com/acme/repo/pull/21"

    monkeypatch.setattr("patchpr.integrations.github.pull_requests.create_or_find_pull_request", fake_pr)
    db, _manager, _job, worker = _pr_failed_job(tmp_path, monkeypatch)
    try:
        done = worker.process_once()
        assert done is not None and done.status == JobStatus.PR_CREATED
        assert seen == [TENANT_TOKEN]
        assert platform_credentials == [TENANT_INSTALLATION]
    finally:
        db.close()


def test_pr_resume_without_installation_never_uses_platform_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]  # noqa: F811
):
    calls: list[str] = []
    monkeypatch.setattr("patchpr.integrations.github.pull_requests.create_or_find_pull_request",
                        lambda *, client, **_: calls.append(client.token) or (1, "u"))
    db, manager, job, worker = _pr_failed_job(tmp_path, monkeypatch, legacy_without_installation=True)
    try:
        done = worker.process_once()
        final = manager.get_job(job.id)
        assert final is not None and final.status != JobStatus.PR_CREATED
        assert calls == []  # GitHub was never called
        assert platform_credentials == []  # no token minted, not even for the platform installation
        stored = json.dumps([e.model_dump(mode="json") for e in manager.get_job_events(job.id)])
        assert PLATFORM_PAT not in stored and PLATFORM_PAT not in (final.error_message or "")
        assert done is None or done.id == job.id
    finally:
        db.close()


def test_pr_resume_failure_does_not_store_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]  # noqa: F811
):
    def echoing_failure(*, client, **_):
        raise RuntimeError(f"422 Unprocessable: Authorization: token {client.token} rejected")

    monkeypatch.setattr("patchpr.integrations.github.pull_requests.create_or_find_pull_request", echoing_failure)
    db, manager, job, worker = _pr_failed_job(tmp_path, monkeypatch)
    try:
        done = worker.process_once()
        assert done is not None and done.status == JobStatus.FAILED
        assert "422 Unprocessable" in (done.error_message or "")
        stored = (done.error_message or "") + json.dumps(
            [e.model_dump(mode="json") for e in manager.get_job_events(job.id)])
        assert TENANT_TOKEN not in stored and PLATFORM_PAT not in stored
        assert gh_client.redact_secret(TENANT_TOKEN, [TENANT_TOKEN]) == "[REDACTED]"
    finally:
        db.close()


def test_platform_installation_is_never_minted_for_tenant_jobs(platform_credentials: list[str]):  # noqa: F811
    token, source = gh_client.resolve_github_token(installation_id=TENANT_INSTALLATION)
    assert (token, source) == (TENANT_TOKEN, "github_app")
    assert PLATFORM_INSTALLATION not in platform_credentials
    assert GitHubAppAuth is not None
