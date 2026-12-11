"""SaaS blockers: tenant AI cost limits and the tenant sandbox requirement.

Before this change `max_tokens_per_job` was stored per tenant but never enforced: a job could
make unlimited provider calls (initial patching, per-file calls, retries, model fallbacks). And a
worker started with `--sandbox local` ran tenant repository code directly on the worker host.
"""

import base64
import dataclasses
import json
import os
from pathlib import Path

import httpx
import pytest

from patchpr.budget import TokenBudget, TokenBudgetExceededError, estimate_tokens
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import TENANT_DOCKER_SANDBOX_REQUIRED_MSG, MigrationWorker
from patchpr.models import (
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    ProviderCredentials,
)
from patchpr.patcher import _invoke_groq, reset_sticky_model
from patchpr.security.vault import KeyVault
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

GROQ_REPLY = {"edits": []}


class Provider:
    def __init__(self, status: int = 200, total_tokens: int | None = 1000) -> None:
        self.bodies: list[dict] = []
        self.status, self.total_tokens = status, total_tokens

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(json.loads(request.content))
        if self.status != 200:
            return httpx.Response(self.status, text="503 Service Unavailable")
        data: dict = {"choices": [{"message": {"content": json.dumps(GROQ_REPLY)}}]}
        if self.total_tokens is not None:
            data["usage"] = {"total_tokens": self.total_tokens}
        return httpx.Response(200, json=data)


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> Provider:
    p = Provider()
    monkeypatch.setattr(httpx, "HTTPTransport", lambda *a, **k: httpx.MockTransport(p.handler))
    monkeypatch.setattr("time.sleep", lambda s: None)
    reset_sticky_model()
    return p


def _creds(limit: int | None) -> ProviderCredentials:
    return ProviderCredentials(groq_key="fake-groq-key-" + "0000", provider="groq",
                               token_budget=TokenBudget(limit) if limit else None)


def test_budget_unit_behaviour():
    b = TokenBudget(1000)
    assert b.output_cap(100, 8192) == 900
    b.charge(600)
    assert b.remaining == 400 and b.output_cap(100, 8192) == 300
    with pytest.raises(TokenBudgetExceededError):
        b.output_cap(200, 8192)  # 400 left, 200 prompt, < 256 for an answer
    assert estimate_tokens("x" * 300) == 100
    with pytest.raises(ValueError):
        TokenBudget(0)


def test_groq_request_output_is_capped_and_usage_charged(provider: Provider):
    creds = _creds(5000)
    _invoke_groq("migrate this", creds=creds)
    assert provider.bodies[0]["max_tokens"] < 5000
    assert creds.token_budget.used == 1000  # provider-reported usage


def test_spent_budget_blocks_the_call_before_anything_is_sent(provider: Provider):
    creds = _creds(3000)
    creds.token_budget.charge(2900)
    with pytest.raises(TokenBudgetExceededError):
        _invoke_groq("migrate this", creds=creds)
    assert provider.bodies == []


def test_budget_applies_across_retries_and_fallback_models(provider: Provider):
    """Failing calls with fallbacks must not escape the budget either."""
    provider.status = 503
    # The default Groq chain is reasoning models: the budget must fit prompt + 2048 (Finding B).
    creds = _creds(4000)
    prompt = "p" * 3000  # ~1000 tokens estimated per attempt
    with pytest.raises(httpx.HTTPStatusError):
        _invoke_groq(prompt, creds=creds)
    assert len(provider.bodies) >= 1
    for body in provider.bodies:
        assert body["max_tokens"] <= 4000


def test_estimate_is_charged_when_provider_reports_no_usage(provider: Provider):
    provider.total_tokens = None
    creds = _creds(50_000)
    _invoke_groq("q" * 3000, creds=creds)
    assert creds.token_budget.used >= 1000


def test_unbudgeted_credentials_are_unchanged(provider: Provider):
    _invoke_groq("migrate", creds=_creds(None))
    assert provider.bodies[0]["max_tokens"] == 8192


# ----------------------------------------------------------------- worker wiring


def _tenant_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, max_tokens: int = 4321):
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    vault = KeyVault()
    db = Database(db_path=tmp_path / "t.db")
    repo = JobRepository(db)
    repo.init_schema()
    tenant = repo.create_tenant("T", slug="t", github_installation_id="5151", max_tokens_per_job=max_tokens)
    repo.save_tenant_provider_key(tenant["id"], "groq", "gsk_fake_tenant_key_" + "0" * 12, vault=vault)
    queue, manager = JobQueue(repo), JobManager(repo)
    repo.create_tenant_repository(tenant["id"], "acme/r", verification_status="verified")  # F-1: worker re-checks ownership
    job, _ = queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://s/1", new_spec_source="https://s/2",
                               tenant_id=tenant["id"], installation_id="5151")
    return db, queue, manager, vault, job


def test_worker_attaches_tenant_budget_to_job_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db, queue, manager, vault, _job = _tenant_job(tmp_path, monkeypatch)
    seen: list[ProviderCredentials] = []

    def runner(**kwargs):
        seen.append(kwargs["creds"])
        return GitHubMigrationResult(repo_slug="acme/r", base_branch="main", status=GitHubRunStatus.NO_CHANGES)

    try:
        MigrationWorker(queue=queue, manager=manager, runner=runner, worker_id="w",
                        sandbox_mode="docker", vault=vault).process_once()
        assert seen and seen[0].token_budget is not None and seen[0].token_budget.limit == 4321
        assert dataclasses.replace(seen[0]).token_budget is seen[0].token_budget  # shared, not copied
    finally:
        db.close()


def test_tenant_jobs_are_refused_by_a_local_sandbox_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db, queue, manager, vault, _job = _tenant_job(tmp_path, monkeypatch)

    def runner(**kwargs):
        raise AssertionError("tenant code must not run in local mode")

    try:
        done = MigrationWorker(queue=queue, manager=manager, runner=runner, worker_id="w",
                               sandbox_mode="local", vault=vault).process_once()
        assert done is not None and done.status == JobStatus.FAILED
        assert (done.error_stage, done.error_message) == ("sandbox", TENANT_DOCKER_SANDBOX_REQUIRED_MSG)
    finally:
        db.close()


def test_budget_exhaustion_in_runner_is_a_review_stage(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """A budget error from patch generation ends as NEEDS_REVIEW with stage token_budget."""
    import tempfile

    from patchpr.integrations.github import runner as gh_runner
    from tests.test_github_credential_paths import (
        _spec,  # reuse two specs with a breaking change
    )

    specs = iter([_spec(["name"]), _spec(["fullName"])])
    monkeypatch.setattr(gh_runner.GitHubClient, "fetch_spec", lambda self, s, allow_local_files=False: next(specs))
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake_platform_token_0000")

    def clone(**_):
        d = tempfile.TemporaryDirectory()
        (Path(d.name) / "repo").mkdir()
        return d, "main", "a" * 40

    def pipeline(**_):
        raise TokenBudgetExceededError(100, 90, 300)

    monkeypatch.setattr(gh_runner, "clone_workspace", clone)
    monkeypatch.setattr(gh_runner, "run_pipeline", pipeline)
    result = gh_runner.run_github_pr_migration(
        old_spec_source="https://s/1.json", new_spec_source="https://s/2.json", repo_slug="acme/r",
        sandbox_mode="local",
    )
    assert result.status == GitHubRunStatus.NEEDS_REVIEW and result.error_stage == "token_budget"
    assert "token budget exhausted" in (result.error_message or "")
