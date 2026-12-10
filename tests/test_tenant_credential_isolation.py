"""Phase 1 regression tests: tenant jobs never use platform GitHub credentials (finding 5)
and tenants can only register repositories their own GitHub App installation can access (finding 6).

Every test here fails on 5c4c198, where tenant jobs silently fell back to GITHUB_TOKEN /
GITHUB_APP_INSTALLATION_ID and any repository name could be registered.
"""

import base64
from datetime import UTC, datetime, timedelta
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import pytest

from patchpr.api.app import create_app
from patchpr.integrations.github import client as gh_client
from patchpr.integrations.github.client import (
    GitHubAppAuth,
    GitHubClient,
    installation_repository_access,
    resolve_github_token,
)
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.repo_verification import RepositoryOwnershipVerifier
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import TENANT_INSTALLATION_REQUIRED_MSG, MigrationWorker
from patchpr.models import JobStatus
from patchpr.security.vault import KeyVault
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN_KEY = "admin_platform_secret_key_p1"
PLATFORM_PAT = "ghp_platform_token_must_never_be_used_0001"
PLATFORM_INSTALLATION = "999999"


def _auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def _master_key_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


def _rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


@pytest.fixture
def platform_credentials(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Configures platform-wide GitHub credentials and records every installation token minted."""
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", PLATFORM_PAT)
    monkeypatch.setenv("GITHUB_APP_ID", "424242")
    monkeypatch.setenv("GITHUB_APP_INSTALLATION_ID", PLATFORM_INSTALLATION)
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", _rsa_pem())
    minted_for: list[str] = []

    def fake_exchange(self, installation_id, client=None):
        minted_for.append(str(installation_id))
        return f"ghs_minted_for_{installation_id}"

    monkeypatch.setattr(GitHubAppAuth, "get_installation_access_token", fake_exchange)
    return minted_for


# 1 -------------------------------------------------------------------------------------------
def test_tenant_job_without_installation_never_uses_platform_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]
):
    """A tenant row with no installation (e.g. created before Phase 1) must fail at 'auth'
    before any credential is resolved or the runner is invoked."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _master_key_b64())
    vault = KeyVault()
    db = Database(db_path=tmp_path / "no_inst.db")
    repo = JobRepository(db)
    repo.init_schema()
    try:
        tenant = repo.create_tenant("Legacy Tenant", slug="legacy")
        repo.save_tenant_provider_key(tenant["id"], "groq", "gsk_legacy_tenant_key_1234", vault=vault)
        queue = JobQueue(repo)
        job, _ = queue.enqueue_job(
            repo_slug="victim/repo",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            tenant_id=tenant["id"],
        )

        runner_calls: list[dict] = []

        def recording_runner(**kwargs):
            runner_calls.append(kwargs)
            raise AssertionError("runner must not run for a tenant job without an installation")

        worker = MigrationWorker(
            queue=queue,
            manager=JobManager(repo),
            runner=recording_runner,
            worker_id="w-no-inst",
            sandbox_mode="docker",
            vault=vault,
        )
        done = worker.process_once()

        assert done is not None and done.id == job.id
        assert done.status == JobStatus.FAILED
        assert done.error_stage == "auth"
        assert done.error_message == TENANT_INSTALLATION_REQUIRED_MSG
        assert runner_calls == []
        assert platform_credentials == []
    finally:
        db.close()


def test_tenant_job_with_installation_requires_installation_in_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """The worker tells the runner to enforce installation scoping for every tenant job."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _master_key_b64())
    vault = KeyVault()
    db = Database(db_path=tmp_path / "with_inst.db")
    repo = JobRepository(db)
    repo.init_schema()
    try:
        tenant = repo.create_tenant("T", slug="t", github_installation_id="5005")
        repo.save_tenant_provider_key(tenant["id"], "groq", "gsk_tenant_key_5005_abcd", vault=vault)
        queue = JobQueue(repo)
        repo.create_tenant_repository(tenant["id"], "acme/repo", verification_status="verified")  # F-1: worker re-checks ownership
        queue.enqueue_job(
            repo_slug="acme/repo",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            tenant_id=tenant["id"],
            installation_id="5005",
        )
        seen: dict = {}

        def runner(**kwargs):
            seen.update(kwargs)
            raise RuntimeError("stop after capturing kwargs")

        MigrationWorker(
            queue=queue,
            manager=JobManager(repo),
            runner=runner,
            worker_id="w-inst",
            sandbox_mode="docker",
            vault=vault,
        ).process_once()

        assert seen["installation_id"] == "5005"
        assert seen["require_installation"] is True
    finally:
        db.close()


# 2 -------------------------------------------------------------------------------------------
def test_strict_installation_never_falls_back_to_pat_or_env_installation(
    monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]
):
    # Explicit installation + App creds: mints for exactly that installation, never the PAT/env one.
    token, source = resolve_github_token(installation_id="1234")
    assert (token, source) == ("ghs_minted_for_1234", "github_app")
    assert platform_credentials == ["1234"]

    # strict without an installation id: refuse instead of using GITHUB_TOKEN or the env installation.
    with pytest.raises(RuntimeError, match="installation_id is required"):
        resolve_github_token(strict_installation=True)
    with pytest.raises(RuntimeError):
        resolve_github_token(installation_id="   ", strict_installation=True)

    # client.py:196 on 5c4c198: explicit installation but no App creds silently returned GITHUB_TOKEN.
    for var in ("GITHUB_APP_ID", "GITHUB_APP_PRIVATE_KEY", "GITHUB_APP_PRIVATE_KEY_PATH"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(RuntimeError, match="Missing GitHub App credentials"):
        resolve_github_token(installation_id="1234", allow_missing=True)
    assert platform_credentials == ["1234"]

    # Non-strict platform path is unchanged.
    assert resolve_github_token() == (PLATFORM_PAT, "github_token")


# 3 -------------------------------------------------------------------------------------------
def test_runner_require_installation_refuses_missing_installation(
    monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]
):
    def no_network(*args, **kwargs):
        raise AssertionError("no GitHub call may happen without an installation")

    monkeypatch.setattr(GitHubClient, "fetch_spec", no_network)

    result = run_github_pr_migration(
        old_spec_source="https://example.com/v1.yaml",
        new_spec_source="https://example.com/v2.yaml",
        repo_slug="victim/repo",
        token=PLATFORM_PAT,  # an explicitly supplied platform token must be ignored too
        sandbox_mode="local",
        require_installation=True,
    )
    assert result.error_stage == "auth"
    assert PLATFORM_PAT not in (result.error_message or "")
    assert platform_credentials == []


def test_runner_with_installation_ignores_supplied_token(
    monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]
):
    seen_tokens: list[str] = []

    def fake_fetch(self, source, allow_local_files=False):
        seen_tokens.append(str(self.token))
        raise RuntimeError("stop after first fetch")

    monkeypatch.setattr(GitHubClient, "fetch_spec", fake_fetch)
    run_github_pr_migration(
        old_spec_source="https://example.com/v1.yaml",
        new_spec_source="https://example.com/v2.yaml",
        repo_slug="acme/repo",
        token=PLATFORM_PAT,
        sandbox_mode="local",
        installation_id="2468",
    )
    assert platform_credentials == ["2468"]
    assert seen_tokens and all(t == "ghs_minted_for_2468" for t in seen_tokens)


# 4-6 API ---------------------------------------------------------------------------------------
INSTALLATION_REPOS = {"7001": {"tenant-org/api", "tenant-org/client"}}


def _verifier(calls: list):
    def verify(installation_id: str, full_names: list[str]) -> bool:
        calls.append((installation_id, list(full_names)))
        allowed = INSTALLATION_REPOS.get(installation_id, set())
        return all(n.lower() in allowed for n in full_names)

    return verify


def _new_app(tmp_path: Path, verifier=None) -> tuple:
    """The API takes no ownership verifier: it never contacts GitHub (it holds no App key)."""
    db = Database(db_path=tmp_path / "api.db")
    app = create_app(db=db, webhook_secret="whsec_p1", api_key=ADMIN_KEY)
    return db, app


def _run_worker_verification(db: Database, verifier, now=None) -> dict:
    """What the worker does each poll: verify pending registrations with the App key."""
    return RepositoryOwnershipVerifier(JobRepository(db), access_check=verifier).run_once(now=now)


def _job_status(client, key: str, repo_slug: str) -> int:
    return client.post("/jobs", headers=_auth(key), json={
        "repo_slug": repo_slug,
        "old_spec_source": "https://example.com/v1.yaml",
        "new_spec_source": "https://example.com/v2.yaml",
    }).status_code


def test_tenant_creation_requires_numeric_installation(tmp_path: Path):
    db, app = _new_app(tmp_path)
    try:
        with TestClient(app) as client:
            for payload in (
                {"name": "No Inst"},
                {"name": "Blank", "github_installation_id": "  "},
                {"name": "Bad", "github_installation_id": "12ab"},
            ):
                assert client.post("/tenants", headers=_auth(ADMIN_KEY), json=payload).status_code == 422
            ok = client.post(
                "/tenants", headers=_auth(ADMIN_KEY), json={"name": "Good", "github_installation_id": 7001}
            )
            assert ok.status_code == 201
            assert ok.json()["github_installation_id"] == "7001"
    finally:
        db.close()


def test_tenant_without_installation_cannot_register_repos_or_create_jobs(tmp_path: Path):
    calls: list = []
    db, app = _new_app(tmp_path)
    try:
        repo = JobRepository(db)
        repo.init_schema()
        raw_key = "ppr_tnt_legacy_without_installation_01"
        tenant = repo.create_tenant(
            "Legacy", slug="legacy", api_key_hash=hashlib.sha256(raw_key.encode()).hexdigest()
        )
        # A repo registered before Phase 1 (direct insert, no ownership check at the time).
        repo.create_tenant_repository(tenant["id"], "victim/repo")
        with TestClient(app) as client:
            reg = client.post(
                f"/tenants/{tenant['id']}/repositories",
                headers=_auth(raw_key),
                json={"full_name": "victim/other"},
            )
            assert reg.status_code == 409
            assert reg.json()["detail"] == "tenant_github_installation_required"
            job = client.post(
                "/jobs",
                headers=_auth(raw_key),
                json={
                    "repo_slug": "victim/repo",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                },
            )
            assert job.status_code == 409
            assert job.json()["detail"] == "tenant_github_installation_required"
        assert calls == []
        assert JobManager(repo).list_jobs(tenant_id=tenant["id"]) == []
    finally:
        db.close()


def test_register_repo_outside_installation_rejected(tmp_path: Path):
    calls: list = []
    db, app = _new_app(tmp_path)
    try:
        with TestClient(app) as client:
            t = client.post(
                "/tenants", headers=_auth(ADMIN_KEY), json={"name": "T", "github_installation_id": "7001"}
            ).json()
            url, key = f"/tenants/{t['id']}/repositories", t["api_key"]

            outside = client.post(url, headers=_auth(key), json={"full_name": "victim/private-repo"})
            bad_target = client.post(
                url, headers=_auth(key), json={"full_name": "tenant-org/api", "target_repo": "victim/private-repo"}
            )
            assert outside.status_code == bad_target.status_code == 202
            assert outside.json()["verification_status"] == "pending"
            # bad_target conflicts on full_name with the next one, so register the good pair under
            # a different full_name.
            ok = client.post(url, headers=_auth(key), json={"full_name": "Tenant-Org/Client"})
            assert ok.status_code == 202
            assert calls == []  # the API itself contacted nothing

            # Nothing runs against an unverified repository.
            assert _job_status(client, key, "tenant-org/client") == 403
            assert _job_status(client, key, "victim/private-repo") == 403

            counts = _run_worker_verification(db, _verifier(calls))
            assert counts == {"verified": 1, "rejected": 2, "pending": 0}

            listed = {r["full_name"].lower(): r for r in client.get(url, headers=_auth(key)).json()}
            assert listed["tenant-org/client"]["verification_status"] == "verified"
            assert listed["victim/private-repo"]["verification_status"] == "rejected"
            assert listed["tenant-org/api"]["verification_status"] == "rejected"
            assert "cannot access" in listed["tenant-org/api"]["verification_error"]

            assert _job_status(client, key, "tenant-org/client") == 202
            assert _job_status(client, key, "victim/private-repo") == 403
            assert _job_status(client, key, "tenant-org/api") == 403
        # Spec repo and target repo were both checked, always against the tenant's installation.
        assert len(calls) == 3 and all(c[0] == "7001" for c in calls)
        assert sorted(n.lower() for n in calls[1][1]) == ["tenant-org/api", "victim/private-repo"]
        # Decided rows are not re-checked.
        assert _run_worker_verification(db, _verifier(calls)) == {"verified": 0, "rejected": 0, "pending": 0}
    finally:
        db.close()


def test_register_repo_fails_closed_when_github_unreachable(tmp_path: Path):
    attempts: list[str] = []

    def unreachable(installation_id: str, full_names: list[str]) -> bool:
        attempts.append(installation_id)
        raise RuntimeError("Failed to list installation repositories: connection reset")

    db, app = _new_app(tmp_path)
    try:
        with TestClient(app) as client:
            t = client.post(
                "/tenants", headers=_auth(ADMIN_KEY), json={"name": "T", "github_installation_id": "7001"}
            ).json()
            url, key = f"/tenants/{t['id']}/repositories", t["api_key"]
            assert client.post(url, headers=_auth(key), json={"full_name": "tenant-org/api"}).status_code == 202

            t0 = datetime.now(UTC)
            assert _run_worker_verification(db, unreachable, now=t0) == {"verified": 0, "rejected": 0, "pending": 1}
            row = client.get(url, headers=_auth(key)).json()[0]
            assert row["verification_status"] == "pending"
            assert "will retry" in row["verification_error"]
            assert _job_status(client, key, "tenant-org/api") == 403

            # Backoff: not retried immediately, retried after the window.
            _run_worker_verification(db, unreachable, now=t0 + timedelta(seconds=5))
            assert attempts == ["7001"]
            _run_worker_verification(db, unreachable, now=t0 + timedelta(seconds=120))
            assert attempts == ["7001", "7001"]
    finally:
        db.close()


def test_non_admin_gets_403_before_body_validation(tmp_path: Path):
    db, app = _new_app(tmp_path)
    try:
        with TestClient(app) as client:
            t = client.post(
                "/tenants", headers=_auth(ADMIN_KEY), json={"name": "T", "github_installation_id": "7001"}
            ).json()
            assert client.post("/tenants", headers=_auth(t["api_key"]), json={}).status_code == 403
    finally:
        db.close()


# 7 -------------------------------------------------------------------------------------------
def _repos_page(start: int, count: int) -> dict:
    return {"repositories": [{"full_name": f"Org/Repo-{i}"} for i in range(start, start + count)]}


def test_list_installation_repositories_paginates_and_fails_closed():
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        page = int(request.url.params["page"])
        return httpx.Response(200, json=_repos_page((page - 1) * 100, 100 if page < 3 else 7))

    with GitHubClient(token="ghs_x", client=httpx.Client(transport=httpx.MockTransport(handler))) as c:
        names = c.list_installation_repositories()
    assert len(names) == 207 and "org/repo-206" in names
    assert [r.url.params["page"] for r in requests] == ["1", "2", "3"]
    assert all(r.url.path == "/installation/repositories" for r in requests)

    # Never-ending listing: refuse rather than return a partial set.
    endless = httpx.MockTransport(lambda r: httpx.Response(200, json=_repos_page(0, 100)))
    with GitHubClient(token="ghs_x", client=httpx.Client(transport=endless)) as c:
        with pytest.raises(RuntimeError, match="exceeded"):
            c.list_installation_repositories(max_pages=2)

    # API error: raise (caller maps to 503), never an empty/partial "allowed" set.
    failing = httpx.MockTransport(lambda r: httpx.Response(401, json={"message": "Bad credentials"}))
    with GitHubClient(token="ghs_secret_value_abcdef", client=httpx.Client(transport=failing)) as c:
        with pytest.raises(RuntimeError) as exc:
            c.list_installation_repositories()
    assert "ghs_secret_value_abcdef" not in str(exc.value)


def test_installation_repository_access_uses_strict_installation_token(
    monkeypatch: pytest.MonkeyPatch, platform_credentials: list[str]
):
    seen_tokens: list[str] = []

    def fake_list(self, max_pages: int = 50) -> set[str]:
        seen_tokens.append(str(self.token))
        return {"tenant-org/api"}

    monkeypatch.setattr(gh_client.GitHubClient, "list_installation_repositories", fake_list)

    assert installation_repository_access("7001", ["Tenant-Org/API"]) is True
    assert installation_repository_access("7001", ["tenant-org/api", "victim/repo"]) is False
    assert platform_credentials == ["7001", "7001"]
    assert seen_tokens == ["ghs_minted_for_7001", "ghs_minted_for_7001"]

    for var in ("GITHUB_APP_ID", "GITHUB_APP_PRIVATE_KEY"):
        monkeypatch.delenv(var)
    with pytest.raises(RuntimeError):
        installation_repository_access("7001", ["tenant-org/api"])
