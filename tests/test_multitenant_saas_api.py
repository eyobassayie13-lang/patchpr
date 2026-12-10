"""End-to-end tests for Step 3A-2 multi-tenant SaaS API, BYOK key endpoints, per-installation webhooks/tokens, and data purge."""

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
from unittest.mock import MagicMock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import pytest

from patchpr.api.app import create_app
from patchpr.api.routes.tenants import validate_provider_key
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.repo_verification import RepositoryOwnershipVerifier
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import JobStatus
from patchpr.security.vault import KeyVault
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN_KEY = "admin_platform_secret_key_001"
WEBHOOK_SECRET = "whsec_multitenant_test_secret_001"

# Phase 1: repo registration now verifies the repo belongs to the tenant's own GitHub App
# installation. Tests have no network, so they inject this offline allowlist instead.
_INSTALLATION_REPOS = {
    "1001": {"org-a/api", "org-a/client"},
    "1002": {"org-b/api", "org-b/client"},
    "555111": {"acme/api-spec", "acme/client-sdk"},
    "4242": {"acme/purge-repo"},
}


def _stub_repo_access(installation_id: str, full_names: list[str]) -> bool:
    allowed = _INSTALLATION_REPOS.get(str(installation_id), set())
    return all(name.lower() in allowed for name in full_names)


def _verify_pending(db: Database) -> dict:
    """Runs the worker's repository ownership check with the offline installation allowlist."""
    return RepositoryOwnershipVerifier(JobRepository(db), access_check=_stub_repo_access).run_once()


def _make_master_key_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _sign_webhook(raw_body: bytes, secret: str = WEBHOOK_SECRET) -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _make_ephemeral_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def _make_push_payload(
    *,
    repo_full_name: str,
    files: list[str],
    installation_id: int | str | None = None,
    before: str = "1" * 40,
    after: str = "2" * 40,
    ref: str = "refs/heads/main",
) -> bytes:
    payload: dict = {
        "ref": ref,
        "before": before,
        "after": after,
        "repository": {"full_name": repo_full_name, "default_branch": "main"},
        "commits": [{"id": after, "added": [], "modified": files, "removed": []}],
    }
    if installation_id is not None:
        payload["installation"] = {"id": installation_id}
    return json.dumps(payload).encode("utf-8")


def test_tenant_creation_hashed_api_key_and_cross_tenant_job_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Proves hashed ppr_tnt_ keys, strict cross-tenant 403/404 isolation, and auth-first rate limiting."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    db = Database(db_path=tmp_path / "mt_isolation.db")
    app = create_app(
        db=db,
        webhook_secret=WEBHOOK_SECRET,
        api_key=ADMIN_KEY,
        rate_limit_per_min=12,
        key_validator=lambda _p, _k: True,
    )

    try:
        with TestClient(app) as client:
            # 1. Create Tenant A & Tenant B via admin key
            r_a = client.post(
                "/tenants",
                headers=_auth(ADMIN_KEY),
                json={"name": "Tenant A", "slug": "tenant-a", "github_installation_id": "1001"},
            )
            assert r_a.status_code == 201
            data_a = r_a.json()
            key_a = data_a["api_key"]
            assert key_a.startswith("ppr_tnt_")
            assert len(key_a) == len("ppr_tnt_") + 32

            # Raw key must never be stored in DB; only SHA-256 hash
            repo = JobRepository(db)
            row_a = repo.get_tenant(data_a["id"])
            assert row_a is not None
            assert row_a["api_key_hash"] == hashlib.sha256(key_a.encode("utf-8")).hexdigest()
            assert key_a not in json.dumps(row_a, default=str)

            r_b = client.post(
                "/tenants",
                headers=_auth(ADMIN_KEY),
                json={"name": "Tenant B", "slug": "tenant-b", "github_installation_id": "1002"},
            )
            assert r_b.status_code == 201
            data_b = r_b.json()
            key_b = data_b["api_key"]

            # Non-admin tenant key cannot create new tenants
            assert (
                client.post(
                    "/tenants",
                    headers=_auth(key_a),
                    json={"name": "Tenant C", "slug": "tenant-c"},
                ).status_code
                == 403
            )

            # 2. Register repos scoped per tenant
            reg_a = client.post(
                f"/tenants/{data_a['id']}/repositories",
                headers=_auth(key_a),
                json={"full_name": "org-a/api", "target_repo": "org-a/client"},
            )
            assert reg_a.status_code == 202 and reg_a.json()["verification_status"] == "pending"
            reg_b = client.post(
                f"/tenants/{data_b['id']}/repositories",
                headers=_auth(key_b),
                json={"full_name": "org-b/api", "target_repo": "org-b/client"},
            )
            assert reg_b.status_code == 202
            # The worker, not the API, verifies ownership against each tenant's installation.
            assert _verify_pending(db) == {"verified": 2, "rejected": 0, "pending": 0}

            # Tenant A cannot access Tenant B's repos or keys
            assert client.get(f"/tenants/{data_b['id']}/repositories", headers=_auth(key_a)).status_code == 403
            assert client.get(f"/tenants/{data_b['id']}/keys", headers=_auth(key_a)).status_code == 403
            assert client.delete(f"/tenants/{data_b['id']}", headers=_auth(key_a)).status_code == 403

            # 3. Unauthenticated traffic must NOT burn Tenant A's rate limit bucket (auth runs first)
            for _ in range(10):
                assert client.get("/jobs", headers=_auth("ppr_tnt_invalid_token_xyz")).status_code == 401

            # Tenant A cannot enqueue job for unregistered repo
            assert (
                client.post(
                    "/jobs",
                    headers=_auth(key_a),
                    json={
                        "repo_slug": "org-b/client",
                        "old_spec_source": "https://example.com/v1.yaml",
                        "new_spec_source": "https://example.com/v2.yaml",
                    },
                ).status_code
                == 403
            )

            # Tenant A enqueues job for registered repo (consumes 1/3 rate limit)
            j_a_resp = client.post(
                "/jobs",
                headers=_auth(key_a),
                json={
                    "repo_slug": "org-a/client",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                },
            )
            assert j_a_resp.status_code == 202
            job_a = j_a_resp.json()
            assert job_a["tenant_id"] == data_a["id"]
            assert job_a["installation_id"] == "1001"

            # Tenant B enqueues its own job
            j_b_resp = client.post(
                "/jobs",
                headers=_auth(key_b),
                json={
                    "repo_slug": "org-b/client",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                },
            )
            assert j_b_resp.status_code == 202
            job_b = j_b_resp.json()

            # Tenant A lists ONLY its own job (2/3 rate limit)
            list_a = client.get("/jobs", headers=_auth(key_a))
            assert list_a.status_code == 200
            assert [j["id"] for j in list_a.json()["jobs"]] == [job_a["id"]]

            # Tenant A gets 404 when trying to inspect, retry, or delete Tenant B's job
            assert client.get(f"/jobs/{job_b['id']}", headers=_auth(key_a)).status_code == 404
            assert client.post(f"/jobs/{job_b['id']}/retry", headers=_auth(key_a)).status_code == 404
            assert client.delete(f"/jobs/{job_b['id']}", headers=_auth(key_a)).status_code == 404
            assert client.get(f"/jobs/{job_b['id']}", headers=_auth(key_b)).status_code == 200
            assert client.get(f"/jobs/{job_a['id']}", headers=_auth(key_b)).status_code == 404
            assert client.post(f"/jobs/{job_a['id']}/retry", headers=_auth(key_b)).status_code == 404
            assert client.delete(f"/jobs/{job_a['id']}", headers=_auth(key_b)).status_code == 404

            # Exhausting Tenant A's rate limit (8/min) blocks Tenant A (429) while Tenant B stays unaffected!
            got_429 = False
            for _ in range(10):
                if client.get("/jobs", headers=_auth(key_a)).status_code == 429:
                    got_429 = True
                    break
            assert got_429 is True
            assert client.get("/jobs", headers=_auth(key_b)).status_code == 200
    finally:
        db.close()


def test_write_only_byok_key_lifecycle_and_live_validation_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Proves live key validation rejects bad keys (400), seals valid keys, never returns secrets, and deletes cleanly."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    db = Database(db_path=tmp_path / "byok_lifecycle.db")
    validation_calls: list[tuple[str, str]] = []

    def fake_validator(provider: str, api_key: str) -> bool:
        validation_calls.append((provider, api_key))
        return api_key == "gsk_valid_tenant_key_9999"

    app = create_app(
        db=db,
        webhook_secret=WEBHOOK_SECRET,
        api_key=ADMIN_KEY,
        key_validator=fake_validator,
    )

    try:
        with TestClient(app) as client:
            t_resp = client.post(
                "/tenants",
                headers=_auth(ADMIN_KEY),
                json={"name": "Key Lifecycle Tenant", "slug": "key-lifecycle", "github_installation_id": "4241"},
            )
            assert t_resp.status_code == 201
            tid = t_resp.json()["id"]
            t_key = t_resp.json()["api_key"]

            # 1. Disallowed model returns 422
            bad_model_resp = client.put(
                f"/tenants/{tid}/keys/groq",
                headers=_auth(t_key),
                json={"api_key": "gsk_valid_tenant_key_9999", "model": "evil/unlisted-model"},
            )
            assert bad_model_resp.status_code == 422

            # 2. Invalid key rejected with 400 provider_key_invalid and NOT saved
            bad_key_resp = client.put(
                f"/tenants/{tid}/keys/groq",
                headers=_auth(t_key),
                json={"api_key": "gsk_invalid_0000"},
            )
            assert bad_key_resp.status_code == 400
            assert bad_key_resp.json()["detail"] == "provider_key_invalid"
            assert client.get(f"/tenants/{tid}/keys", headers=_auth(t_key)).json() == []

            # 3. Valid key sealed & stored; write-only metadata returned
            raw_byok = "gsk_valid_tenant_key_9999"
            put_resp = client.put(
                f"/tenants/{tid}/keys/groq",
                headers=_auth(t_key),
                json={"api_key": raw_byok, "model": "qwen/qwen3.8-27b"},
            )
            assert put_resp.status_code == 200
            put_body = put_resp.json()
            assert raw_byok not in put_resp.text
            assert set(put_body.keys()) == {
                "provider",
                "last4",
                "status",
                "model",
                "kek_version",
                "created_at",
                "last_verified_at",
            }
            assert put_body["provider"] == "groq"
            assert put_body["last4"] == "9999"
            assert put_body["status"] == "active"
            assert put_body["model"] == "qwen/qwen3.8-27b"
            assert put_body["last_verified_at"] is not None

            # 4. GET returns list of write-only metadata only
            get_resp = client.get(f"/tenants/{tid}/keys", headers=_auth(t_key))
            assert get_resp.status_code == 200
            assert raw_byok not in get_resp.text
            assert len(get_resp.json()) == 1
            assert get_resp.json()[0]["last4"] == "9999"

            # 5. DELETE removes key
            del_resp = client.delete(f"/tenants/{tid}/keys/groq", headers=_auth(t_key))
            assert del_resp.status_code in (200, 204)
            assert client.get(f"/tenants/{tid}/keys", headers=_auth(t_key)).json() == []

        # Also verify real validate_provider_key IPv4 HTTP calls (mocked at httpx.Client.get)
        seen_gets: list[tuple[str, dict]] = []

        def fake_get(self, url, headers=None, **kwargs):
            seen_gets.append((str(url), dict(headers or {})))
            resp = MagicMock()
            resp.status_code = 200 if (headers or {}).get("Authorization") == "Bearer gsk_ok" or (headers or {}).get("x-goog-api-key") == "AIza_ok" else 401
            return resp

        monkeypatch.setattr(httpx.Client, "get", fake_get)
        assert validate_provider_key("groq", "gsk_ok") is True
        assert validate_provider_key("groq", "gsk_nope") is False
        assert validate_provider_key("gemini", "AIza_ok") is True
        assert validate_provider_key("gemini", "AIza_nope") is False
        assert seen_gets[0][0] == "https://api.groq.com/openai/v1/models"
        assert seen_gets[2][0] == "https://generativelanguage.googleapis.com/v1beta/models"
    finally:
        db.close()


def test_webhook_per_installation_routing_repo_ownership_and_daily_quota(
    tmp_path: Path,
):
    """Proves per-installation webhook routing, repo-ownership guard, HMAC-first rate limiting, and daily quota."""
    db = Database(db_path=tmp_path / "webhook_mt.db")
    app = create_app(
        db=db,
        webhook_secret=WEBHOOK_SECRET,
        api_key=ADMIN_KEY,
        webhook_rate_limit_per_min=4,
    )

    try:
        with TestClient(app) as client:
            t_resp = client.post(
                "/tenants",
                headers=_auth(ADMIN_KEY),
                json={
                    "name": "Webhook Tenant",
                    "slug": "wh-tenant",
                    "github_installation_id": "555111",
                    "daily_job_limit": 2,
                },
            )
            assert t_resp.status_code == 201
            tid = t_resp.json()["id"]
            t_key = t_resp.json()["api_key"]

            reg_resp = client.post(
                f"/tenants/{tid}/repositories",
                headers=_auth(t_key),
                json={
                    "full_name": "acme/api-spec",
                    "target_repo": "acme/client-sdk",
                    "spec_path": "specs/openapi.yaml",
                    "base_branch": "develop",
                },
            )
            assert reg_resp.status_code == 202
            assert _verify_pending(db)["verified"] == 1

            # 1. installation / installation_repositories lifecycle events return 200 OK
            inst_body = json.dumps({"action": "created", "installation": {"id": 555111}}).encode("utf-8")
            inst_resp = client.post(
                "/webhooks/github",
                content=inst_body,
                headers={
                    "X-Hub-Signature-256": _sign_webhook(inst_body),
                    "X-GitHub-Delivery": "wh-inst-1",
                    "X-GitHub-Event": "installation",
                },
            )
            assert inst_resp.status_code == 200

            # 2. Invalid signature must fail 401 BEFORE burning installation webhook rate-limit bucket
            for idx in range(5):
                bad_body = _make_push_payload(
                    repo_full_name="acme/api-spec",
                    files=["specs/openapi.yaml"],
                    installation_id=555111,
                )
                r_401 = client.post(
                    "/webhooks/github",
                    content=bad_body,
                    headers={
                        "X-Hub-Signature-256": "sha256=" + "0" * 64,
                        "X-GitHub-Delivery": f"forged-{idx}",
                        "X-GitHub-Event": "push",
                    },
                )
                assert r_401.status_code == 401

            # 3. Unregistered repo for Tenant's installation -> 200 ignored (no cross-tenant spoofing!)
            unreg_body = _make_push_payload(
                repo_full_name="victim/private-repo",
                files=["specs/openapi.yaml"],
                installation_id=555111,
            )
            r_unreg = client.post(
                "/webhooks/github",
                content=unreg_body,
                headers={
                    "X-Hub-Signature-256": _sign_webhook(unreg_body),
                    "X-GitHub-Delivery": "wh-unreg-1",
                    "X-GitHub-Event": "push",
                },
            )
            assert r_unreg.status_code == 200
            assert r_unreg.json() == {
                "status": "ignored",
                "reason": "repo_not_registered_for_tenant",
            }
            assert JobManager(db).list_jobs(tenant_id=tid) == []

            # 4. Registered repo pushes enqueue tenant-scoped jobs up to daily_job_limit=2
            for idx in (1, 2):
                ok_body = _make_push_payload(
                    repo_full_name="acme/api-spec",
                    files=["specs/openapi.yaml"],
                    installation_id=555111,
                    after=str(idx) * 40,
                )
                r_ok = client.post(
                    "/webhooks/github",
                    content=ok_body,
                    headers={
                        "X-Hub-Signature-256": _sign_webhook(ok_body),
                        "X-GitHub-Delivery": f"wh-ok-{idx}",
                        "X-GitHub-Event": "push",
                    },
                )
                assert r_ok.status_code == 202
                job = JobManager(db).get_job(r_ok.json()["job_id"])
                assert job is not None
                assert job.tenant_id == tid
                assert job.installation_id == "555111"
                assert job.repo_slug == "acme/client-sdk"
                assert job.base_branch == "develop"

            # 5. Exceeding daily_job_limit=2 rejects with 429 and creates 0 extra jobs
            over_body = _make_push_payload(
                repo_full_name="acme/api-spec",
                files=["specs/openapi.yaml"],
                installation_id=555111,
                after="3" * 40,
            )
            r_quota = client.post(
                "/webhooks/github",
                content=over_body,
                headers={
                    "X-Hub-Signature-256": _sign_webhook(over_body),
                    "X-GitHub-Delivery": "wh-over-quota",
                    "X-GitHub-Event": "push",
                },
            )
            assert r_quota.status_code == 429
            assert len(JobManager(db).list_jobs(tenant_id=tid)) == 2
    finally:
        db.close()


def test_worker_mints_github_token_using_job_installation_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Proves worker & runner mint installation token for job.installation_id instead of global env var."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    monkeypatch.setenv("GITHUB_APP_ID", "424242")
    monkeypatch.setenv("GITHUB_APP_INSTALLATION_ID", "999999")  # global fallback must NOT be used
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", _make_ephemeral_rsa_pem())
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_global_fallback_must_not_be_used")

    vault = KeyVault()
    db = Database(db_path=tmp_path / "inst_token.db")
    repo = JobRepository(db)
    repo.init_schema()

    try:
        tenant = repo.create_tenant(
            "Inst Token Tenant",
            slug="inst-token-tenant",
            github_installation_id="777888",
        )
        repo.save_tenant_provider_key(
            tenant["id"], "groq", "gsk_inst_tenant_key_1234", vault=vault
        )

        queue = JobQueue(repo)
        manager = JobManager(repo)
        repo.create_tenant_repository(tenant["id"], "acme/inst-client", verification_status="verified")  # F-1: worker re-checks ownership
        job, _ = queue.enqueue_job(
            repo_slug="acme/inst-client",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            tenant_id=tenant["id"],
            installation_id="777888",
        )

        minted_urls: list[str] = []
        seen_gh_tokens: list[str] = []

        def fake_post(self, url, headers=None, **kwargs):
            minted_urls.append(str(url))
            resp = MagicMock()
            resp.raise_for_status = lambda: None
            resp.json.return_value = {"token": "ghs_minted_for_777888"}
            return resp

        monkeypatch.setattr(httpx.Client, "post", fake_post)

        minimal_spec = (
            "openapi: 3.0.3\ninfo:\n  title: API\n  version: '1'\n"
            "paths:\n  /ping:\n    get:\n      responses:\n        '200':\n          description: OK\n"
        )

        def fake_fetch_spec(self, source, allow_local_files=False):
            seen_gh_tokens.append(str(self.token))
            return minimal_spec

        monkeypatch.setattr(
            "patchpr.integrations.github.client.GitHubClient.fetch_spec",
            fake_fetch_spec,
        )

        worker = MigrationWorker(
            queue=queue,
            manager=manager,
            worker_id="w-inst-token",
            sandbox_mode="docker",
            vault=vault,
        )
        done = worker.process_once()

        assert done is not None
        assert done.id == job.id
        # Phase 3: the specs here are identical, so the job ends no_changes (was 'verified').
        assert done.status == JobStatus.NO_CHANGES
        assert minted_urls == [
            "https://api.github.com/app/installations/777888/access_tokens"
        ]
        assert seen_gh_tokens == ["ghs_minted_for_777888", "ghs_minted_for_777888"]
    finally:
        db.close()


def test_data_deletion_purges_job_events_and_tenant_cascade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Proves DELETE /jobs/{id} and DELETE /tenants/{id} permanently purge jobs, events, PRs, keys, repos, and orphaned snapshots."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    db_file = tmp_path / "purge.db"
    db = Database(db_path=db_file)
    app = create_app(
        db=db,
        webhook_secret=WEBHOOK_SECRET,
        api_key=ADMIN_KEY,
        key_validator=lambda _p, _k: True,
    )

    try:
        with TestClient(app) as client:
            t_resp = client.post(
                "/tenants",
                headers=_auth(ADMIN_KEY),
                json={"name": "Purge Tenant", "slug": "purge-tenant", "github_installation_id": "4242"},
            )
            assert t_resp.status_code == 201
            tid = t_resp.json()["id"]
            t_key = t_resp.json()["api_key"]

            assert (
                client.put(
                    f"/tenants/{tid}/keys/groq",
                    headers=_auth(t_key),
                    json={"api_key": "gsk_purge_key_1234"},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/tenants/{tid}/repositories",
                    headers=_auth(t_key),
                    json={"full_name": "acme/purge-repo"},
                ).status_code
                == 202
            )

            repo = JobRepository(db)
            manager = JobManager(repo)
            snap_shared = repo.save_spec_snapshot("openapi: 3.0.3\ninfo:\n  title: Shared\n  version: '1'\npaths: {}\n")
            snap_unique = repo.save_spec_snapshot("openapi: 3.0.3\ninfo:\n  title: Unique\n  version: '2'\npaths: {}\n")

            job1, _ = repo.enqueue_job(
                repo_slug="acme/purge-repo",
                old_spec_source="https://example.com/v1.yaml",
                new_spec_source="https://example.com/v2.yaml",
                old_spec_sha256=snap_shared.sha256,
                new_spec_sha256=snap_unique.sha256,
                tenant_id=tid,
            )
            job2, _ = repo.enqueue_job(
                repo_slug="acme/purge-repo",
                old_spec_source="https://example.com/v1.yaml",
                new_spec_source="https://example.com/v1.yaml",
                old_spec_sha256=snap_shared.sha256,
                new_spec_sha256=snap_shared.sha256,
                tenant_id=tid,
            )

            # Claim and complete job1 with a PR record so pull_requests and job_events exist
            claimed1 = repo.claim_next_job("w-purge")
            assert claimed1 is not None and claimed1.id == job1.id
            manager.mark_verified(job1.id, commit_sha="abc", migration_branch="patchpr/purge-1")
            manager.mark_pr_created(
                job1.id,
                pr_url="https://github.com/acme/purge-repo/pull/1",
                pr_number=1,
                branch_name="patchpr/purge-1",
            )

            # 1. DELETE /jobs/{job1.id} purges job1, its events, its PR, and orphaned snap_unique (keeps snap_shared!)
            del_j1 = client.delete(f"/jobs/{job1.id}", headers=_auth(t_key))
            assert del_j1.status_code == 200
            assert manager.get_job(job1.id) is None
            assert manager.get_job_events(job1.id) == []
            assert manager.get_pull_request(job1.id) is None
            assert repo.get_spec_snapshot(snap_unique.sha256) is None
            assert repo.get_spec_snapshot(snap_shared.sha256) is not None

            # 2. DELETE /tenants/{tid} cascades deletion of tenant, keys, repos, job2, events, and remaining orphaned snap_shared
            del_t = client.delete(f"/tenants/{tid}", headers=_auth(t_key))
            assert del_t.status_code == 200

            conn = sqlite3.connect(str(db_file))
            try:
                assert conn.execute("SELECT COUNT(*) FROM tenants WHERE id = ?", (tid,)).fetchone()[0] == 0
                assert conn.execute("SELECT COUNT(*) FROM tenant_provider_keys WHERE tenant_id = ?", (tid,)).fetchone()[0] == 0
                assert conn.execute("SELECT COUNT(*) FROM tenant_repositories WHERE tenant_id = ?", (tid,)).fetchone()[0] == 0
                assert conn.execute("SELECT COUNT(*) FROM migration_jobs WHERE tenant_id = ?", (tid,)).fetchone()[0] == 0
                assert conn.execute("SELECT COUNT(*) FROM job_events WHERE job_id IN (?, ?)", (job1.id, job2.id)).fetchone()[0] == 0
                assert conn.execute("SELECT COUNT(*) FROM pull_requests WHERE job_id IN (?, ?)", (job1.id, job2.id)).fetchone()[0] == 0
                assert conn.execute("SELECT COUNT(*) FROM spec_snapshots WHERE sha256 IN (?, ?)", (snap_shared.sha256, snap_unique.sha256)).fetchone()[0] == 0
            finally:
                conn.close()
    finally:
        db.close()
