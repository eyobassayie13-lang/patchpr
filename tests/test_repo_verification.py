"""Repository ownership is verified by the worker; the API holds no GitHub App key.

Before this change the API minted installation tokens with the App private key during
POST /tenants/{id}/repositories, so the internet-facing process held a key that can act on every
installation of the App.
"""

import base64
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.integrations.github import client as gh_client
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.repo_verification import RepositoryOwnershipVerifier
from patchpr.jobs.worker import MigrationWorker
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN = "admin-key-repo-verification"


def _repo(tmp_path: Path) -> tuple[Database, JobRepository]:
    db = Database(db_path=tmp_path / "rv.db")
    repo = JobRepository(db)
    repo.init_schema()
    return db, repo


def test_registration_never_touches_github_or_the_app_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for var in ("GITHUB_APP_ID", "GITHUB_APP_PRIVATE_KEY", "GITHUB_APP_PRIVATE_KEY_PATH", "GITHUB_TOKEN"):
        monkeypatch.delenv(var, raising=False)

    def forbidden(*args, **kwargs):
        raise AssertionError("the API must not contact GitHub or mint tokens")

    monkeypatch.setattr(gh_client, "installation_repository_access", forbidden)
    monkeypatch.setattr(gh_client, "resolve_github_token", forbidden)
    monkeypatch.setattr(gh_client.GitHubAppAuth, "get_installation_access_token", forbidden)
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    db = Database(db_path=tmp_path / "api.db")
    app = create_app(db=db, webhook_secret="whsec-rv", api_key=ADMIN)
    try:
        with TestClient(app) as client:
            t = client.post("/tenants", headers={"Authorization": f"Bearer {ADMIN}"},
                            json={"name": "T", "github_installation_id": "4040"}).json()
            r = client.post(f"/tenants/{t['id']}/repositories", headers={"Authorization": f"Bearer {t['api_key']}"},
                            json={"full_name": "org/api", "target_repo": "org/client"})
            assert r.status_code == 202
            assert r.json()["verification_status"] == "pending"
    finally:
        db.close()


def test_rows_from_before_0008_keep_their_synchronous_verification(tmp_path: Path):
    """Registrations created before 0008 were already checked by the API: the column default
    must classify them as verified, not strand them as pending."""
    db, repo = _repo(tmp_path)
    tenant = repo.create_tenant("T", slug="t", github_installation_id="4040")
    db.close()
    conn = sqlite3.connect(tmp_path / "rv.db")
    with conn:  # an INSERT without the new column, as pre-0008 code wrote it
        conn.execute(
            "INSERT INTO tenant_repositories (id, tenant_id, full_name, target_repo, created_at) "
            "VALUES ('legacy-1', ?, 'org/legacy', 'org/legacy', ?)",
            (tenant["id"], datetime.now(UTC).isoformat()),
        )
    conn.close()
    db, repo = _repo(tmp_path)
    try:
        assert repo.find_tenant_repository(tenant["id"], "org/legacy")["verification_status"] == "verified"
        assert repo.list_repositories_needing_verification() == []
    finally:
        db.close()


def test_only_verified_repositories_are_found_for_jobs_and_webhooks(tmp_path: Path):
    db, repo = _repo(tmp_path)
    try:
        tenant = repo.create_tenant("T", slug="t", github_installation_id="4040")
        repo.create_tenant_repository(tenant["id"], "org/api", target_repo="org/client")
        assert repo.find_tenant_repository(tenant["id"], "org/api") is None
        assert repo.find_tenant_repository(tenant["id"], "org/client", include_target_repo=True) is None
        assert repo.find_tenant_repository(tenant["id"], "org/api", verified_only=False) is not None

        RepositoryOwnershipVerifier(repo, access_check=lambda inst, names: inst == "4040").run_once()
        assert repo.find_tenant_repository(tenant["id"], "org/api")["verification_status"] == "verified"
    finally:
        db.close()


def test_registration_for_tenant_without_installation_is_rejected_by_worker(tmp_path: Path):
    db, repo = _repo(tmp_path)
    try:
        tenant = repo.create_tenant("Legacy", slug="legacy")
        repo.create_tenant_repository(tenant["id"], "org/api")
        called: list = []
        counts = RepositoryOwnershipVerifier(repo, access_check=lambda *a: called.append(a) or True).run_once()
        assert counts["rejected"] == 1 and called == []
    finally:
        db.close()


def test_worker_verification_hook_never_raises(tmp_path: Path, caplog: pytest.LogCaptureFixture):
    db, repo = _repo(tmp_path)

    class Broken(RepositoryOwnershipVerifier):
        def run_once(self, now=None):
            raise RuntimeError("database went away")

    try:
        worker = MigrationWorker(queue=JobQueue(repo), worker_id="w", sandbox_mode="docker",
                                 repository_verifier=Broken(repo))
        worker.verify_pending_repositories()  # logged, not raised
        assert "repository verification error" in caplog.text
        MigrationWorker(queue=JobQueue(repo), worker_id="w2", sandbox_mode="docker").verify_pending_repositories()
    finally:
        db.close()
