"""POST /jobs delivery_id must be scoped to the caller (audit 3C).

On the previous commit, delivery_id was globally unique: tenant B submitting tenant A's key
received tenant A's job (repo, spec sources, status, tenant/installation ids), and B's own job
was never created. A delivery_id equal to a GitHub webhook delivery GUID returned that job too.
"""

import base64
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.jobs.repo_verification import RepositoryOwnershipVerifier
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN = "admin-key-delivery-scope"
REPOS = {"2001": {"org-a/client"}, "2002": {"org-b/client"}}


def _auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def _job(repo: str, delivery_id: str) -> dict[str, str]:
    return {"repo_slug": repo, "old_spec_source": f"https://specs.example.com/{repo}/v1.yaml",
            "new_spec_source": f"https://specs.example.com/{repo}/v2.yaml", "delivery_id": delivery_id}


@pytest.fixture
def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    db = Database(db_path=tmp_path / "scope.db")
    app = create_app(
        db=db, webhook_secret="whsec-scope", api_key=ADMIN, rate_limit_per_min=100,
        key_validator=lambda _p, _k: True,
    )
    with TestClient(app) as client:
        keys = {}
        for name, inst, repo in (("a", "2001", "org-a/client"), ("b", "2002", "org-b/client")):
            r = client.post("/tenants", headers=_auth(ADMIN),
                            json={"name": f"T{name}", "slug": f"t-{name}", "github_installation_id": inst})
            assert r.status_code == 201
            keys[name] = r.json()["api_key"]
            tid = r.json()["id"]
            assert client.post(f"/tenants/{tid}/repositories", headers=_auth(keys[name]),
                               json={"full_name": repo}).status_code == 202
        RepositoryOwnershipVerifier(
            JobRepository(db),
            access_check=lambda inst, names: all(n.lower() in REPOS.get(str(inst), set()) for n in names),
        ).run_once()
        yield client, keys, db


def test_same_delivery_id_creates_separate_jobs_per_tenant(setup):
    client, keys, _ = setup
    a = client.post("/jobs", headers=_auth(keys["a"]), json=_job("org-a/client", "release-42"))
    b = client.post("/jobs", headers=_auth(keys["b"]), json=_job("org-b/client", "release-42"))
    assert a.status_code == 202 and b.status_code == 202
    assert a.json()["id"] != b.json()["id"]
    assert "org-a" not in b.text  # nothing of tenant A's job is disclosed to B
    assert b.json()["repo_slug"] == "org-b/client"
    assert a.json()["delivery_id"] == b.json()["delivery_id"] == "release-42"

    # Idempotency still works within one tenant.
    again = client.post("/jobs", headers=_auth(keys["a"]), json=_job("org-a/client", "release-42"))
    assert again.status_code == 200 and again.json()["id"] == a.json()["id"]
    assert client.get(f"/jobs/{a.json()['id']}", headers=_auth(keys["a"])).json()["job"]["delivery_id"] == "release-42"


def test_api_delivery_id_cannot_reach_platform_or_webhook_jobs(setup):
    client, keys, db = setup
    webhook_job, _ = JobRepository(db).enqueue_job(
        repo_slug="org-a/client", old_spec_source="https://s/v1", new_spec_source="https://s/v2",
        delivery_id="72d3162e-cc78-11e3-81ab-4c9367dc0958", event_type="push",
    )
    platform = client.post("/jobs", headers=_auth(ADMIN), json=_job("org-a/client", "shared-key"))
    assert platform.status_code == 202

    for delivery_id, other in (("72d3162e-cc78-11e3-81ab-4c9367dc0958", webhook_job.id),
                               ("shared-key", platform.json()["id"])):
        r = client.post("/jobs", headers=_auth(keys["b"]), json=_job("org-b/client", delivery_id))
        assert r.status_code == 202
        assert r.json()["id"] != other
        assert r.json()["tenant_id"] is not None
