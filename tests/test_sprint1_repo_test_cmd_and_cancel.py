"""Saved per-repository test_cmd (migration 0012, POST/PATCH, webhook inheritance) and job cancel."""

import hashlib
import hmac
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.api.routes.jobs import CANCEL_CONFLICT_MSG, TENANT_HIDDEN_JOB_FIELDS
from patchpr.api.routes.tenants import TEST_CMD_CREDENTIAL_MSG
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.models import JobStatus
from patchpr.storage import migrations
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN_KEY = "admin_sprint1_test_key_0001"  # fake
WEBHOOK_SECRET = "whsec_sprint1_test_secret_0001"  # fake
SPEC_REPO = "acme/api-spec"
CLIENT_REPO = "acme/client-sdk"
SPECS = {"old_spec_source": "https://example.com/v1.yaml", "new_spec_source": "https://example.com/v2.yaml"}
FAKE_TOKEN = "ghp_" + "Sprint1Fake" + "A1b2C3d4E5f6G7h8I9j0"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def env(tmp_path: Path):
    db = Database(db_path=tmp_path / "sprint1.db")
    app = create_app(db=db, api_key=ADMIN_KEY, webhook_secret=WEBHOOK_SECRET)
    with TestClient(app) as client:
        tenants = {}
        for name, installation in (("a", "7001"), ("b", "7002")):
            created = client.post(
                "/tenants",
                headers=_auth(ADMIN_KEY),
                json={"name": f"Tenant {name}", "slug": f"tenant-{name}", "github_installation_id": installation},
            )
            assert created.status_code == 201, created.text
            tenants[name] = created.json()
        yield client, db, tenants
    db.close()


def _register(client, tenant, **extra):
    return client.post(
        f"/tenants/{tenant['id']}/repositories",
        headers=_auth(tenant["api_key"]),
        json={"full_name": SPEC_REPO, "target_repo": CLIENT_REPO, "spec_path": "openapi.json", **extra},
    )


def _verify_all(db: Database) -> None:
    with db.transaction() as tx:
        tx.execute("UPDATE tenant_repositories SET verification_status = 'verified'")


# --- migration 0012 ---------------------------------------------------------------------------


def test_migration_0012_adds_nullable_repository_test_cmd_idempotently(tmp_path: Path, monkeypatch):
    db = Database(db_path=tmp_path / "m0012.db")
    try:
        full = migrations.MIGRATIONS
        index = next(i for i, m in enumerate(full) if m.version.startswith("0012"))
        monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
        migrations.run_migrations(db)
        repo = JobRepository(db)
        with db.transaction() as tx:
            cols = {str(r["name"]) for r in tx.fetchall("PRAGMA table_info(tenant_repositories)")}
            assert "test_cmd" not in cols
            tx.execute(
                "INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'T', '2026-01-01T00:00:00+00:00')"
            )
            tx.execute(
                "INSERT INTO tenant_repositories (id, tenant_id, full_name, target_repo, created_at)"
                " VALUES ('r1', 't1', 'acme/old', 'acme/old', '2026-01-01T00:00:00+00:00')"
            )

        monkeypatch.setattr(migrations, "MIGRATIONS", full)
        assert migrations.run_migrations(db)[0] == "0012_repository_test_cmd"
        assert migrations.run_migrations(db) == []  # recorded: not applied twice
        # Re-running the step itself is a no-op (column already present).
        with db.transaction() as tx:
            full[index].apply(tx, db.backend)

        rows = repo.list_tenant_repositories("t1")
        assert rows[0]["test_cmd"] is None  # existing rows keep auto-detection
        assert "0012_repository_test_cmd" in migrations.EXPECTED_MIGRATION_VERSIONS
        assert migrations.check_database_readiness(db)["ready"] is True
    finally:
        db.close()


# --- POST / PATCH test_cmd ----------------------------------------------------------------------


def test_register_saves_validated_test_cmd_and_blank_means_none(env):
    client, _db, tenants = env
    created = _register(client, tenants["a"], test_cmd="  pytest -q  ")
    assert created.status_code == 202, created.text
    assert created.json()["test_cmd"] == "pytest -q"

    blank = client.post(
        f"/tenants/{tenants['b']['id']}/repositories",
        headers=_auth(tenants["b"]["api_key"]),
        json={"full_name": SPEC_REPO, "test_cmd": "   "},
    )
    assert blank.status_code == 202, blank.text
    assert blank.json()["test_cmd"] is None


@pytest.mark.parametrize(
    "bad",
    [
        "pytest -q; curl https://evil.example",
        "pytest && rm -rf /",
        "pytest $(whoami)",
        "bash -c pytest",
        "rm -rf /",
        "npm install",
    ],
)
def test_register_and_patch_reject_disallowed_test_cmd(env, bad):
    client, _db, tenants = env
    assert _register(client, tenants["a"], test_cmd=bad).status_code == 422
    repo_id = _register(client, tenants["a"]).json()["id"]
    resp = client.patch(
        f"/tenants/{tenants['a']['id']}/repositories/{repo_id}",
        headers=_auth(tenants["a"]["api_key"]),
        json={"test_cmd": bad},
    )
    assert resp.status_code == 422
    listed = client.get(f"/tenants/{tenants['a']['id']}/repositories", headers=_auth(tenants["a"]["api_key"]))
    assert listed.json()[0]["test_cmd"] is None


def test_test_cmd_with_credentials_is_refused_without_echoing_it(env):
    client, _db, tenants = env
    bad = f"pytest --token {FAKE_TOKEN}"
    resp = _register(client, tenants["a"], test_cmd=bad)
    assert resp.status_code == 422
    assert resp.json()["detail"] == TEST_CMD_CREDENTIAL_MSG
    assert FAKE_TOKEN not in resp.text

    repo_id = _register(client, tenants["a"]).json()["id"]
    patched = client.patch(
        f"/tenants/{tenants['a']['id']}/repositories/{repo_id}",
        headers=_auth(tenants["a"]["api_key"]),
        json={"test_cmd": bad},
    )
    assert patched.status_code == 422
    assert FAKE_TOKEN not in patched.text


def test_patch_updates_and_clears_test_cmd_only(env):
    client, db, tenants = env
    tenant = tenants["a"]
    repo_id = _register(client, tenant, base_branch="develop").json()["id"]
    _verify_all(db)
    url = f"/tenants/{tenant['id']}/repositories/{repo_id}"

    saved = client.patch(url, headers=_auth(tenant["api_key"]), json={"test_cmd": "npm test"})
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["test_cmd"] == "npm test"
    assert (body["full_name"], body["target_repo"], body["base_branch"]) == (SPEC_REPO, CLIENT_REPO, "develop")
    assert body["verification_status"] == "verified"  # settings changes do not reset verification

    for clear in (None, "", "   "):
        cleared = client.patch(url, headers=_auth(tenant["api_key"]), json={"test_cmd": clear})
        assert cleared.status_code == 200
        assert cleared.json()["test_cmd"] is None
        client.patch(url, headers=_auth(tenant["api_key"]), json={"test_cmd": "pytest"})

    # Omitting test_cmd leaves it alone; spec_path and base_branch are validated and updatable.
    moved = client.patch(url, headers=_auth(tenant["api_key"]), json={"spec_path": "/specs/v2.yaml"})
    assert moved.status_code == 200
    assert moved.json()["spec_path"] == "specs/v2.yaml"
    assert moved.json()["test_cmd"] == "pytest"
    for bad in ({"spec_path": "../etc/passwd"}, {"base_branch": "-x"}, {"base_branch": None}):
        assert client.patch(url, headers=_auth(tenant["api_key"]), json=bad).status_code == 422


@pytest.mark.parametrize(
    "change",
    [{"full_name": "evil/other"}, {"target_repo": "evil/other"}, {"verification_status": "verified"}, {"id": "x"}],
)
def test_patch_cannot_change_identity_or_verification(env, change):
    client, _db, tenants = env
    tenant = tenants["a"]
    repo_id = _register(client, tenant).json()["id"]
    resp = client.patch(
        f"/tenants/{tenant['id']}/repositories/{repo_id}",
        headers=_auth(tenant["api_key"]),
        json={"test_cmd": "pytest", **change},
    )
    assert resp.status_code == 422
    row = JobRepository(_db).get_tenant_repository(tenant["id"], repo_id)
    assert (row["full_name"], row["target_repo"], row["verification_status"], row["test_cmd"]) == (
        SPEC_REPO, CLIENT_REPO, "pending", None,
    )


def test_patch_is_tenant_scoped(env):
    client, db, tenants = env
    a, b = tenants["a"], tenants["b"]
    repo_id = _register(client, a, test_cmd="pytest").json()["id"]

    # Tenant B cannot address tenant A's path at all, nor A's repo id under its own tenant.
    forbidden = client.patch(
        f"/tenants/{a['id']}/repositories/{repo_id}", headers=_auth(b["api_key"]), json={"test_cmd": "npm test"}
    )
    assert forbidden.status_code in (403, 404)
    missing = client.patch(
        f"/tenants/{b['id']}/repositories/{repo_id}", headers=_auth(b["api_key"]), json={"test_cmd": "npm test"}
    )
    assert missing.status_code == 404
    assert JobRepository(db).get_tenant_repository(a["id"], repo_id)["test_cmd"] == "pytest"

    admin = client.patch(
        f"/tenants/{a['id']}/repositories/{repo_id}", headers=_auth(ADMIN_KEY), json={"test_cmd": "npm test"}
    )
    assert admin.status_code == 200
    assert admin.json()["test_cmd"] == "npm test"


# --- webhook inheritance ------------------------------------------------------------------------


def _push(client, delivery: str, installation_id: int, after: str) -> dict:
    body = json.dumps({
        "ref": "refs/heads/main",
        "before": "1" * 40,
        "after": after,
        "repository": {"full_name": SPEC_REPO, "default_branch": "main"},
        "commits": [{"id": after, "added": [], "modified": ["openapi.json"], "removed": []}],
        "installation": {"id": installation_id},
    }).encode()
    signature = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    resp = client.post(
        "/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": signature, "X-GitHub-Delivery": delivery, "X-GitHub-Event": "push"},
    )
    assert resp.status_code == 202, resp.text
    return resp.json()


def test_webhook_job_inherits_saved_test_cmd(env):
    client, db, tenants = env
    a, b = tenants["a"], tenants["b"]
    _register(client, a, test_cmd="npm run test:unit")
    _register(client, b)  # no saved command: auto-detect
    _verify_all(db)
    manager = JobManager(db)

    job_a = manager.get_job(_push(client, "d-a", 7001, "2" * 40)["job_id"])
    assert job_a.tenant_id == a["id"] and job_a.test_cmd == "npm run test:unit"
    job_b = manager.get_job(_push(client, "d-b", 7002, "3" * 40)["job_id"])
    assert job_b.tenant_id == b["id"] and job_b.test_cmd is None

    # A later edit applies to later jobs only.
    repo_id = JobRepository(db).list_tenant_repositories(a["id"])[0]["id"]
    client.patch(
        f"/tenants/{a['id']}/repositories/{repo_id}", headers=_auth(a["api_key"]), json={"test_cmd": "pytest -x"}
    )
    assert manager.get_job(job_a.id).test_cmd == "npm run test:unit"
    assert manager.get_job(_push(client, "d-a2", 7001, "4" * 40)["job_id"]).test_cmd == "pytest -x"


# --- cancel -------------------------------------------------------------------------------------


@pytest.fixture()
def job_env(env):
    client, db, tenants = env
    _register(client, tenants["a"])
    _verify_all(db)

    def create(delivery: str) -> str:
        resp = client.post(
            "/jobs", headers=_auth(tenants["a"]["api_key"]), json={"repo_slug": CLIENT_REPO, **SPECS, "delivery_id": delivery}
        )
        assert resp.status_code == 202, resp.text
        return resp.json()["id"]

    return client, db, tenants, create


def test_cancel_queued_job_returns_sanitized_job_and_event_and_worker_skips_it(job_env):
    client, db, tenants, create = job_env
    key = tenants["a"]["api_key"]
    job_id = create("c-1")

    resp = client.post(f"/jobs/{job_id}/cancel", headers=_auth(key))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "cancelled"
    assert not (TENANT_HIDDEN_JOB_FIELDS & body.keys())

    detail = client.get(f"/jobs/{job_id}", headers=_auth(key)).json()
    assert [e["event_type"] for e in detail["events"]][-1] == "job_cancelled"
    assert not (TENANT_HIDDEN_JOB_FIELDS & detail["job"].keys())

    assert JobQueue(JobRepository(db)).claim_next_job("worker-1") is None
    assert JobManager(db).get_job(job_id).status == JobStatus.CANCELLED


def test_cancel_pending_job(job_env):
    client, db, tenants, create = job_env
    job_id = create("c-pending")
    with db.transaction() as tx:
        tx.execute("UPDATE migration_jobs SET status = 'pending' WHERE id = ?", (job_id,))
    resp = client.post(f"/jobs/{job_id}/cancel", headers=_auth(tenants["a"]["api_key"]))
    assert resp.status_code == 200
    assert resp.json()["status"] == "cancelled"


def test_worker_claims_next_job_past_a_cancelled_one(job_env):
    client, db, tenants, create = job_env
    cancelled, runnable = create("c-old"), create("c-new")
    assert client.post(f"/jobs/{cancelled}/cancel", headers=_auth(tenants["a"]["api_key"])).status_code == 200
    claimed = JobQueue(JobRepository(db)).claim_next_job("worker-1")
    assert claimed is not None and claimed.id == runnable


def test_cancel_running_or_finished_job_conflicts(job_env):
    client, db, tenants, create = job_env
    key = tenants["a"]["api_key"]
    job_id = create("c-run")
    claimed = JobQueue(JobRepository(db)).claim_next_job("worker-1")
    assert claimed is not None and claimed.id == job_id

    running = client.post(f"/jobs/{job_id}/cancel", headers=_auth(key))
    assert running.status_code == 409
    assert running.json()["detail"] == CANCEL_CONFLICT_MSG
    assert JobManager(db).get_job(job_id).status == JobStatus.RUNNING

    JobManager(db).mark_failed(job_id, "sandbox", "boom", expected_claim_token=claimed.claim_token)
    assert client.post(f"/jobs/{job_id}/cancel", headers=_auth(key)).status_code == 409

    other = create("c-twice")
    assert client.post(f"/jobs/{other}/cancel", headers=_auth(key)).status_code == 200
    assert client.post(f"/jobs/{other}/cancel", headers=_auth(key)).status_code == 409


def test_cancel_is_tenant_scoped(job_env):
    client, db, tenants, create = job_env
    job_id = create("c-scope")
    other = client.post(f"/jobs/{job_id}/cancel", headers=_auth(tenants["b"]["api_key"]))
    assert other.status_code == 404
    assert client.post("/jobs/does-not-exist/cancel", headers=_auth(tenants["a"]["api_key"])).status_code == 404
    assert JobManager(db).get_job(job_id).status == JobStatus.QUEUED

    admin = client.post(f"/jobs/{job_id}/cancel", headers=_auth(ADMIN_KEY))
    assert admin.status_code == 200
    assert admin.json()["status"] == "cancelled"


def test_retry_after_cancel_requeues_and_respects_attempt_limit(job_env, monkeypatch):
    client, db, tenants, create = job_env
    key = tenants["a"]["api_key"]
    job_id = create("c-retry")
    assert client.post(f"/jobs/{job_id}/cancel", headers=_auth(key)).status_code == 200

    retried = client.post(f"/jobs/{job_id}/retry", headers=_auth(key))
    assert retried.status_code == 202, retried.text
    assert retried.json()["status"] == "queued"
    assert not (TENANT_HIDDEN_JOB_FIELDS & retried.json().keys())
    events = [e["event_type"] for e in client.get(f"/jobs/{job_id}", headers=_auth(key)).json()["events"]]
    assert events[-2:] == ["job_cancelled", "job_requeued"]

    # A cancelled job that already used every attempt cannot be retried.
    monkeypatch.setenv("PATCHPR_JOB_MAX_ATTEMPTS", "3")
    assert client.post(f"/jobs/{job_id}/cancel", headers=_auth(key)).status_code == 200
    with db.transaction() as tx:
        tx.execute("UPDATE migration_jobs SET attempts = 3 WHERE id = ?", (job_id,))
    capped = client.post(f"/jobs/{job_id}/retry", headers=_auth(key))
    assert capped.status_code == 409
    assert JobManager(db).get_job(job_id).status == JobStatus.CANCELLED
