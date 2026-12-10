"""F-1: GitHub installations not owned by a verified tenant must never trigger work.

Staging finding F-1 (docs/staging-readiness.md): a signed push from an installation with no tenant
was queued as a platform job and would have run on the operator's GitHub App and AI credentials.

Policy under test:
- A push that does not come from a tenant is queued only when its repository is explicitly listed
  in PATCHPR_WEBHOOK_ROUTES (operator configuration). Everything else is ignored, never queued.
- Tenant pushes require a verified repository of that tenant.
- Installation lifecycle events from GitHub revoke trust: `deleted` rejects the tenant's
  repositories, `suspend` sends verified ones back to pending (the worker re-verifies against
  GitHub), `installation_repositories` / `removed` rejects the removed repositories.
- The worker re-checks ownership when it claims a tenant job, before any credential is loaded,
  so a revocation between "webhook accepted" and "job runs" fails closed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import JobStatus
from patchpr.storage.database import Database
from patchpr.storage.repositories import (
    REPO_VERIFICATION_PENDING,
    REPO_VERIFICATION_REJECTED,
    REPO_VERIFICATION_VERIFIED,
    JobRepository,
)

SECRET = "whsec_f1_" + "0" * 16
ADMIN = "admin_f1_" + "0" * 16


def _sign(raw: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()


def _push(repo: str, installation: int | None, spec: str = "openapi.json") -> dict:
    body = {
        "ref": "refs/heads/main", "before": "1" * 40, "after": "2" * 40,
        "repository": {"full_name": repo, "default_branch": "main"},
        "commits": [{"id": "2" * 40, "added": [], "modified": [spec], "removed": []}],
    }
    if installation is not None:
        body["installation"] = {"id": installation}
    return body


def _post(client: TestClient, event: str, payload: dict, delivery: str):
    raw = json.dumps(payload).encode()
    return client.post("/webhooks/github", content=raw, headers={
        "X-Hub-Signature-256": _sign(raw), "X-GitHub-Event": event, "X-GitHub-Delivery": delivery,
        "Content-Type": "application/json"})


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PATCHPR_WEBHOOK_ROUTES", raising=False)
    db = Database(db_path=tmp_path / "f1.db")
    repo = JobRepository(db)
    repo.init_schema()
    app = create_app(db=db, webhook_secret=SECRET, api_key=ADMIN)
    tenant_a = repo.create_tenant("A", slug="a", github_installation_id="1001")
    tenant_b = repo.create_tenant("B", slug="b", github_installation_id="1002")
    repo.create_tenant_repository(tenant_a["id"], "org-a/api", verification_status=REPO_VERIFICATION_VERIFIED)
    repo.create_tenant_repository(tenant_a["id"], "org-a/web", verification_status=REPO_VERIFICATION_VERIFIED)
    with TestClient(app) as client:
        yield {"db": db, "repo": repo, "client": client, "a": tenant_a, "b": tenant_b}
    db.close()


def _job_count(repo: JobRepository) -> int:
    with repo.db.transaction() as tx:
        return int(tx.fetchone("SELECT count(*) AS n FROM migration_jobs")["n"])


def _status(repo: JobRepository, tenant_id: str, full_name: str) -> str:
    rows = [r for r in repo.list_tenant_repositories(tenant_id) if r["full_name"] == full_name]
    return rows[0]["verification_status"]


# --- Unknown installations ----------------------------------------------------------------------

def test_push_from_unknown_installation_is_not_queued(env):
    resp = _post(env["client"], "push", _push("stranger/api", 990099), "d-unknown-1")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ignored"
    assert _job_count(env["repo"]) == 0


def test_push_without_installation_or_route_is_not_queued(env):
    resp = _post(env["client"], "push", _push("acme/anything", None), "d-noinst-1")
    assert resp.status_code == 200 and resp.json()["status"] == "ignored"
    assert _job_count(env["repo"]) == 0


def test_explicitly_routed_repo_still_works_without_tenant(env, monkeypatch):
    monkeypatch.setenv("PATCHPR_WEBHOOK_ROUTES", json.dumps({"acme/provider": {"target_repo": "acme/client"}}))
    resp = _post(env["client"], "push", _push("acme/provider", 777), "d-routed-1")
    assert resp.status_code == 202, resp.json()
    assert _job_count(env["repo"]) == 1
    # A repo that is not listed is still ignored, even with routes configured.
    other = _post(env["client"], "push", _push("acme/unlisted", 777), "d-routed-2")
    assert other.json()["status"] == "ignored" and _job_count(env["repo"]) == 1


def test_installation_events_from_unknown_installation_change_nothing(env):
    before = [dict(r) for r in env["repo"].list_tenant_repositories(env["a"]["id"])]
    for event, payload in (
        ("installation", {"action": "deleted", "installation": {"id": 990099}}),
        ("installation_repositories", {"action": "removed", "installation": {"id": 990099},
                                       "repositories_removed": [{"full_name": "org-a/api"}]}),
    ):
        resp = _post(env["client"], event, payload, f"d-{event}-unknown")
        assert resp.status_code == 200 and resp.json()["status"] == "ignored"
    assert [dict(r) for r in env["repo"].list_tenant_repositories(env["a"]["id"])] == before


# --- Removed / suspended installations ----------------------------------------------------------

def test_deleted_installation_rejects_all_tenant_repositories(env):
    resp = _post(env["client"], "installation", {"action": "deleted", "installation": {"id": 1001}}, "d-del")
    assert resp.status_code == 200 and resp.json()["status"] == "revoked"
    for name in ("org-a/api", "org-a/web"):
        assert _status(env["repo"], env["a"]["id"], name) == REPO_VERIFICATION_REJECTED
    push = _post(env["client"], "push", _push("org-a/api", 1001), "d-after-del")
    assert push.json()["status"] == "ignored" and _job_count(env["repo"]) == 0


def test_suspended_installation_requires_reverification(env):
    resp = _post(env["client"], "installation", {"action": "suspend", "installation": {"id": 1001}}, "d-susp")
    assert resp.status_code == 200 and resp.json()["status"] == "revoked"
    assert _status(env["repo"], env["a"]["id"], "org-a/api") == REPO_VERIFICATION_PENDING
    assert _post(env["client"], "push", _push("org-a/api", 1001), "d-after-susp").json()["status"] == "ignored"


def test_repository_removed_from_installation_is_rejected_others_kept(env):
    payload = {"action": "removed", "installation": {"id": 1001},
               "repositories_removed": [{"full_name": "org-a/api"}]}
    resp = _post(env["client"], "installation_repositories", payload, "d-rm")
    assert resp.status_code == 200 and resp.json()["status"] == "revoked"
    assert _status(env["repo"], env["a"]["id"], "org-a/api") == REPO_VERIFICATION_REJECTED
    assert _status(env["repo"], env["a"]["id"], "org-a/web") == REPO_VERIFICATION_VERIFIED


# --- Mismatched tenant ownership ----------------------------------------------------------------

def test_other_tenants_installation_cannot_trigger_jobs(env):
    resp = _post(env["client"], "push", _push("org-a/api", 1002), "d-mismatch")
    assert resp.json()["status"] == "ignored" and _job_count(env["repo"]) == 0


def _worker(env, calls: list[str]) -> MigrationWorker:
    def runner(**_kw):
        calls.append("runner")
        raise AssertionError("runner must not run")

    worker = MigrationWorker(queue=JobQueue(env["repo"]), manager=JobManager(env["db"]), runner=runner,
                             worker_id="w-f1", sandbox_mode="docker")

    def no_credentials(*_a, **_k):
        calls.append("credentials")
        raise AssertionError("credentials must not be loaded")

    worker.manager.repository.load_tenant_credentials = no_credentials
    return worker


def _queue_tenant_job(env, repo_slug="org-a/api", installation="1001") -> str:
    job, _ = JobQueue(env["repo"]).enqueue_job(
        repo_slug=repo_slug, old_spec_source="https://spec.invalid/1", new_spec_source="https://spec.invalid/2",
        tenant_id=env["a"]["id"], installation_id=installation, record_delivery=False)
    return job.id


@pytest.mark.parametrize("revoke", ["deleted", "suspend", "removed"])
def test_worker_refuses_job_whose_repository_was_revoked_after_queueing(env, revoke):
    job_id = _queue_tenant_job(env)
    if revoke == "removed":
        _post(env["client"], "installation_repositories",
              {"action": "removed", "installation": {"id": 1001}, "repositories_removed": [{"full_name": "org-a/api"}]}, "d-r")
    else:
        _post(env["client"], "installation", {"action": revoke, "installation": {"id": 1001}}, "d-r")
    calls: list[str] = []
    done = _worker(env, calls).process_once()
    assert done is not None and done.id == job_id
    assert done.status == JobStatus.FAILED and done.error_stage == "ownership"
    assert calls == []


def test_worker_refuses_job_with_installation_not_matching_tenant(env):
    _queue_tenant_job(env, installation="1002")  # tenant A's job carrying tenant B's installation
    calls: list[str] = []
    done = _worker(env, calls).process_once()
    assert done.status == JobStatus.FAILED and done.error_stage == "ownership" and calls == []


def test_worker_refuses_job_for_unregistered_repository(env):
    _queue_tenant_job(env, repo_slug="org-a/never-registered")
    calls: list[str] = []
    done = _worker(env, calls).process_once()
    assert done.status == JobStatus.FAILED and done.error_stage == "ownership" and calls == []


def test_worker_refuses_job_when_tenant_lost_its_installation(env):
    job_id = _queue_tenant_job(env)
    with env["repo"].db.transaction() as tx:  # tenant no longer linked to the installation
        tx.execute("DELETE FROM tenant_repositories WHERE tenant_id = ?", (env["a"]["id"],))
        tx.execute("UPDATE tenants SET github_installation_id = NULL WHERE id = ?", (env["a"]["id"],))
    calls: list[str] = []
    done = _worker(env, calls).process_once()
    assert done.id == job_id and done.status == JobStatus.FAILED and done.error_stage == "ownership" and calls == []


# --- Concurrency --------------------------------------------------------------------------------

def test_concurrent_pushes_from_unknown_installations_queue_nothing(env):
    results: list[int] = []

    def fire(i):
        results.append(_post(env["client"], "push", _push(f"stranger{i % 3}/api", 990000 + i), f"d-c-{i}").status_code)

    threads = [threading.Thread(target=fire, args=(i,)) for i in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count(200) == 12 and _job_count(env["repo"]) == 0


def test_concurrent_redeliveries_create_exactly_one_job(env):
    payload = _push("org-a/api", 1001)
    codes: list[int] = []

    def fire():
        codes.append(_post(env["client"], "push", payload, "d-same-delivery").status_code)

    threads = [threading.Thread(target=fire) for _ in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert _job_count(env["repo"]) == 1
    assert codes.count(202) == 1 and codes.count(200) == 9


def test_revocation_racing_pushes_never_lets_a_job_run(env):
    """Pushes and an installation removal race. Whatever got queued must not run afterwards."""
    barrier = threading.Barrier(9)

    def push(i):
        barrier.wait()
        _post(env["client"], "push", _push("org-a/api", 1001), f"d-race-{i}")

    def revoke():
        barrier.wait()
        _post(env["client"], "installation", {"action": "deleted", "installation": {"id": 1001}}, "d-race-del")

    threads = [threading.Thread(target=push, args=(i,)) for i in range(8)] + [threading.Thread(target=revoke)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    calls: list[str] = []
    worker = _worker(env, calls)
    processed = 0
    while (done := worker.process_once()) is not None:
        processed += 1
        assert done.status == JobStatus.FAILED and done.error_stage == "ownership"
    assert processed == _job_count(env["repo"]) and calls == []
