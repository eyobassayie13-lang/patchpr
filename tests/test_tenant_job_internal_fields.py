"""Tenant-facing job responses must not expose worker lease/claim internals.

Jobs: claim_token, claimed_by, lease_expires_at. job_claimed event details: claim_token,
worker_id, previous_claimed_by. Platform-admin responses keep the full record.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.api.routes.jobs import (
    TENANT_HIDDEN_EVENT_DETAIL_KEYS,
    TENANT_HIDDEN_JOB_FIELDS,
)
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN_KEY = "admin_internal_fields_test_key_001"  # fake
REPO = "acme/client"
SPECS = {"old_spec_source": "https://example.com/v1.yaml", "new_spec_source": "https://example.com/v2.yaml"}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def env(tmp_path: Path):
    db = Database(db_path=tmp_path / "internal_fields.db")
    with TestClient(create_app(db=db, api_key=ADMIN_KEY)) as client:
        created = client.post(
            "/tenants",
            headers=_auth(ADMIN_KEY),
            json={"name": "Acme", "slug": "acme", "github_installation_id": "9001"},
        )
        assert created.status_code == 201, created.text
        tenant = created.json()
        repo = JobRepository(db)
        repo.create_tenant_repository(tenant["id"], REPO, verification_status="verified")
        yield client, repo, tenant["api_key"]
    db.close()


def _assert_job_clean(job: dict) -> None:
    leaked = TENANT_HIDDEN_JOB_FIELDS & job.keys()
    assert not leaked, f"tenant job exposes {sorted(leaked)}"
    assert {"id", "status", "attempts", "tokens_used"} <= job.keys()


def _claim_twice_with_recovery(repo: JobRepository) -> tuple[str, str]:
    """Claims the job, lets the lease expire, and has a second worker recover it, so the events
    carry worker_id, claim_token and previous_claimed_by."""
    queue = JobQueue(repo)
    t0 = datetime.now(UTC)
    first = queue.claim_next_job("worker-crashed-host", lease_seconds=60, now=t0)
    assert first is not None and first.claim_token
    second = queue.claim_next_job("worker-healthy-host", lease_seconds=60, now=t0 + timedelta(minutes=5))
    assert second is not None and second.claim_token
    return first.claim_token, second.claim_token


def test_tenant_job_endpoints_omit_claim_fields_at_job_and_event_level(env):
    client, repo, key = env

    created = client.post("/jobs", headers=_auth(key), json={"repo_slug": REPO, **SPECS, "delivery_id": "d-1"})
    assert created.status_code == 202, created.text
    _assert_job_clean(created.json())
    job_id = created.json()["id"]

    duplicate = client.post("/jobs", headers=_auth(key), json={"repo_slug": REPO, **SPECS, "delivery_id": "d-1"})
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == job_id
    _assert_job_clean(duplicate.json())

    tokens = _claim_twice_with_recovery(repo)

    listed = client.get("/jobs", headers=_auth(key))
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    for job in listed.json()["jobs"]:
        _assert_job_clean(job)

    detail = client.get(f"/jobs/{job_id}", headers=_auth(key))
    assert detail.status_code == 200
    body = detail.json()
    _assert_job_clean(body["job"])
    assert body["job"]["status"] == "running"
    claimed = [e for e in body["events"] if e["event_type"] == "job_claimed"]
    assert len(claimed) == 2
    for event in body["events"]:
        leaked = TENANT_HIDDEN_EVENT_DETAIL_KEYS & event["details"].keys()
        assert not leaked, f"{event['event_type']} details expose {sorted(leaked)}"
    assert claimed[1]["details"].get("recovered") is True  # non-internal details are kept
    assert "attempt" in claimed[1]["details"]

    for response in (created, duplicate, listed, detail):
        text = response.text
        for secret in (*tokens, "worker-crashed-host", "worker-healthy-host"):
            assert secret not in text


def test_tenant_retry_response_omits_claim_fields(env):
    client, repo, key = env
    job_id = client.post("/jobs", headers=_auth(key), json={"repo_slug": REPO, **SPECS}).json()["id"]
    claimed = JobQueue(repo).claim_next_job("worker-retry-host")
    assert claimed is not None and claimed.id == job_id
    JobManager(repo).mark_needs_review(job_id, reason="Sandbox unavailable", stage="sandbox", expected_claimed_by="worker-retry-host")

    retried = client.post(f"/jobs/{job_id}/retry", headers=_auth(key))
    assert retried.status_code == 202, retried.text
    assert retried.json()["status"] == "queued"
    _assert_job_clean(retried.json())
    assert "worker-retry-host" not in retried.text


def test_admin_responses_keep_the_full_record(env):
    client, repo, key = env
    job_id = client.post("/jobs", headers=_auth(key), json={"repo_slug": REPO, **SPECS}).json()["id"]
    tokens = _claim_twice_with_recovery(repo)

    detail = client.get(f"/jobs/{job_id}", headers=_auth(ADMIN_KEY))
    assert detail.status_code == 200
    body = detail.json()
    assert TENANT_HIDDEN_JOB_FIELDS <= body["job"].keys()
    assert body["job"]["claimed_by"] == "worker-healthy-host"
    claimed = [e for e in body["events"] if e["event_type"] == "job_claimed"]
    assert claimed[1]["details"]["worker_id"] == "worker-healthy-host"
    assert claimed[1]["details"]["previous_claimed_by"] == "worker-crashed-host"
    assert claimed[1]["details"]["claim_token"] == tokens[1]

    listed = client.get("/jobs", headers=_auth(ADMIN_KEY))
    assert TENANT_HIDDEN_JOB_FIELDS <= listed.json()["jobs"][0].keys()


def test_openapi_still_documents_the_full_admin_job_schema(env):
    client, _, _ = env
    job_props = client.app.openapi()["components"]["schemas"]["MigrationJob"]["properties"]
    assert TENANT_HIDDEN_JOB_FIELDS <= job_props.keys()
