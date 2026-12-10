"""Structured logs and Prometheus metrics for the API and worker."""

import base64
import json
import logging
import os
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.repo_verification import RepositoryOwnershipVerifier
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import GitHubMigrationResult, GitHubRunStatus
from patchpr.observability.logging import JsonFormatter
from patchpr.observability.metrics import METRICS, Registry, render_metrics
from patchpr.observability.server import start_metrics_server
from patchpr.security.vault import KeyVault
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN = "admin-key-observability"
TOKEN = "metrics-token-" + "0123456789"
FAKE_AKIA = "AKIA" + "FAKEFAKEFAKE9191"


def _app(tmp_path: Path, **kw):
    db = Database(db_path=tmp_path / "obs.db")
    return db, create_app(db=db, webhook_secret="whsec-obs", api_key=ADMIN, **kw)


def test_metrics_endpoint_is_off_without_token_and_protected_with_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PATCHPR_METRICS_TOKEN", raising=False)
    db, app = _app(tmp_path)
    try:
        with TestClient(app) as client:
            assert client.get("/metrics").status_code == 404
            monkeypatch.setenv("PATCHPR_METRICS_TOKEN", TOKEN)
            assert client.get("/metrics").status_code == 401
            assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
            assert client.get("/metrics", headers={"Authorization": f"Bearer {ADMIN}"}).status_code == 401
            ok = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
            assert ok.status_code == 200 and ok.headers["content-type"].startswith("text/plain")
            assert "# TYPE patchpr_http_requests_total counter" in ok.text
    finally:
        db.close()


def test_http_metrics_use_route_templates_not_raw_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHPR_METRICS_TOKEN", TOKEN)
    db, app = _app(tmp_path)
    try:
        with TestClient(app) as client:
            auth = {"Authorization": f"Bearer {ADMIN}"}
            before = METRICS.http_requests.value(method="GET", route="/jobs/{job_id}", status="404")
            for job_id in ("a1", "b2", "secret-looking-c3"):
                client.get(f"/jobs/{job_id}", headers=auth)
            client.get("/does/not/exist/xyz")
            text = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"}).text
        assert METRICS.http_requests.value(method="GET", route="/jobs/{job_id}", status="404") == before + 3
        assert "secret-looking-c3" not in text and "/does/not/exist" not in text
        assert 'route="unmatched"' in text
    finally:
        db.close()


def test_rate_limited_requests_are_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db, app = _app(tmp_path, rate_limit_per_min=1)
    try:
        before = METRICS.rate_limited.value(scope="api")
        with TestClient(app) as client:
            codes = [client.get("/jobs", headers={"Authorization": f"Bearer {ADMIN}"}).status_code for _ in range(3)]
        assert codes == [200, 429, 429]
        assert METRICS.rate_limited.value(scope="api") == before + 2
    finally:
        db.close()


def test_json_logs_are_structured_and_redacted():
    record = logging.LogRecord("patchpr.test", logging.WARNING, __file__, 1,
                               "upload failed with key %s", (FAKE_AKIA,), None)
    record.job_id = "job-42"
    record.detail = f"aws_secret={FAKE_AKIA}"
    out = json.loads(JsonFormatter().format(record))
    assert out["level"] == "warning" and out["logger"] == "patchpr.test" and out["job_id"] == "job-42"
    assert FAKE_AKIA not in json.dumps(out)
    assert "upload failed with key" in out["message"]


def test_worker_records_job_status_and_tenant_tokens(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    vault = KeyVault()
    db = Database(db_path=tmp_path / "w.db")
    repo = JobRepository(db)
    repo.init_schema()
    try:
        tenant = repo.create_tenant("T", slug="t", github_installation_id="6161", max_tokens_per_job=10_000)
        repo.save_tenant_provider_key(tenant["id"], "groq", "gsk_fake_tenant_key_" + "0" * 12, vault=vault)
        queue, manager = JobQueue(repo), JobManager(repo)
        repo.create_tenant_repository(tenant["id"], "acme/r", verification_status="verified")  # F-1: worker re-checks ownership
        queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://s/1", new_spec_source="https://s/2",
                          tenant_id=tenant["id"], installation_id="6161")

        def runner(**kwargs):
            kwargs["creds"].token_budget.charge(1234)  # what provider calls would do
            return GitHubMigrationResult(repo_slug="acme/r", base_branch="main", status=GitHubRunStatus.NO_CHANGES)

        tid = tenant["id"]
        before_jobs = METRICS.jobs_finished.value(status="no_changes", tenant=tid)
        MigrationWorker(queue=queue, manager=manager, runner=runner, worker_id="w",
                        sandbox_mode="docker", vault=vault).process_once()
        assert METRICS.jobs_finished.value(status="no_changes", tenant=tid) == before_jobs + 1
        assert METRICS.ai_tokens.value(tenant=tid) == 1234
        assert METRICS.jobs_in_progress.value() == 0
    finally:
        db.close()


def test_worker_records_repository_verifications(tmp_path: Path):
    db = Database(db_path=tmp_path / "v.db")
    repo = JobRepository(db)
    repo.init_schema()
    try:
        tenant = repo.create_tenant("T", slug="t", github_installation_id="6262")
        repo.create_tenant_repository(tenant["id"], "org/a")
        before = METRICS.repo_verifications.value(result="verified")
        worker = MigrationWorker(queue=JobQueue(repo), worker_id="w", sandbox_mode="docker",
                                 repository_verifier=RepositoryOwnershipVerifier(repo, access_check=lambda i, n: True))
        worker.verify_pending_repositories()
        assert METRICS.repo_verifications.value(result="verified") == before + 1
    finally:
        db.close()


def test_worker_metrics_server_requires_token(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PATCHPR_METRICS_TOKEN", raising=False)
    assert start_metrics_server(0, host="127.0.0.1") is None
    monkeypatch.setenv("PATCHPR_METRICS_TOKEN", TOKEN)
    server = start_metrics_server(0, host="127.0.0.1")
    assert server is not None
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/metrics"
        with pytest.raises(urllib.error.HTTPError) as denied:
            urllib.request.urlopen(url, timeout=5)
        assert denied.value.code == 401
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200 and b"patchpr_jobs_finished_total" in resp.read()
    finally:
        server.shutdown()


def test_registry_render_is_valid_exposition_format():
    r = Registry()
    r.http_duration.observe(0.3, route="/jobs")
    r.jobs_finished.inc(status="verified", tenant='a"b')
    text = render_metrics(r)
    assert 'patchpr_http_request_duration_seconds_bucket{route="/jobs",le="0.5"} 1' in text
    assert 'patchpr_http_request_duration_seconds_bucket{route="/jobs",le="+Inf"} 1' in text
    assert 'tenant="a\\"b"' in text
    with pytest.raises(ValueError):
        r.jobs_finished.inc(-1, status="x", tenant="y")
