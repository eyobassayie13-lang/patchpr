"""Offline tests for Milestone 2C-2: FastAPI Webhook Gateway, HMAC verification, and Job API."""

import ast
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from patchpr.api.app import create_app
from patchpr.api.security.signatures import verify_github_signature
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import GitHubMigrationResult, GitHubRunStatus, JobStatus
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

TEST_SECRET = "whsec_patchpr_test_secret_12345"
TEST_API_KEY = "patchpr_test_api_key_67890"
AUTH_HEADERS = {"Authorization": f"Bearer {TEST_API_KEY}"}


def _sign_body(raw_body: bytes, secret: str = TEST_SECRET) -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _make_push_payload(
    files: list[str],
    provider_repo: str = "acme/payments-api",
    before: str = "1111111111111111111111111111111111111111",
    after: str = "2222222222222222222222222222222222222222",
    ref: str = "refs/heads/main",
) -> bytes:
    payload = {
        "ref": ref,
        "before": before,
        "after": after,
        "repository": {
            "full_name": provider_repo,
            "default_branch": "main",
        },
        "commits": [
            {
                "id": after,
                "added": [],
                "modified": files,
                "removed": [],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def test_invalid_and_missing_signature_rejected_401(tmp_path: Path):
    """Wrong signature, missing header, or tampered payload return 401 and create 0 jobs."""
    db = Database(db_path=tmp_path / "webhook_401.db")
    app = create_app(db=db, webhook_secret=TEST_SECRET, api_key=TEST_API_KEY)
    raw_body = _make_push_payload(["openapi.json"])
    valid_sig = _sign_body(raw_body)

    assert verify_github_signature(raw_body, valid_sig, TEST_SECRET) is True
    assert verify_github_signature(raw_body, valid_sig, "") is False
    assert verify_github_signature(raw_body, "md5=abc", TEST_SECRET) is False
    assert verify_github_signature(raw_body, None, TEST_SECRET) is False

    try:
        with TestClient(app) as client:
            headers_base = {
                "X-GitHub-Delivery": "deliv-401",
                "X-GitHub-Event": "push",
                "Content-Type": "application/json",
            }

            # 1. Missing signature header
            resp_missing = client.post("/webhooks/github", content=raw_body, headers=headers_base)
            assert resp_missing.status_code == 401

            # 2. Wrong signature
            resp_wrong = client.post(
                "/webhooks/github",
                content=raw_body,
                headers={**headers_base, "X-Hub-Signature-256": "sha256=" + "0" * 64},
            )
            assert resp_wrong.status_code == 401

            # 3. Altered payload byte after signing
            tampered_body = raw_body.replace(b"openapi.json", b"openapi.yaml")
            resp_tampered = client.post(
                "/webhooks/github",
                content=tampered_body,
                headers={**headers_base, "X-Hub-Signature-256": valid_sig},
            )
            assert resp_tampered.status_code == 401

            assert JobManager(db).list_jobs() == []
    finally:
        db.close()


def test_ping_event_returns_200(tmp_path: Path):
    """Validly signed GitHub ping event returns 200 {"status": "pong"}."""
    db = Database(db_path=tmp_path / "webhook_ping.db")
    app = create_app(db=db, webhook_secret=TEST_SECRET, api_key=TEST_API_KEY)
    body = json.dumps({"zen": "Keep it logically awesome."}).encode("utf-8")

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/webhooks/github",
                content=body,
                headers={
                    "X-Hub-Signature-256": _sign_body(body),
                    "X-GitHub-Delivery": "deliv-ping-1",
                    "X-GitHub-Event": "ping",
                    "Content-Type": "application/json",
                },
            )
            assert resp.status_code == 200
            assert resp.json() == {"status": "pong"}
            assert JobManager(db).list_jobs() == []
    finally:
        db.close()


def test_relevant_push_enqueues_job_and_returns_202_fast(tmp_path: Path):
    """Signed push modifying openapi.json returns 202, queues 1 job, and never runs migration synchronously."""
    db_file = tmp_path / "webhook_push.db"
    db = Database(db_path=db_file)
    app = create_app(db=db, webhook_secret=TEST_SECRET, api_key=TEST_API_KEY,
                     webhook_routes={"acme/payments-api": {}})  # F-1: untenanted pushes need an explicit route
    raw_body = _make_push_payload(["src/app.py", "openapi.json"])

    try:
        with (
            patch("patchpr.pipeline.run_pipeline", side_effect=AssertionError("Must not run in HTTP handler")),
            patch("patchpr.integrations.github.runner.run_github_pr_migration", side_effect=AssertionError("Must not run in HTTP handler")),
            TestClient(app) as client,
        ):
            resp = client.post(
                "/webhooks/github",
                content=raw_body,
                headers={
                    "X-Hub-Signature-256": _sign_body(raw_body),
                    "X-GitHub-Delivery": "deliv-push-202",
                    "X-GitHub-Event": "push",
                    "Content-Type": "application/json",
                },
            )

        assert resp.status_code == 202
        data = resp.json()
        assert data["status"] == "queued"
        assert data["delivery_id"] == "deliv-push-202"
        job_id = data["job_id"]

        manager = JobManager(db)
        job = manager.get_job(job_id)
        assert job is not None
        assert job.status == JobStatus.QUEUED
        assert job.repo_slug == "acme/payments-api"
        assert job.base_branch == "main"
        assert job.commit_sha == "2222222222222222222222222222222222222222"
        assert job.old_commit_sha == "1111111111111111111111111111111111111111"
        assert job.old_spec_source == (
            "https://raw.githubusercontent.com/acme/payments-api/"
            "1111111111111111111111111111111111111111/openapi.json"
        )
        assert job.new_spec_source == (
            "https://raw.githubusercontent.com/acme/payments-api/"
            "2222222222222222222222222222222222222222/openapi.json"
        )

        events = manager.get_job_events(job_id)
        assert [e.event_type for e in events] == ["job_created", "job_queued"]

        delivery = JobRepository(db).get_webhook_delivery("deliv-push-202")
        assert delivery is not None
        assert delivery["event_type"] == "push"
        assert delivery["outcome"] == "accepted"
    finally:
        db.close()


def test_duplicate_delivery_id_is_idempotent(tmp_path: Path):
    """Repeated X-GitHub-Delivery returns 202 then 200 duplicate with at most 1 DB job."""
    db_file = tmp_path / "webhook_dup.db"
    db = Database(db_path=db_file)
    app = create_app(db=db, webhook_secret=TEST_SECRET, api_key=TEST_API_KEY,
                     webhook_routes={"acme/payments-api": {}})  # F-1: untenanted pushes need an explicit route
    raw_body = _make_push_payload(["specs/openapi.yaml"])
    headers = {
        "X-Hub-Signature-256": _sign_body(raw_body),
        "X-GitHub-Delivery": "deliv-dup-999",
        "X-GitHub-Event": "push",
        "Content-Type": "application/json",
    }

    try:
        with TestClient(app) as client:
            first = client.post("/webhooks/github", content=raw_body, headers=headers)
            second = client.post("/webhooks/github", content=raw_body, headers=headers)

        assert first.status_code == 202
        assert first.json()["status"] == "queued"
        assert second.status_code == 200
        assert second.json() == {
            "status": "duplicate",
            "delivery_id": "deliv-dup-999",
            "job_id": first.json()["job_id"],
        }

        conn = sqlite3.connect(str(db_file))
        try:
            job_count = conn.execute("SELECT COUNT(*) FROM migration_jobs").fetchone()[0]
            delivery_count = conn.execute("SELECT COUNT(*) FROM webhook_deliveries").fetchone()[0]
            assert job_count == 1
            assert delivery_count == 1
        finally:
            conn.close()
    finally:
        db.close()


def test_irrelevant_push_is_ignored(tmp_path: Path):
    """Signed push modifying only README.md returns 200 ignored and creates 0 jobs."""
    db = Database(db_path=tmp_path / "webhook_ignored.db")
    app = create_app(db=db, webhook_secret=TEST_SECRET, api_key=TEST_API_KEY,
                     webhook_routes={"acme/payments-api": {}})  # F-1: untenanted pushes need an explicit route
    raw_body = _make_push_payload(["README.md", "docs/changelog.md"])

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/webhooks/github",
                content=raw_body,
                headers={
                    "X-Hub-Signature-256": _sign_body(raw_body),
                    "X-GitHub-Delivery": "deliv-readme-1",
                    "X-GitHub-Event": "push",
                    "Content-Type": "application/json",
                },
            )
            assert resp.status_code == 200
            assert resp.json() == {
                "status": "ignored",
                "reason": "no_openapi_spec_changed",
            }
            assert JobManager(db).list_jobs() == []
    finally:
        db.close()


def test_get_job_details_and_manual_post_job(tmp_path: Path):
    """Verifies POST /jobs, GET /jobs, GET /jobs/{job_id}, and 404 handling."""
    db = Database(db_path=tmp_path / "jobs_api.db")
    app = create_app(db=db, webhook_secret=TEST_SECRET, api_key=TEST_API_KEY)

    try:
        with TestClient(app) as client:
            from patchpr import __version__

            health = client.get("/health")
            assert health.status_code == 200
            assert health.json() == {
                "status": "ok",
                "version": __version__,
            }

            missing = client.get("/jobs/non-existent-id", headers=AUTH_HEADERS)
            assert missing.status_code == 404

            leaked_token = "ghp_secretpass123456789012345"
            post_resp = client.post(
                "/jobs",
                headers=AUTH_HEADERS,
                json={
                    "repo_slug": "acme/client-sdk",
                    "old_spec_source": f"https://example.com/v1.yaml?token={leaked_token}",
                    "new_spec_source": "https://example.com/specs/v2.yaml",
                    "base_branch": "develop",
                    "delivery_id": "manual-deliv-1",
                },
            )
            assert post_resp.status_code == 202
            created = post_resp.json()
            assert created["status"] == "queued"
            assert created["repo_slug"] == "acme/client-sdk"
            assert created["base_branch"] == "develop"
            assert leaked_token not in post_resp.text
            assert "[REDACTED]" in created["old_spec_source"]

            # Duplicate delivery_id via POST /jobs is idempotent
            dup_resp = client.post(
                "/jobs",
                headers=AUTH_HEADERS,
                json={
                    "repo_slug": "acme/client-sdk",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                    "delivery_id": "manual-deliv-1",
                },
            )
            assert dup_resp.status_code == 200
            assert dup_resp.json()["id"] == created["id"]

            list_resp = client.get(
                "/jobs",
                headers=AUTH_HEADERS,
                params={"status": "queued", "limit": 10},
            )
            assert list_resp.status_code == 200
            list_data = list_resp.json()
            assert list_data["count"] == 1
            assert list_data["jobs"][0]["id"] == created["id"]

            detail_resp = client.get(f"/jobs/{created['id']}", headers=AUTH_HEADERS)
            assert detail_resp.status_code == 200
            detail = detail_resp.json()
            assert detail["job"]["id"] == created["id"]
            assert [e["event_type"] for e in detail["events"]] == ["job_created", "job_queued"]
            assert detail["pull_request"] is None
            assert leaked_token not in detail_resp.text

            # Process queued job with worker and verify GET /jobs/{id} returns full trail + PR
            worker = MigrationWorker(
                queue=JobQueue(db),
                manager=JobManager(db),
                runner=lambda **kw: GitHubMigrationResult(
                    repo_slug=kw["repo_slug"],
                    base_branch=kw.get("base_branch") or "develop",
                    base_commit_sha="deadbeef",
                    migration_branch="patchpr/api-migration-test",
                    status=GitHubRunStatus.PR_CREATED,
                    pr_url="https://github.com/acme/client-sdk/pull/15",
                    pr_number=15,
                ),
                worker_id="api-test-worker",
                sandbox_mode="local",
            )
            processed = worker.process_once()
            assert processed is not None and processed.status == JobStatus.PR_CREATED

            after_resp = client.get(f"/jobs/{created['id']}", headers=AUTH_HEADERS)
            assert after_resp.status_code == 200
            after = after_resp.json()
            assert after["job"]["status"] == "pr_created"
            assert [e["event_type"] for e in after["events"]] == [
                "job_created",
                "job_queued",
                "job_claimed",
                "job_verified",
                "pr_created",
            ]
            assert after["pull_request"] is not None
            assert after["pull_request"]["github_pr_url"] == "https://github.com/acme/client-sdk/pull/15"
            assert after["pull_request"]["pr_number"] == 15
    finally:
        db.close()


def test_webhook_routes_mapping_fail_closed_secret_and_adr001_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verifies PATCHPR_WEBHOOK_ROUTES mapping, unconfigured secret 500, missing headers 400, and ADR-001 boundaries."""
    db = Database(db_path=tmp_path / "routes.db")

    # 1. Fail closed (500) when webhook secret is unconfigured
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    app_no_secret = create_app(db=db, webhook_secret="", api_key=TEST_API_KEY)
    body = _make_push_payload(["custom/api-spec.yml"])
    try:
        with TestClient(app_no_secret) as client:
            r500 = client.post(
                "/webhooks/github",
                content=body,
                headers={
                    "X-Hub-Signature-256": _sign_body(body),
                    "X-GitHub-Delivery": "d-500",
                    "X-GitHub-Event": "push",
                },
            )
            assert r500.status_code == 500

        # 2. Missing delivery/event headers -> 400; unsupported event -> 200 ignored; routes mapping works
        routes_json = json.dumps(
            {
                "acme/provider-api": {
                    "target_repo": "acme/downstream-client",
                    "spec_path": "custom/api-spec.yml",
                    "base_branch": "release",
                }
            }
        )
        monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", TEST_SECRET)
        monkeypatch.setenv("PATCHPR_WEBHOOK_ROUTES", routes_json)

        app = create_app(db=db, api_key=TEST_API_KEY)
        with TestClient(app) as client:
            r400 = client.post(
                "/webhooks/github",
                content=body,
                headers={"X-Hub-Signature-256": _sign_body(body)},
            )
            assert r400.status_code == 400

            issue_body = json.dumps({"action": "opened"}).encode("utf-8")
            r_unsupported = client.post(
                "/webhooks/github",
                content=issue_body,
                headers={
                    "X-Hub-Signature-256": _sign_body(issue_body),
                    "X-GitHub-Delivery": "d-issue-1",
                    "X-GitHub-Event": "issues",
                },
            )
            assert r_unsupported.status_code == 200
            assert r_unsupported.json() == {"status": "ignored", "event": "issues"}

            routed_body = _make_push_payload(
                ["custom/api-spec.yml"],
                provider_repo="acme/provider-api",
            )
            r_routed = client.post(
                "/webhooks/github",
                content=routed_body,
                headers={
                    "X-Hub-Signature-256": _sign_body(routed_body),
                    "X-GitHub-Delivery": "d-routed-1",
                    "X-GitHub-Event": "push",
                },
            )
            assert r_routed.status_code == 202
            routed_job = JobManager(db).get_job(r_routed.json()["job_id"])
            assert routed_job is not None
            assert routed_job.repo_slug == "acme/downstream-client"
            assert routed_job.base_branch == "release"
            assert routed_job.new_spec_source.endswith("/custom/api-spec.yml")
    finally:
        db.close()

    # 3. ADR-001 boundary check: core engine untouched & independent; API does not import engine/runner
    core_files = [
        Path("patchpr/differ.py"),
        Path("patchpr/locator.py"),
        Path("patchpr/patcher.py"),
        Path("patchpr/verifier.py"),
        Path("patchpr/pipeline.py"),
    ]
    for path in core_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(("patchpr.api", "patchpr.storage", "patchpr.jobs", "fastapi"))
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(("patchpr.api", "patchpr.storage", "patchpr.jobs", "fastapi"))

    api_files = list(Path("patchpr/api").rglob("*.py"))
    for path in api_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(("patchpr.pipeline", "patchpr.integrations.github.runner"))
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(("patchpr.pipeline", "patchpr.integrations.github.runner"))
