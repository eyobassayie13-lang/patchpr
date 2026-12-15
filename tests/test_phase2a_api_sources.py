"""Phase 2A: api_sources / api_source_targets (migration 0015), tenant routes, worker verification,
push fan-out, revocation fan-out, the SSRF-safe hosted-URL poller and snapshot:// replay.

GitHub, DNS and hosted spec servers are faked. All keys, tokens and secrets are fake."""

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.api.routes.tenants import TEST_CMD_CREDENTIAL_MSG
from patchpr.differ import compute_spec_sha256
from patchpr.jobs.hosted_poller import fetch_hosted_spec, poll_due_hosted_sources
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.repo_verification import (
    NOT_ACCESSIBLE_MSG,
    RepositoryOwnershipVerifier,
)
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import SpecProvenanceMismatchError
from patchpr.spec_snapshots import snapshot_source
from patchpr.storage import migrations
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN_KEY = "admin_phase2a_test_key_0001"  # fake
WEBHOOK_SECRET = "whsec_phase2a_test_secret_0001"  # fake
SPEC_REPO = "acme/api-spec"
CLIENTS = ("acme/client-web", "acme/client-ios", "acme/client-cli")
HOSTED_URL = "https://specs.example.com/openapi.json"
FAKE_TOKEN = "ghp_" + "Phase2aFake" + "A1b2C3d4E5f6G7h8I9j0"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def env(tmp_path: Path):
    db = Database(db_path=tmp_path / "phase2a.db")
    app = create_app(db=db, api_key=ADMIN_KEY, webhook_secret=WEBHOOK_SECRET)
    with TestClient(app) as client:
        tenants = {}
        for name, installation in (("a", "9001"), ("b", "9002")):
            created = client.post(
                "/tenants",
                headers=_auth(ADMIN_KEY),
                json={"name": f"Tenant {name}", "slug": f"tenant-{name}", "github_installation_id": installation},
            )
            assert created.status_code == 201, created.text
            tenants[name] = created.json()
        yield client, db, tenants
    db.close()


def _rows(db: Database, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with db.transaction() as tx:
        return [dict(r) for r in tx.fetchall(sql, params)]


def _exec(db: Database, sql: str, params: tuple = ()) -> None:
    with db.transaction() as tx:
        tx.execute(sql, params)


def _github_source(client, tenant, **extra) -> Any:
    return client.post(
        f"/tenants/{tenant['id']}/api-sources",
        headers=_auth(tenant["api_key"]),
        json={"name": "Public API", "source_type": "github_repo", "repo_full_name": SPEC_REPO,
              "spec_path": "openapi.json", **extra},
    )


def _hosted_source(client, tenant, **extra) -> Any:
    body = {"name": "Hosted API", "source_type": "hosted_url", "spec_url": HOSTED_URL, **extra}
    return client.post(f"/tenants/{tenant['id']}/api-sources", headers=_auth(tenant["api_key"]), json=body)


def _add_target(client, tenant, source_id: str, target_repo: str, **extra) -> Any:
    return client.post(
        f"/tenants/{tenant['id']}/api-sources/{source_id}/targets",
        headers=_auth(tenant["api_key"]),
        json={"target_repo": target_repo, **extra},
    )


def _verify(db: Database, table: str, *ids: str) -> None:
    for row_id in ids:
        _exec(db, f"UPDATE {table} SET verification_status = 'verified' WHERE id = ?", (row_id,))


# --- migration 0015 ---------------------------------------------------------------------------


def test_migration_0015_creates_tables_idempotently_and_enforces_uniqueness(tmp_path: Path, monkeypatch):
    db = Database(db_path=tmp_path / "m0015.db")
    try:
        full = migrations.MIGRATIONS
        index = next(i for i, m in enumerate(full) if m.version.startswith("0015"))
        monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
        migrations.run_migrations(db)
        tables = {r["name"] for r in _rows(db, "SELECT name FROM sqlite_master WHERE type='table'")}
        assert "api_sources" not in tables and "tenant_repositories" in tables
        repo = JobRepository(db)
        tenant = repo.create_tenant("Legacy", slug="legacy", github_installation_id="77", api_key_hash="h" * 64)

        monkeypatch.setattr(migrations, "MIGRATIONS", full)
        assert migrations.run_migrations(db) == [m.version for m in full[index:]]
        assert migrations.run_migrations(db) == []  # recorded; not applied twice
        full[index].apply(db.transaction().__enter__(), "sqlite")  # re-applying is a no-op, too

        source = repo.create_api_source(
            tenant["id"], name="S", source_type="github_repo", repo_full_name=SPEC_REPO, spec_path="openapi.json"
        )
        assert source["verification_status"] == "pending" and source["poll_interval_minutes"] == 60
        assert source["targets"] == []
        # Partial unique indexes hold even when the repository layer is bypassed.
        with pytest.raises(Exception, match="(?i)unique"), db.transaction() as tx:
            tx.execute(
                "INSERT INTO api_sources (id, tenant_id, name, source_type, repo_full_name, spec_path, created_at, updated_at) "
                "VALUES ('dup', ?, 'S2', 'github_repo', ?, 'openapi.json', 'x', 'x')",
                (tenant["id"], SPEC_REPO),
            )
        with pytest.raises(Exception, match="(?i)check"), db.transaction() as tx:
            tx.execute(
                "INSERT INTO api_sources (id, tenant_id, name, source_type, created_at, updated_at) "
                "VALUES ('bad', ?, 'S3', 'ftp', 'x', 'x')",
                (tenant["id"],),
            )
    finally:
        db.close()


# --- routes: sources ---------------------------------------------------------------------------


def test_hosted_source_is_verified_201_and_poll_interval_is_clamped(env):
    client, _, tenants = env
    a = tenants["a"]
    created = _hosted_source(client, a)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["verification_status"] == "verified"
    assert body["poll_interval_minutes"] == 60 and body["targets"] == []
    low = _hosted_source(client, a, spec_url="https://specs.example.com/low.json", poll_interval_minutes=1)
    high = _hosted_source(client, a, spec_url="https://specs.example.com/high.json", poll_interval_minutes=99999)
    assert low.json()["poll_interval_minutes"] == 15
    assert high.json()["poll_interval_minutes"] == 1440


@pytest.mark.parametrize(
    "url",
    [
        "http://specs.example.com/openapi.json",
        "https://127.0.0.1/openapi.json",
        "https://10.0.0.8/openapi.json",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/openapi.json",
        "https://user:pw@specs.example.com/openapi.json",
        "file:///etc/passwd",
        "snapshot://" + "a" * 64,
    ],
)
def test_hosted_source_rejects_non_https_and_internal_urls(env, url):
    client, db, tenants = env
    resp = _hosted_source(client, tenants["a"], spec_url=url)
    assert resp.status_code == 422, resp.text
    assert "pw@" not in resp.text
    assert _rows(db, "SELECT id FROM api_sources") == []


def test_github_source_is_pending_202_and_needs_an_installation(env):
    client, db, tenants = env
    a = tenants["a"]
    resp = _github_source(client, a, targets=[{"target_repo": CLIENTS[0], "test_cmd": "pytest -q"}])
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["verification_status"] == "pending"
    assert [t["target_repo"] for t in body["targets"]] == [CLIENTS[0]]
    assert body["targets"][0]["verification_status"] == "pending"
    assert body["targets"][0]["test_cmd"] == "pytest -q"

    assert _github_source(client, a, spec_path="./openapi.json").status_code == 409  # same repo + path
    assert _github_source(client, a, repo_full_name=SPEC_REPO.upper()).status_code == 409
    assert _github_source(client, a, spec_path="v2/openapi.yaml").status_code == 202
    assert _github_source(client, a, repo_full_name="not a slug").status_code == 422
    assert _github_source(client, a, spec_path="../secrets.json").status_code == 422
    assert _github_source(client, a, spec_url=HOSTED_URL).status_code == 422  # wrong-type field

    _exec(db, "UPDATE tenants SET github_installation_id = NULL WHERE id = ?", (a["id"],))
    resp = _github_source(client, a, spec_path="v3/openapi.json")
    assert resp.status_code == 409 and resp.json()["detail"] == "tenant_github_installation_required"


def test_duplicate_hosted_url_is_409(env):
    client, _, tenants = env
    assert _hosted_source(client, tenants["a"]).status_code == 201
    assert _hosted_source(client, tenants["a"]).status_code == 409
    assert _hosted_source(client, tenants["b"]).status_code == 201  # uniqueness is per tenant


def test_list_embeds_targets_and_delete_cascades(env):
    client, db, tenants = env
    a = tenants["a"]
    source = _hosted_source(client, a).json()
    for name in CLIENTS[:2]:
        assert _add_target(client, a, source["id"], name).status_code == 202
    listed = client.get(f"/tenants/{a['id']}/api-sources", headers=_auth(a["api_key"])).json()
    assert [len(s["targets"]) for s in listed] == [2]
    resp = client.delete(f"/tenants/{a['id']}/api-sources/{source['id']}", headers=_auth(a["api_key"]))
    assert resp.status_code == 200 and resp.json() == {"deleted": True, "id": source["id"]}
    assert _rows(db, "SELECT id FROM api_source_targets") == []
    assert client.get(f"/tenants/{a['id']}/api-sources", headers=_auth(a["api_key"])).json() == []


def test_poll_request_only_for_hosted_sources(env):
    client, db, tenants = env
    a = tenants["a"]
    github = _github_source(client, a).json()
    hosted = _hosted_source(client, a).json()
    resp = client.post(f"/tenants/{a['id']}/api-sources/{github['id']}/poll", headers=_auth(a["api_key"]))
    assert resp.status_code == 400
    resp = client.post(f"/tenants/{a['id']}/api-sources/{hosted['id']}/poll", headers=_auth(a["api_key"]))
    assert resp.status_code == 202 and resp.json()["status"] == "poll_requested"
    row = _rows(db, "SELECT poll_requested_at FROM api_sources WHERE id = ?", (hosted["id"],))[0]
    assert row["poll_requested_at"] is not None


# --- routes: targets ---------------------------------------------------------------------------


def test_target_validation_redaction_duplicates_and_patch_allowlist(env):
    client, db, tenants = env
    a = tenants["a"]
    source = _github_source(client, a).json()
    sid = source["id"]
    created = _add_target(client, a, sid, CLIENTS[0], base_branch="develop", test_cmd="npm test")
    assert created.status_code == 202, created.text
    target = created.json()
    assert target["verification_status"] == "pending" and target["base_branch"] == "develop"
    assert _add_target(client, a, sid, CLIENTS[0].upper()).status_code == 409
    assert _add_target(client, a, sid, "bad slug!").status_code == 422
    assert _add_target(client, a, sid, CLIENTS[1], test_cmd="rm -rf /").status_code == 422
    assert _add_target(client, a, sid, CLIENTS[1], base_branch="-x").status_code == 422

    leaked = _add_target(client, a, sid, CLIENTS[1], test_cmd=f"pytest --token={FAKE_TOKEN}")
    assert leaked.status_code == 422
    assert leaked.json()["detail"] == TEST_CMD_CREDENTIAL_MSG and FAKE_TOKEN not in leaked.text

    url = f"/tenants/{a['id']}/api-sources/{sid}/targets/{target['id']}"
    for forbidden in ({"target_repo": CLIENTS[2]}, {"verification_status": "verified"}, {"base_branch": None}):
        resp = client.patch(url, headers=_auth(a["api_key"]), json=forbidden)
        assert resp.status_code == 422, forbidden
    resp = client.patch(url, headers=_auth(a["api_key"]), json={"test_cmd": f"pytest --password={FAKE_TOKEN}"})
    assert resp.status_code == 422 and FAKE_TOKEN not in resp.text
    resp = client.patch(url, headers=_auth(a["api_key"]), json={"test_cmd": "pytest -q", "base_branch": "main"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["test_cmd"] == "pytest -q" and resp.json()["base_branch"] == "main"
    assert resp.json()["target_repo"] == CLIENTS[0] and resp.json()["verification_status"] == "pending"
    resp = client.patch(url, headers=_auth(a["api_key"]), json={"test_cmd": ""})
    assert resp.status_code == 200 and resp.json()["test_cmd"] is None

    stored = json.dumps(_rows(db, "SELECT * FROM api_source_targets"))
    assert FAKE_TOKEN not in stored
    resp = client.delete(url, headers=_auth(a["api_key"]))
    assert resp.status_code == 200 and resp.json()["deleted"] is True
    assert client.delete(url, headers=_auth(a["api_key"])).status_code == 404


def test_targets_need_an_installation(env):
    client, db, tenants = env
    a = tenants["a"]
    source = _hosted_source(client, a).json()
    _exec(db, "UPDATE tenants SET github_installation_id = NULL WHERE id = ?", (a["id"],))
    resp = _add_target(client, a, source["id"], CLIENTS[0])
    assert resp.status_code == 409 and resp.json()["detail"] == "tenant_github_installation_required"


def test_cross_tenant_access_is_403_or_404(env):
    client, _, tenants = env
    a, b = tenants["a"], tenants["b"]
    source = _hosted_source(client, a).json()
    target = _add_target(client, a, source["id"], CLIENTS[0]).json()
    a_base = f"/tenants/{a['id']}/api-sources"
    b_base = f"/tenants/{b['id']}/api-sources"
    sid, tid = source["id"], target["id"]
    # Tenant B on tenant A's paths: 403 before anything is read.
    for method, path, body in (
        ("get", a_base, None),
        ("post", a_base, {"name": "x", "source_type": "hosted_url", "spec_url": "https://x.example.com/a.json"}),
        ("delete", f"{a_base}/{sid}", None),
        ("post", f"{a_base}/{sid}/poll", None),
        ("post", f"{a_base}/{sid}/targets", {"target_repo": CLIENTS[1]}),
        ("patch", f"{a_base}/{sid}/targets/{tid}", {"test_cmd": "pytest"}),
        ("delete", f"{a_base}/{sid}/targets/{tid}", None),
    ):
        resp = client.request(method.upper(), path, headers=_auth(b["api_key"]), json=body)
        assert resp.status_code == 403, (method, path, resp.text)
    # Tenant B naming tenant A's ids under its own tenant: 404, nothing changes.
    for method, path, body in (
        ("delete", f"{b_base}/{sid}", None),
        ("post", f"{b_base}/{sid}/poll", None),
        ("post", f"{b_base}/{sid}/targets", {"target_repo": CLIENTS[1]}),
        ("patch", f"{b_base}/{sid}/targets/{tid}", {"test_cmd": "pytest"}),
        ("delete", f"{b_base}/{sid}/targets/{tid}", None),
    ):
        resp = client.request(method.upper(), path, headers=_auth(b["api_key"]), json=body)
        assert resp.status_code == 404, (method, path, resp.text)
    assert client.get(b_base, headers=_auth(b["api_key"])).json() == []
    assert len(client.get(a_base, headers=_auth(a["api_key"])).json()[0]["targets"]) == 1
    # The admin key may manage any tenant.
    assert client.get(a_base, headers=_auth(ADMIN_KEY)).status_code == 200


def test_legacy_repository_routes_are_unchanged(env):
    client, _, tenants = env
    a = tenants["a"]
    resp = client.post(
        f"/tenants/{a['id']}/repositories",
        headers=_auth(a["api_key"]),
        json={"full_name": SPEC_REPO, "target_repo": CLIENTS[0], "spec_path": "openapi.json"},
    )
    assert resp.status_code == 202 and resp.json()["verification_status"] == "pending"
    assert len(client.get(f"/tenants/{a['id']}/repositories", headers=_auth(a["api_key"])).json()) == 1


# --- POST /jobs ---------------------------------------------------------------------------------

SPECS = {"old_spec_source": "https://example.com/v1.yaml", "new_spec_source": "https://example.com/v2.yaml"}


def test_post_jobs_accepts_only_verified_subscribed_targets(env):
    client, db, tenants = env
    a, b = tenants["a"], tenants["b"]
    source = _hosted_source(client, a).json()
    target = _add_target(client, a, source["id"], CLIENTS[0]).json()
    job = {"repo_slug": CLIENTS[0], **SPECS}
    assert client.post("/jobs", headers=_auth(a["api_key"]), json=job).status_code == 403  # pending
    _verify(db, "api_source_targets", target["id"])
    resp = client.post("/jobs", headers=_auth(a["api_key"]), json=job)
    assert resp.status_code in (201, 202), resp.text
    assert client.post("/jobs", headers=_auth(b["api_key"]), json=job).status_code == 403  # other tenant
    _exec(db, "UPDATE api_source_targets SET verification_status = 'rejected'")
    assert client.post("/jobs", headers=_auth(a["api_key"]), json=job).status_code == 403


@pytest.mark.parametrize("field", ["old_spec_source", "new_spec_source"])
def test_post_jobs_rejects_snapshot_sources(env, field):
    client, db, tenants = env
    a = tenants["a"]
    source = _hosted_source(client, a).json()
    target = _add_target(client, a, source["id"], CLIENTS[0]).json()
    _verify(db, "api_source_targets", target["id"])
    job = {"repo_slug": CLIENTS[0], **SPECS, field: snapshot_source("b" * 64)}
    for key in (a["api_key"], ADMIN_KEY):
        resp = client.post("/jobs", headers=_auth(key), json=job)
        assert resp.status_code == 422, resp.text
    assert _rows(db, "SELECT id FROM migration_jobs") == []


# --- worker verification -----------------------------------------------------------------------


def test_worker_verifies_sources_and_targets(env):
    client, db, tenants = env
    a = tenants["a"]
    source = _github_source(client, a).json()
    ok = _add_target(client, a, source["id"], CLIENTS[0]).json()
    denied = _add_target(client, a, source["id"], CLIENTS[1]).json()
    hosted = _hosted_source(client, a).json()
    flaky = _add_target(client, a, hosted["id"], CLIENTS[2]).json()
    calls: list[tuple[str, list[str]]] = []

    def access_check(installation_id: str, names: list[str]) -> bool:
        calls.append((installation_id, names))
        if names == [CLIENTS[2]]:
            raise RuntimeError(f"GitHub 502 token={FAKE_TOKEN}")
        return names != [CLIENTS[1]]

    verifier = RepositoryOwnershipVerifier(JobRepository(db), access_check=access_check)
    counts = verifier.run_once()
    assert counts == {"verified": 2, "rejected": 1, "pending": 1}
    assert ("9001", [SPEC_REPO]) in calls and all(inst == "9001" for inst, _ in calls)
    status = {r["id"]: r for r in _rows(db, "SELECT * FROM api_source_targets")}
    assert status[ok["id"]]["verification_status"] == "verified"
    assert status[denied["id"]]["verification_status"] == "rejected"
    assert status[denied["id"]]["verification_error"] == NOT_ACCESSIBLE_MSG
    assert status[flaky["id"]]["verification_status"] == "pending"
    assert FAKE_TOKEN not in (status[flaky["id"]]["verification_error"] or "")
    assert "will retry" in status[flaky["id"]]["verification_error"]
    src = _rows(db, "SELECT verification_status FROM api_sources WHERE id = ?", (source["id"],))[0]
    assert src["verification_status"] == "verified"
    # Nothing is due again until the retry window passes.
    assert verifier.run_once() == {"verified": 0, "rejected": 0, "pending": 0}


# --- webhook push fan-out ----------------------------------------------------------------------


def _signed(client, event: str, delivery: str, payload: dict) -> Any:
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return client.post(
        "/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": signature, "X-GitHub-Delivery": delivery, "X-GitHub-Event": event},
    )


def _push(client, delivery: str, installation_id: str, *, files=("openapi.json",), before="1" * 40, after="2" * 40):
    return _signed(client, "push", delivery, {
        "ref": "refs/heads/main",
        "before": before,
        "after": after,
        "repository": {"full_name": SPEC_REPO, "default_branch": "main"},
        "commits": [{"id": after, "added": [], "modified": list(files), "removed": []}],
        "installation": {"id": int(installation_id)},
    })


def _fan_out_setup(client, db, tenant) -> tuple[dict, list[dict]]:
    source = _github_source(client, tenant).json()
    targets = [
        _add_target(client, tenant, source["id"], CLIENTS[0], test_cmd="npm test", base_branch="develop").json(),
        _add_target(client, tenant, source["id"], CLIENTS[1], test_cmd="pytest -q").json(),
        _add_target(client, tenant, source["id"], CLIENTS[2]).json(),  # stays pending
    ]
    _verify(db, "api_sources", source["id"])
    _verify(db, "api_source_targets", targets[0]["id"], targets[1]["id"])
    return source, targets


def test_push_fans_out_one_job_per_verified_target_and_redelivery_dedupes(env):
    client, db, tenants = env
    a = tenants["a"]
    _, targets = _fan_out_setup(client, db, a)
    resp = _push(client, "deliv-1", a["github_installation_id"])
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["status"] == "queued" and len(body["job_ids"]) == 2
    jobs = _rows(db, "SELECT * FROM migration_jobs ORDER BY repo_slug")
    assert len(jobs) == 2
    by_repo = {j["repo_slug"]: j for j in jobs}
    assert set(by_repo) == {CLIENTS[0], CLIENTS[1]}
    assert by_repo[CLIENTS[0]]["test_cmd"] == "npm test" and by_repo[CLIENTS[0]]["base_branch"] == "develop"
    assert by_repo[CLIENTS[1]]["test_cmd"] == "pytest -q" and by_repo[CLIENTS[1]]["base_branch"] == "main"
    assert by_repo[CLIENTS[0]]["delivery_id"] == f"deliv-1:{targets[0]['id']}"
    assert by_repo[CLIENTS[1]]["delivery_id"] == f"deliv-1:{targets[1]['id']}"
    for job in jobs:
        assert job["tenant_id"] == a["id"] and job["installation_id"] == a["github_installation_id"]
        assert job["old_spec_source"] == f"https://raw.githubusercontent.com/{SPEC_REPO}/{'1' * 40}/openapi.json"
        assert job["new_spec_source"] == f"https://raw.githubusercontent.com/{SPEC_REPO}/{'2' * 40}/openapi.json"

    again = _push(client, "deliv-1", a["github_installation_id"])
    assert again.status_code == 200 and again.json()["status"] == "duplicate"
    assert len(_rows(db, "SELECT id FROM migration_jobs")) == 2

    # A pending source queues nothing; neither does a push that does not touch the spec.
    assert _push(client, "deliv-2", a["github_installation_id"], files=("README.md",)).json()["reason"] == \
        "no_openapi_spec_changed"
    _exec(db, "UPDATE api_sources SET verification_status = 'pending'")
    assert _push(client, "deliv-3", a["github_installation_id"]).json()["reason"] == "repo_not_registered_for_tenant"
    assert len(_rows(db, "SELECT id FROM migration_jobs")) == 2


def test_push_fan_out_respects_the_daily_job_limit(env):
    client, db, tenants = env
    a = tenants["a"]
    _fan_out_setup(client, db, a)
    _exec(db, "UPDATE tenants SET daily_job_limit = 1 WHERE id = ?", (a["id"],))
    resp = _push(client, "deliv-limit", a["github_installation_id"])
    assert resp.status_code == 202 and resp.json()["skipped_daily_limit"] == 1
    assert len(_rows(db, "SELECT id FROM migration_jobs")) == 1
    resp = _push(client, "deliv-limit-2", a["github_installation_id"], after="3" * 40)
    assert resp.status_code == 429
    assert len(_rows(db, "SELECT id FROM migration_jobs")) == 1


def test_push_does_not_double_queue_a_legacy_route_for_the_same_client(env):
    client, db, tenants = env
    a = tenants["a"]
    _fan_out_setup(client, db, a)
    legacy = client.post(
        f"/tenants/{a['id']}/repositories",
        headers=_auth(a["api_key"]),
        json={"full_name": SPEC_REPO, "target_repo": CLIENTS[0], "spec_path": "openapi.json"},
    ).json()
    _verify(db, "tenant_repositories", legacy["id"])
    resp = _push(client, "deliv-legacy", a["github_installation_id"])
    assert resp.status_code == 202, resp.text
    jobs = _rows(db, "SELECT repo_slug, delivery_id FROM migration_jobs")
    assert sorted(j["repo_slug"] for j in jobs) == sorted([CLIENTS[0], CLIENTS[1]])  # client-web once, not twice
    legacy_job = next(j for j in jobs if j["repo_slug"] == CLIENTS[0])
    assert legacy_job["delivery_id"] == "deliv-legacy"  # the legacy route keeps the plain id
    assert _push(client, "deliv-legacy", a["github_installation_id"]).json()["status"] == "duplicate"


def test_push_from_another_tenants_installation_queues_nothing(env):
    client, db, tenants = env
    _fan_out_setup(client, db, tenants["a"])
    resp = _push(client, "deliv-b", tenants["b"]["github_installation_id"])
    assert resp.status_code == 200 and resp.json()["status"] == "ignored"
    assert _rows(db, "SELECT id FROM migration_jobs") == []


# --- revocation fan-out ------------------------------------------------------------------------


def _status(db: Database, table: str) -> dict[str, str]:
    return {r["id"]: r["verification_status"] for r in _rows(db, f"SELECT id, verification_status FROM {table}")}


def test_repository_removal_rejects_matching_sources_and_targets(env):
    client, db, tenants = env
    a = tenants["a"]
    source, targets = _fan_out_setup(client, db, a)
    hosted = _hosted_source(client, a).json()
    resp = _signed(client, "installation_repositories", "rev-1", {
        "action": "removed",
        "installation": {"id": int(a["github_installation_id"])},
        "repositories_removed": [{"full_name": CLIENTS[0].upper()}],
    })
    assert resp.status_code == 200 and resp.json()["api_source_targets"] == 1
    status = _status(db, "api_source_targets")
    assert status[targets[0]["id"]] == "rejected" and status[targets[1]["id"]] == "verified"
    assert _status(db, "api_sources")[source["id"]] == "verified"

    resp = _signed(client, "installation_repositories", "rev-2", {
        "action": "removed",
        "installation": {"id": int(a["github_installation_id"])},
        "repositories_removed": [{"full_name": SPEC_REPO}],
    })
    assert resp.json()["api_sources"] == 1
    assert _status(db, "api_sources") == {source["id"]: "rejected", hosted["id"]: "verified"}
    assert _push(client, "after-revoke", a["github_installation_id"]).json()["status"] == "ignored"


def test_installation_suspend_and_delete_revoke_sources_and_targets(env):
    client, db, tenants = env
    a, b = tenants["a"], tenants["b"]
    source, targets = _fan_out_setup(client, db, a)
    hosted = _hosted_source(client, a).json()
    b_source, _ = _fan_out_setup(client, db, b)
    inst = {"id": int(a["github_installation_id"])}

    resp = _signed(client, "installation", "sus-1", {"action": "suspend", "installation": inst})
    assert resp.status_code == 200
    assert resp.json()["api_sources"] == 1 and resp.json()["api_source_targets"] == 2
    a_targets = {t["id"] for t in targets}
    status = _status(db, "api_source_targets")
    assert status[targets[0]["id"]] == status[targets[1]["id"]] == status[targets[2]["id"]] == "pending"
    assert _status(db, "api_sources")[source["id"]] == "pending"
    assert _status(db, "api_sources")[hosted["id"]] == "verified"  # no GitHub access involved
    assert _status(db, "api_sources")[b_source["id"]] == "verified"  # other tenant untouched
    assert sum(1 for tid, s in status.items() if tid not in a_targets and s == "verified") == 2

    resp = _signed(client, "installation", "del-1", {"action": "deleted", "installation": inst})
    assert resp.status_code == 200
    status = _status(db, "api_source_targets")
    assert all(status[t["id"]] == "rejected" for t in targets)
    assert _status(db, "api_sources")[source["id"]] == "rejected"
    assert _status(db, "api_sources")[b_source["id"]] == "verified"


# --- hosted URL poller -------------------------------------------------------------------------

V1 = {"openapi": "3.0.0", "info": {"title": "T", "version": "1"},
      "paths": {"/pets": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/owners": {"get": {"responses": {"200": {"description": "ok"}}}}}}
V1_ADDITIVE = json.loads(json.dumps(V1))
V1_ADDITIVE["paths"]["/toys"] = {"get": {"responses": {"200": {"description": "ok"}}}}
V2_BREAKING = json.loads(json.dumps(V1_ADDITIVE))
del V2_BREAKING["paths"]["/owners"]


class FakeSpecServer:
    def __init__(self) -> None:
        self.body = json.dumps(V1)
        self.calls: list[str] = []
        self.error: Exception | None = None

    def __call__(self, url: str) -> str:
        self.calls.append(url)
        if self.error is not None:
            raise self.error
        return self.body


def _poll_setup(client, db, tenant, **extra) -> tuple[dict, list[dict]]:
    source = _hosted_source(client, tenant, **extra).json()
    targets = [
        _add_target(client, tenant, source["id"], CLIENTS[0], test_cmd="npm test", base_branch="develop").json(),
        _add_target(client, tenant, source["id"], CLIENTS[1], test_cmd="pytest -q").json(),
        _add_target(client, tenant, source["id"], CLIENTS[2]).json(),  # pending: never gets jobs
    ]
    _verify(db, "api_source_targets", targets[0]["id"], targets[1]["id"])
    return source, targets


def _source_row(db: Database, source_id: str) -> dict[str, Any]:
    return _rows(db, "SELECT * FROM api_sources WHERE id = ?", (source_id,))[0]


def test_poller_baseline_unchanged_nonbreaking_breaking(env):
    client, db, tenants = env
    a = tenants["a"]
    source, targets = _poll_setup(client, db, a)
    repo = JobRepository(db)
    server = FakeSpecServer()
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    # 1. First poll: baseline only.
    counts = poll_due_hosted_sources(repo, fetcher=server, now=t0)
    assert counts["baselines"] == 1 and counts["jobs"] == 0
    row = _source_row(db, source["id"])
    v1_sha = compute_spec_sha256(server.body)
    assert row["last_spec_sha256"] == v1_sha and row["last_polled_at"] is not None
    assert row["poll_requested_at"] is None and row["last_poll_error"] is None
    assert repo.get_spec_snapshot_text(v1_sha) == server.body
    assert server.calls == [HOSTED_URL]

    # Not due again until its interval passes; a manual request makes it due at once.
    assert poll_due_hosted_sources(repo, fetcher=server, now=t0 + timedelta(minutes=59))["polled"] == 0
    client.post(f"/tenants/{a['id']}/api-sources/{source['id']}/poll", headers=_auth(a["api_key"]))
    counts = poll_due_hosted_sources(repo, fetcher=server, now=t0 + timedelta(minutes=1))
    assert counts["unchanged"] == 1 and counts["jobs"] == 0
    assert _source_row(db, source["id"])["poll_requested_at"] is None

    # 2. Additive change: new baseline, no jobs (and no LLM involvement at all).
    server.body = json.dumps(V1_ADDITIVE)
    counts = poll_due_hosted_sources(repo, fetcher=server, now=t0 + timedelta(minutes=61))
    assert counts["non_breaking"] == 1 and counts["jobs"] == 0
    additive_sha = compute_spec_sha256(server.body)
    assert _source_row(db, source["id"])["last_spec_sha256"] == additive_sha
    assert _rows(db, "SELECT id FROM migration_jobs") == []

    # 3. Breaking change: one job per verified target, replayable from snapshots.
    server.body = json.dumps(V2_BREAKING)
    counts = poll_due_hosted_sources(repo, fetcher=server, now=t0 + timedelta(minutes=122))
    assert counts["breaking"] == 1 and counts["jobs"] == 2
    new_sha = compute_spec_sha256(server.body)
    assert _source_row(db, source["id"])["last_spec_sha256"] == new_sha
    jobs = {j["repo_slug"]: j for j in _rows(db, "SELECT * FROM migration_jobs")}
    assert set(jobs) == {CLIENTS[0], CLIENTS[1]}
    for target in targets[:2]:
        job = jobs[target["target_repo"]]
        assert job["old_spec_source"] == f"snapshot://{additive_sha}"
        assert job["new_spec_source"] == f"snapshot://{new_sha}"
        assert job["old_spec_sha256"] == additive_sha and job["new_spec_sha256"] == new_sha
        assert job["delivery_id"] == f"poll:{source['id']}:{additive_sha[:12]}:{new_sha[:12]}:{target['id']}"
        assert job["tenant_id"] == a["id"] and job["installation_id"] == a["github_installation_id"]
        delivery = _rows(db, "SELECT * FROM webhook_deliveries WHERE delivery_id = ?", (job["delivery_id"],))[0]
        assert delivery["event_type"] == "api_source_poll"
        assert json.loads(delivery["payload_summary"])["breaking_changes"] >= 1
    assert jobs[CLIENTS[0]]["test_cmd"] == "npm test" and jobs[CLIENTS[0]]["base_branch"] == "develop"
    assert jobs[CLIENTS[1]]["test_cmd"] == "pytest -q" and jobs[CLIENTS[1]]["base_branch"] == "main"

    # Re-diffing the same transition (e.g. a crash before the baseline advanced) queues nothing new.
    _exec(db, "UPDATE api_sources SET last_spec_sha256 = ?, poll_requested_at = ?", (additive_sha, "2026-12-01T15:00:00+00:00"))
    counts = poll_due_hosted_sources(repo, fetcher=server, now=t0 + timedelta(minutes=123))
    assert counts["breaking"] == 1 and counts["jobs"] == 0
    assert len(_rows(db, "SELECT id FROM migration_jobs")) == 2


def test_poller_respects_daily_job_limit_and_skips_sources_without_verified_targets(env):
    client, db, tenants = env
    a = tenants["a"]
    source, _ = _poll_setup(client, db, a)
    lonely = _hosted_source(client, a, spec_url="https://specs.example.com/lonely.json").json()
    _add_target(client, a, lonely["id"], CLIENTS[0])  # pending only
    repo = JobRepository(db)
    server = FakeSpecServer()
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    poll_due_hosted_sources(repo, fetcher=server, now=t0)
    assert server.calls == [HOSTED_URL]  # the source without verified targets is not fetched
    _exec(db, "UPDATE tenants SET daily_job_limit = 1 WHERE id = ?", (a["id"],))
    server.body = json.dumps(V2_BREAKING)
    counts = poll_due_hosted_sources(repo, fetcher=server, now=t0 + timedelta(hours=2))
    assert counts["jobs"] == 1
    assert len(_rows(db, "SELECT id FROM migration_jobs")) == 1
    assert _source_row(db, source["id"])["last_spec_sha256"] == compute_spec_sha256(server.body)


@pytest.mark.parametrize(
    ("body", "error"),
    [
        ("<html>not a spec</html>", "not an OpenAPI"),
        ("{ broken json: [", "not valid JSON or YAML"),
    ],
)
def test_poller_records_invalid_documents_without_crashing(env, body, error):
    client, db, tenants = env
    source, _ = _poll_setup(client, db, tenants["a"])
    server = FakeSpecServer()
    server.body = body
    counts = poll_due_hosted_sources(JobRepository(db), fetcher=server)
    assert counts["errors"] == 1 and counts["jobs"] == 0
    row = _source_row(db, source["id"])
    assert error in row["last_poll_error"] and row["last_polled_at"] is not None
    assert row["last_spec_sha256"] is None


def test_poller_records_fetch_errors_redacted_and_keeps_going(env):
    client, db, tenants = env
    a = tenants["a"]
    broken, _ = _poll_setup(client, db, a)
    healthy = _hosted_source(client, a, spec_url="https://specs.example.com/ok.json").json()
    target = _add_target(client, a, healthy["id"], CLIENTS[0]).json()
    _verify(db, "api_source_targets", target["id"])

    def fetcher(url: str) -> str:
        if url == HOSTED_URL:
            raise RuntimeError(f"connection reset Authorization: Bearer {FAKE_TOKEN}")
        return json.dumps(V1)

    counts = poll_due_hosted_sources(JobRepository(db), fetcher=fetcher)
    assert counts == {"polled": 2, "errors": 1, "baselines": 1, "unchanged": 0, "non_breaking": 0,
                      "breaking": 0, "jobs": 0}
    row = _source_row(db, broken["id"])
    assert row["last_poll_error"] and FAKE_TOKEN not in row["last_poll_error"]
    assert _source_row(db, healthy["id"])["last_spec_sha256"] is not None


def test_poller_ssrf_protection_blocks_http_and_private_addresses(env, monkeypatch):
    client, db, tenants = env

    def private_dns(host, port, *args, **kwargs):
        return [(2, 1, 6, "", ("10.0.0.5", port))]

    monkeypatch.setattr("patchpr.integrations.github.client.socket.getaddrinfo", private_dns)
    sent: list[Any] = []
    monkeypatch.setattr("httpx.Client.send", lambda self, *a, **k: sent.append(a) or pytest.fail("network used"))
    with pytest.raises(ValueError):
        fetch_hosted_spec("http://specs.example.com/openapi.json")
    with pytest.raises(ValueError):
        fetch_hosted_spec("https://169.254.169.254/latest/meta-data")
    with pytest.raises(Exception, match="(?i)disallowed|private|not allowed|internal|blocked"):
        fetch_hosted_spec(HOSTED_URL)  # public name resolving to a private address

    # Through the poller (default fetcher): recorded as a poll error, nothing fetched or queued.
    source, _ = _poll_setup(client, db, tenants["a"])
    counts = poll_due_hosted_sources(JobRepository(db))
    assert counts["errors"] == 1 and counts["jobs"] == 0
    assert _source_row(db, source["id"])["last_poll_error"]
    assert sent == []

    # A stored URL that is not https (e.g. written directly to the database) is refused, too.
    _exec(db, "UPDATE api_sources SET spec_url = 'http://specs.example.com/x', poll_requested_at = 'now'")
    counts = poll_due_hosted_sources(JobRepository(db))
    assert counts["errors"] == 1 and sent == []


def test_poller_allowed_spec_hosts_restricts_hosted_urls(env, monkeypatch):
    monkeypatch.setenv("PATCHPR_ALLOWED_SPEC_HOSTS", "raw.githubusercontent.com,api.github.com")
    monkeypatch.setattr(
        "patchpr.integrations.github.client.socket.getaddrinfo",
        lambda host, port, *a, **k: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    monkeypatch.setattr("httpx.Client.send", lambda *a, **k: pytest.fail("network used"))
    with pytest.raises(Exception, match="(?i)allow"):
        fetch_hosted_spec(HOSTED_URL)


def test_poller_refuses_specs_too_large_to_snapshot(env, monkeypatch):
    client, db, tenants = env
    source, _ = _poll_setup(client, db, tenants["a"])
    monkeypatch.setattr("patchpr.jobs.hosted_poller.MAX_SPEC_SNAPSHOT_BYTES", 64)
    counts = poll_due_hosted_sources(JobRepository(db), fetcher=FakeSpecServer())
    assert counts["errors"] == 1
    assert "larger than" in _source_row(db, source["id"])["last_poll_error"]


def test_baseline_snapshot_survives_job_deletion(env):
    client, db, tenants = env
    a = tenants["a"]
    _poll_setup(client, db, a)
    repo = JobRepository(db)
    server = FakeSpecServer()
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    poll_due_hosted_sources(repo, fetcher=server, now=t0)
    server.body = json.dumps(V2_BREAKING)
    poll_due_hosted_sources(repo, fetcher=server, now=t0 + timedelta(hours=2))
    new_sha = compute_spec_sha256(server.body)
    for job in _rows(db, "SELECT id FROM migration_jobs"):
        assert repo.delete_job(job["id"])
    assert repo.get_spec_snapshot_text(new_sha) == server.body  # next poll's baseline is kept
    assert repo.get_spec_snapshot_text(compute_spec_sha256(json.dumps(V1))) is None  # orphan purged


# --- snapshot:// replay in the worker ----------------------------------------------------------


def _snapshot_job(db: Database, old_text: str, new_text: str, *, record_shas: bool = True):
    repo = JobRepository(db)
    old_sha, new_sha = compute_spec_sha256(old_text), compute_spec_sha256(new_text)
    repo.save_spec_snapshot(old_text, sha256=old_sha)
    repo.save_spec_snapshot(new_text, sha256=new_sha)
    manager = JobManager(repo)
    job, _ = manager.enqueue_job(
        repo_slug=CLIENTS[0],
        old_spec_source=snapshot_source(old_sha),
        new_spec_source=snapshot_source(new_sha),
        old_spec_sha256=old_sha if record_shas else None,
        new_spec_sha256=new_sha if record_shas else None,
        delivery_id=f"snap-{record_shas}",
    )
    return repo, manager, job


def test_worker_replays_snapshot_sources_without_fetching(env, monkeypatch):
    _, db, _ = env
    old_text, new_text = json.dumps(V1), json.dumps(V2_BREAKING)
    monkeypatch.setattr(
        "patchpr.integrations.github.client.GitHubClient.fetch_spec",
        lambda *a, **k: pytest.fail("snapshot:// must never be fetched"),
    )
    for record_shas in (True, False):
        repo, manager, job = _snapshot_job(db, old_text, new_text, record_shas=record_shas)
        seen: dict[str, Any] = {}

        def runner(seen: dict[str, Any] = seen, **kwargs: Any) -> None:
            seen.update(kwargs)
            raise RuntimeError("stop after capturing the inputs")

        worker = MigrationWorker(queue=JobQueue(repo), manager=manager, runner=runner)
        with pytest.raises(RuntimeError, match="stop after"):
            worker._invoke_runner(job)
        assert seen["old_spec_content"] == old_text and seen["new_spec_content"] == new_text
        assert seen["expected_old_spec_sha256"] == compute_spec_sha256(old_text)
        assert seen["expected_new_spec_sha256"] == compute_spec_sha256(new_text)


def test_worker_fails_closed_on_missing_or_mismatched_snapshots(env):
    _, db, _ = env
    repo = JobRepository(db)
    manager = JobManager(repo)
    worker = MigrationWorker(queue=JobQueue(repo), manager=manager, runner=lambda **k: pytest.fail("ran"))
    missing, _ = manager.enqueue_job(
        repo_slug=CLIENTS[0], old_spec_source=snapshot_source("c" * 64), new_spec_source=snapshot_source("d" * 64),
        delivery_id="snap-missing",
    )
    with pytest.raises(SpecProvenanceMismatchError, match="missing"):
        worker._invoke_runner(missing)
    _, _, job = _snapshot_job(db, json.dumps(V1), json.dumps(V2_BREAKING))
    _exec(db, "UPDATE migration_jobs SET old_spec_sha256 = ? WHERE id = ?", ("e" * 64, job.id))
    with pytest.raises(SpecProvenanceMismatchError, match="does not match"):
        worker._invoke_runner(repo.get_job(job.id))
    bad, _ = manager.enqueue_job(
        repo_slug=CLIENTS[0], old_spec_source="snapshot://not-a-sha", new_spec_source=snapshot_source("d" * 64),
        delivery_id="snap-bad",
    )
    with pytest.raises(SpecProvenanceMismatchError, match="Invalid"):
        worker._invoke_runner(bad)


def test_deleting_a_tenant_removes_its_sources_targets_and_baseline_snapshots(env):
    client, db, tenants = env
    a, b = tenants["a"], tenants["b"]
    _poll_setup(client, db, a)
    _poll_setup(client, db, b, spec_url="https://specs.example.com/b.json")
    repo = JobRepository(db)
    server = FakeSpecServer()
    poll_due_hosted_sources(repo, fetcher=server)
    sha = compute_spec_sha256(server.body)
    assert repo.delete_tenant(a["id"])
    assert {r["tenant_id"] for r in _rows(db, "SELECT tenant_id FROM api_sources")} == {b["id"]}
    assert {r["tenant_id"] for r in _rows(db, "SELECT tenant_id FROM api_source_targets")} == {b["id"]}
    assert repo.get_spec_snapshot_text(sha) == server.body  # still tenant B's baseline
    assert repo.delete_tenant(b["id"])
    assert repo.get_spec_snapshot_text(sha) is None
    assert _rows(db, "SELECT id FROM api_sources") == []


@pytest.mark.parametrize("value", ['{"openapi": "3.0.0", "paths": {}}', "openapi: 3.0.0\npaths: {}\n", "/etc/passwd"])
def test_hosted_fetch_never_treats_a_stored_value_as_content_or_a_local_file(value):
    # fetch_spec would return raw JSON/YAML text as-is; the poller must only ever fetch HTTPS URLs.
    with pytest.raises(ValueError):
        fetch_hosted_spec(value)
