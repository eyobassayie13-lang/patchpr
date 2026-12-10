"""F-3: credentials in a job's test_cmd must never be stored, returned, logged or published.

Staging finding F-3 (docs/staging-readiness.md): the API redacted test_cmd in responses only;
the raw value was stored in migration_jobs (and so in every backup) and is later written into the
pull request description.

test_cmd must be persisted (the worker runs it later), but it never needs a credential: the
sandbox runs it with no network and no secrets. So a command containing a credential is refused
when the job is created, and rows stored before the fix are redacted by a migration.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import GitHubMigrationResult, GitHubRunStatus
from patchpr.redaction import command_contains_secret, redact_command_secrets
from patchpr.storage import migrations
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

ADMIN = "admin_f3_" + "0" * 16
GH = "ghp_" + "F3Fake" + "A1b2C3d4E5f6G7h8I9j0K1l2"
OPAQUE = "opaq" + "ue9988zz7766"

SECRET_COMMANDS = [
    f"pytest --token {GH}",
    f"pytest --api-key {OPAQUE}",
    f"pytest --api-key={OPAQUE}",
    f"pytest --password {OPAQUE}",
    f"pytest -q --client-secret={OPAQUE} tests/",
    f"npm test -- --auth-token {OPAQUE}",
    f'pytest --header "Authorization: Bearer {OPAQUE}"',
    "pytest --db postgresql://user:" + OPAQUE + "@db.internal/app",
]
LEGIT_COMMANDS = [
    "pytest -q",
    "python -m pytest tests/ -k password_reset",
    "pytest tests/test_token.py --maxfail=1",
    "npm test -- --grep token",
    "pytest --token-file tests/fixtures/token.txt",
    "pytest --api-key $API_KEY",
    "mypy src/",
    "npm run test:unit",
]


@pytest.mark.parametrize("cmd", SECRET_COMMANDS)
def test_detector_flags_credentials(cmd):
    assert command_contains_secret(cmd), cmd
    assert OPAQUE not in redact_command_secrets(cmd) and GH not in redact_command_secrets(cmd)


@pytest.mark.parametrize("cmd", LEGIT_COMMANDS)
def test_detector_leaves_legitimate_commands_alone(cmd):
    assert not command_contains_secret(cmd), cmd
    assert redact_command_secrets(cmd) == cmd


@pytest.fixture()
def api(tmp_path: Path):
    db = Database(db_path=tmp_path / "f3.db")
    app = create_app(db=db, webhook_secret="w" * 20, api_key=ADMIN)
    with TestClient(app) as client:
        yield db, client
    db.close()


def _post_job(client, test_cmd):
    return client.post("/jobs", headers={"Authorization": f"Bearer {ADMIN}"}, json={
        "repo_slug": "acme/client", "old_spec_source": "https://spec.invalid/1.yaml",
        "new_spec_source": "https://spec.invalid/2.yaml", "test_cmd": test_cmd})


def _all_job_text(db: Database) -> str:
    with db.transaction() as tx:
        rows = tx.fetchall("SELECT * FROM migration_jobs")
        events = tx.fetchall("SELECT * FROM job_events")
        deliveries = tx.fetchall("SELECT * FROM webhook_deliveries")
    return repr(rows) + repr(events) + repr(deliveries)


@pytest.mark.parametrize("cmd", SECRET_COMMANDS)
def test_api_refuses_command_with_credential_and_stores_nothing(api, cmd):
    db, client = api
    resp = _post_job(client, cmd)
    assert resp.status_code == 422
    body = resp.text
    assert OPAQUE not in body and GH not in body, "the error must not echo the credential"
    assert "credential" in body
    text = _all_job_text(db)
    assert OPAQUE not in text and GH not in text and "acme/client" not in text


@pytest.mark.parametrize("cmd", LEGIT_COMMANDS)
def test_api_accepts_and_stores_legitimate_command_unchanged(api, cmd):
    db, client = api
    resp = _post_job(client, cmd)
    assert resp.status_code == 202, resp.text
    assert resp.json()["test_cmd"] == cmd
    with db.transaction() as tx:
        assert tx.fetchone("SELECT test_cmd FROM migration_jobs")["test_cmd"] == cmd


def test_storage_layer_refuses_credential_for_any_caller(tmp_path: Path):
    db = Database(db_path=tmp_path / "f3s.db")
    repo = JobRepository(db)
    repo.init_schema()
    try:
        with pytest.raises(ValueError) as exc:
            JobQueue(repo).enqueue_job(repo_slug="acme/c", old_spec_source="https://s/1", new_spec_source="https://s/2",
                                       test_cmd=f"pytest --api-key {OPAQUE}")
        assert OPAQUE not in str(exc.value)
        assert OPAQUE not in _all_job_text(db)
    finally:
        db.close()


def test_legitimate_command_still_reaches_the_runner(tmp_path: Path):
    db = Database(db_path=tmp_path / "f3w.db")
    repo = JobRepository(db)
    repo.init_schema()
    seen: dict = {}
    try:
        JobQueue(repo).enqueue_job(repo_slug="acme/c", old_spec_source="https://s/1", new_spec_source="https://s/2",
                                   test_cmd="pytest tests/test_token.py --maxfail=1")

        def runner(**kwargs):
            seen["test_cmd"] = kwargs.get("test_cmd")
            return GitHubMigrationResult(repo_slug="acme/c", base_branch="main", status=GitHubRunStatus.NO_CHANGES)

        MigrationWorker(queue=JobQueue(repo), manager=JobManager(repo), runner=runner, worker_id="w",
                        sandbox_mode="docker").process_once()
        assert seen["test_cmd"] == "pytest tests/test_token.py --maxfail=1"
    finally:
        db.close()


def test_migration_redacts_credentials_stored_before_the_fix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = Database(db_path=tmp_path / "f3m.db")
    try:
        full = migrations.MIGRATIONS
        index = next(i for i, m in enumerate(full) if m.version.startswith("0010"))
        monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
        migrations.run_migrations(db)  # schema as deployed before the fix
        with db.transaction() as tx:
            for job_id, cmd in (("legacy-1", f"pytest --token {GH}"), ("legacy-2", f"pytest --api-key {OPAQUE}"),
                                ("legacy-3", "pytest -q"), ("legacy-4", None)):
                tx.execute(
                    "INSERT INTO migration_jobs (id, repo_slug, old_spec_source, new_spec_source, status, test_cmd,"
                    " created_at, updated_at) VALUES (?, 'acme/c', 'https://s/1', 'https://s/2', 'queued', ?, ?, ?)",
                    (job_id, cmd, "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"))
        monkeypatch.setattr(migrations, "MIGRATIONS", full)
        applied = migrations.run_migrations(db)
        assert any(v.startswith("0010") for v in applied)
        with db.transaction() as tx:
            rows = {r["id"]: r["test_cmd"] for r in tx.fetchall("SELECT id, test_cmd FROM migration_jobs")}
        assert rows["legacy-1"] == "pytest --token [REDACTED]"
        assert rows["legacy-2"] == "pytest --api-key [REDACTED]"
        assert rows["legacy-3"] == "pytest -q" and rows["legacy-4"] is None
        # Redacted rows remain loadable (the job model re-validates test_cmd on load).
        assert {j.id for j in JobManager(db).list_jobs()} >= {"legacy-1", "legacy-2"}
    finally:
        db.close()
