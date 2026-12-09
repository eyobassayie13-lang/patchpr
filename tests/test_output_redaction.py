"""Secrets printed by tests must not reach job records, the job API, CLI logs or Action logs.

On f548db7 the storage sanitizer (sanitize_text) and error-message redaction (redact_secret)
only knew token formats and runtime values: a DB_PASS assignment, dbPass, connection-string
passwords, sk_live_ and AKIA keys printed by a failing test were stored and returned verbatim,
and the CLI/Action printed them in full. Output was also truncated before redaction, so a
secret cut at the truncation boundary left a fragment no pattern recognised.
"""

import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from patchpr import cli
from patchpr.api.app import create_app
from patchpr.integrations.github import action_entrypoint
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    CheckResult,
    GitHubMigrationResult,
    GitHubRunStatus,
    MigrationOutcome,
    MigrationResult,
    PatchEdit,
)
from patchpr.sandbox.executor import _format_output
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository, sanitize_details, sanitize_text
from patchpr.verifier import _summarize_check_output

FAKE_DB_PASS = "FakeDbPass-" + "7171x"
FAKE_TS_PASS = "FakeTsPass-" + "7272x"
FAKE_URL_PASS = "FakeUrlPass-" + "7373x"
FAKE_STRIPE = "sk_" + "live_" + "FAKE7474fake7474FAKE7474"
FAKE_AKIA = "AKIA" + "FAKEFAKEFAKE7575"
FAKE_NET_PASS = "FakeNetPass-" + "7676x"
FAKE_ALL = (FAKE_DB_PASS, FAKE_TS_PASS, FAKE_URL_PASS, FAKE_STRIPE, FAKE_AKIA, FAKE_NET_PASS)

LEAKY_OUTPUT = (
    "FAILED test_billing.py::test_connect - AssertionError\n"
    f'    DB_PASS = "{FAKE_DB_PASS}"\n'
    f'    export const config = {{ dbPass: "{FAKE_TS_PASS}" }};\n'
    f"E   sqlalchemy.exc.OperationalError: postgresql://app:{FAKE_URL_PASS}@db.internal:5432/app\n"
    f"E   stripe.error.AuthenticationError: Invalid API Key provided: {FAKE_STRIPE}\n"
    f"E   botocore: InvalidClientTokenId for access key {FAKE_AKIA}\n"
    f'E   Server=db;Database=app;User Id=sa;Password={FAKE_NET_PASS};\n'
    "E   assert 41 == 42\n"
    "1 failed, 3 passed in 0.12s\n"
)


def _assert_clean(text: str) -> None:
    leaked = [s for s in FAKE_ALL if s in text]
    assert not leaked, f"fake credentials leaked: {leaked}"


# ------------------------------------------------------------------ sanitizers


def test_sanitize_text_redacts_content_and_keeps_diagnostics():
    cleaned = sanitize_text(LEAKY_OUTPUT)
    _assert_clean(cleaned)
    for kept in ("FAILED test_billing.py::test_connect", "assert 41 == 42", "1 failed, 3 passed",
                 "postgresql://app:", "@db.internal:5432/app", "Invalid API Key provided"):
        assert kept in cleaned


def test_sanitize_is_idempotent_and_leaves_ordinary_text_alone():
    once = sanitize_text(LEAKY_OUTPUT)
    assert sanitize_text(once) == once
    ordinary = "Ran 12 tests in 0.4s\nOK\nhttps://api.example.com/v1/charges returned 200\ntoken: str"
    assert sanitize_text(ordinary) == ordinary
    assert sanitize_details({"checks": [{"output_summary": once}]}) == {"checks": [{"output_summary": once}]}


def test_redaction_happens_before_truncation():
    """A secret straddling the cut point must not survive as a fragment."""
    head = "x" * 1000 + " key=" + FAKE_AKIA + " " + "y" * 1000
    summary = _summarize_check_output(head, max_chars=1000)
    assert "AKIA" not in summary and "FAKE7575" not in summary
    assert "truncated" in summary
    assert len(summary) <= 1000 + 20

    raw = "a" * 600 + f"Password={FAKE_NET_PASS};" + "b" * 600
    rendered = _format_output(raw, max_bytes=630)
    assert "FakeNetPass" not in rendered and "7676x" not in rendered


# --------------------------------------------- persistence and GET /jobs/{id}


def _worker_job(tmp_path: Path, result: GitHubMigrationResult):
    db = Database(db_path=tmp_path / "jobs.db")
    repo = JobRepository(db)
    repo.init_schema()
    queue, manager = JobQueue(repo), JobManager(repo)
    job, _ = queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://e/v1", new_spec_source="https://e/v2")
    worker = MigrationWorker(queue=queue, manager=manager, runner=lambda **kw: result,
                             worker_id="w", sandbox_mode="local")
    worker.process_once()
    return db, job


def test_job_records_are_redacted_before_persistence_and_in_api(tmp_path: Path):
    """The runner result is NOT pre-redacted here: storage itself must sanitize before writing."""
    migration = MigrationResult(
        outcome=MigrationOutcome.VERIFICATION_FAILED,
        verification_output=LEAKY_OUTPUT,
        checks=[CheckResult(name="pytest", status="failed", command="pytest", output_summary=LEAKY_OUTPUT)],
    )
    result = GitHubMigrationResult(
        repo_slug="acme/r", base_branch="main", status=GitHubRunStatus.FAILED,
        error_stage="verification", error_message=f"Verification failed:\n{LEAKY_OUTPUT}",
        migration_result=migration,
    )
    db, job = _worker_job(tmp_path, result)

    # Raw rows, read with sqlite3 directly: nothing secret was ever written.
    conn = sqlite3.connect(tmp_path / "jobs.db")
    try:
        rows = [json.dumps(r) for r in conn.execute("SELECT * FROM migration_jobs").fetchall()]
        rows += [json.dumps(r) for r in conn.execute("SELECT * FROM job_events").fetchall()]
    finally:
        conn.close()
    stored = "\n".join(rows)
    assert "assert 41 == 42" in stored  # diagnostics persisted
    _assert_clean(stored)

    app = create_app(db=db, webhook_secret="whsec-test", api_key="api-key-test")
    with TestClient(app) as client:
        resp = client.get(f"/jobs/{job.id}", headers={"Authorization": "Bearer api-key-test"})
    assert resp.status_code == 200
    assert "assert 41 == 42" in resp.text
    _assert_clean(resp.text)


# ----------------------------------------------------------- CLI and Action logs

SPEC_OLD = {"openapi": "3.0.3", "info": {"title": "U", "version": "1"}, "paths": {"/users": {"post": {
    "requestBody": {"required": True, "content": {"application/json": {"schema": {
        "type": "object", "properties": {"fullName": {"type": "string"}}, "required": ["fullName"]}}}},
    "responses": {"200": {"description": "ok"}}}}}}
SPEC_NEW = json.loads(json.dumps(SPEC_OLD))
_s = SPEC_NEW["paths"]["/users"]["post"]["requestBody"]["content"]["application/json"]["schema"]
_s["properties"]["orgId"] = {"type": "string"}
_s["required"] = ["fullName", "orgId"]

EDIT = PatchEdit(file_path="client.py", search_block='json={"fullName": name})',
                 replace_block='json={"fullName": name, "orgId": "default"})')


def _leaky_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "old.json").write_text(json.dumps(SPEC_OLD), encoding="utf-8")
    (repo / "new.json").write_text(json.dumps(SPEC_NEW), encoding="utf-8")
    (repo / "settings_local.py").write_text(f'DB_PASS = "{FAKE_DB_PASS}"\n', encoding="utf-8")
    (repo / "client.py").write_text(
        "import httpx\n\ndef create_user(name: str):\n"
        '    return httpx.post("https://api.example.com/users", json={"fullName": name})\n',
        encoding="utf-8",
    )
    # Fails, printing secrets both with and without a recognisable name next to them.
    (repo / "test_client.py").write_text(
        "from settings_local import DB_PASS\n\n"
        "def test_fails():\n"
        f"    print({LEAKY_OUTPUT!r})\n"
        "    assert DB_PASS == 'expected'\n",
        encoding="utf-8",
    )
    return repo


def test_cli_run_failure_output_is_redacted(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    repo = _leaky_repo(tmp_path)
    with patch("patchpr.pipeline.generate_patches", return_value=[EDIT]), \
         patch("patchpr.verifier.generate_patches", return_value=[EDIT]):
        code = cli.main(["run", "--old", str(repo / "old.json"), "--new", str(repo / "new.json"),
                         "--repo", str(repo), "--sandbox", "local"])
    out = capsys.readouterr()
    assert code == cli.EXIT_FAILED
    assert "Verification Failure Output" in out.out and "test_fails" in out.out
    _assert_clean(out.out + out.err)


def test_action_logs_summary_and_outputs_are_redacted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]):
    repo = _leaky_repo(tmp_path)
    for key in list(os.environ):
        if key.startswith(("INPUT_", "GITHUB_")):
            monkeypatch.delenv(key)
    env = {
        "INPUT_OLD_SPEC": str(repo / "old.json"), "INPUT_NEW_SPEC": str(repo / "new.json"),
        "INPUT_WORKING_DIRECTORY": str(repo), "INPUT_OPEN_PR": "false",
        "GITHUB_OUTPUT": str(tmp_path / "out.txt"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    with patch("patchpr.pipeline.generate_patches", return_value=[EDIT]), \
         patch("patchpr.verifier.generate_patches", return_value=[EDIT]):
        code = action_entrypoint.main()

    out = capsys.readouterr()
    assert code == 1
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "VERIFICATION_FAILED" in summary
    _assert_clean(out.out + out.err + summary + (tmp_path / "out.txt").read_text(encoding="utf-8"))


def test_error_messages_are_redacted(capsys: pytest.CaptureFixture[str]):
    from patchpr.integrations.github.client import redact_secret

    message = redact_secret(f"push failed: remote said {LEAKY_OUTPUT}")
    _assert_clean(message)
    assert "push failed" in message
