"""Phase 3 regression tests: verification correctness and job statuses (findings 1, 9, N2).

On 5c4c198:
- the Stripe demo ended VERIFIED with zero edits (8 breaking changes), because passing tests
  were taken as proof even when nothing was patched; a comment-only edit passed the same way;
- an unchanged spec stored the job as 'verified'; auth/spec-fetch/clone/sandbox failures
  were stored as 'needs_review'; and NO_IMPACT exited 0 from the CLI.
"""

import json
from pathlib import Path
import shutil

import pytest

from patchpr import cli
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CodeTarget,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    MigrationOutcome,
    MigrationResult,
    PatchEdit,
)
from patchpr.pipeline import run_pipeline
from patchpr.storage.database import Database
from patchpr.storage.migrations import run_migrations
from patchpr.storage.repositories import JobRepository
from patchpr.verifier import NO_EFFECTIVE_CHANGE_CHECK, _has_effective_code_change, verify_in_sandbox

STRIPE = Path(__file__).resolve().parent.parent / "examples" / "stripe_demo"


# --- finding 1: VERIFIED requires an effective code change ------------------------------------
def test_stripe_demo_with_zero_edits_is_not_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = tmp_path / "client_repo"
    shutil.copytree(STRIPE / "client_repo", repo, ignore=shutil.ignore_patterns("__pycache__"))
    original = {p.name: p.read_text(encoding="utf-8") for p in repo.glob("*.py")}
    monkeypatch.setattr("patchpr.pipeline.generate_patches", lambda *a, **kw: [])

    result = run_pipeline(
        STRIPE / "openapi_v1.json", STRIPE / "openapi_v2.json", repo, apply=True, sandbox_mode="local"
    )

    assert len(result.changes) > 0 and result.targets_found > 0
    assert result.edits_applied == []
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert result.verification_passed is False
    assert any(c.name == NO_EFFECTIVE_CHANGE_CHECK for c in result.checks)
    assert {p.name: p.read_text(encoding="utf-8") for p in repo.glob("*.py")} == original
    assert cli.migration_exit_code(result.outcome) == cli.EXIT_NEEDS_REVIEW


def _one_file_repo(tmp_path: Path, name: str, src: str, test_src: str) -> tuple[Path, CodeTarget, BreakingChange]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / name).write_text(src, encoding="utf-8")
    (repo / "test_mod.py").write_text(test_src, encoding="utf-8")
    change = BreakingChange(change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/x", summary="s")
    target = CodeTarget(file_path=name, language="python", symbol_name="f", start_line=1, end_line=2,
                        imports_header="", snippet=src, matched_changes=[change])
    return repo, target, change


PY_SRC = "def f():\n    return 1\n"
PY_TEST = "from mod import f\n\ndef test_f():\n    assert f() in (1, 2)\n"


@pytest.mark.parametrize(
    "edit",
    [
        PatchEdit(file_path="mod.py", search_block="    return 1", replace_block="    return 1  # migrated to v2"),
        PatchEdit(file_path="mod.py", search_block="def f():", replace_block="# v2 API\ndef f():"),
        PatchEdit(file_path="mod.py", search_block="    return 1", replace_block="    return   1"),
    ],
    ids=["trailing-comment", "comment-line", "whitespace"],
)
def test_cosmetic_only_edit_is_not_verified(tmp_path: Path, edit: PatchEdit):
    repo, target, change = _one_file_repo(tmp_path, "mod.py", PY_SRC, PY_TEST)
    result = verify_in_sandbox(repo_path=repo, edits=[edit], changes=[change], targets=[target],
                               max_retries=0, apply_to_repo=True, sandbox_mode="local")
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert (repo / "mod.py").read_text(encoding="utf-8") == PY_SRC


def test_real_code_edit_still_verified_and_applied(tmp_path: Path):
    repo, target, change = _one_file_repo(tmp_path, "mod.py", PY_SRC, PY_TEST)
    edit = PatchEdit(file_path="mod.py", search_block="    return 1", replace_block="    return 2")
    result = verify_in_sandbox(repo_path=repo, edits=[edit], changes=[change], targets=[target],
                               max_retries=0, apply_to_repo=True, sandbox_mode="local")
    assert result.outcome == MigrationOutcome.VERIFIED
    assert "return 2" in (repo / "mod.py").read_text(encoding="utf-8")


def test_effective_change_detection_by_language(tmp_path: Path):
    before, after = tmp_path / "a", tmp_path / "b"
    before.mkdir()
    after.mkdir()

    def check(name: str, old: str, new: str) -> bool:
        (before / name).write_text(old, encoding="utf-8")
        (after / name).write_text(new, encoding="utf-8")
        return _has_effective_code_change(before, after, [PatchEdit(file_path=name, search_block="x", replace_block="y")])

    # A URL inside a string contains '//' but is code, not a comment.
    assert check("c.ts", 'const u = "https://api/v1/charges";\n', 'const u = "https://api/v2/payments";\n')
    assert not check("c.ts", "const a = 1;\n", "// v2\nconst a = 1; /* note */\n")
    assert not check("c.js", "const a = 1;\n", "const a = 1; // v2\n")
    assert check("c.js", "const a = 1;\n", "const a = 2;\n")
    assert not check("m.py", "x = 1\n", "x = 1  # v2\n")
    assert check("m.py", "x = 'a#b'\n", "x = 'a#c'\n")


# --- statuses: runner -> worker -> job ---------------------------------------------------------
def _worker_with_result(tmp_path: Path, result: GitHubMigrationResult):
    db = Database(db_path=tmp_path / "jobs.db")
    repo = JobRepository(db)
    repo.init_schema()
    queue, manager = JobQueue(repo), JobManager(repo)
    job, _ = queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://e/v1", new_spec_source="https://e/v2")
    worker = MigrationWorker(queue=queue, manager=manager, runner=lambda **kw: result,
                             worker_id="w", sandbox_mode="local")
    return db, manager, job, worker


@pytest.mark.parametrize(
    "run_status, stage, expected",
    [
        (GitHubRunStatus.NO_CHANGES, None, JobStatus.NO_CHANGES),
        (GitHubRunStatus.NO_IMPACT, None, JobStatus.NO_IMPACT),
        (GitHubRunStatus.FAILED, "clone", JobStatus.FAILED),
        (GitHubRunStatus.NEEDS_REVIEW, "verification", JobStatus.NEEDS_REVIEW),
    ],
)
def test_worker_maps_run_status_to_distinct_job_status(tmp_path, run_status, stage, expected):
    result = GitHubMigrationResult(repo_slug="acme/r", base_branch="main", status=run_status,
                                   error_stage=stage, error_message="boom" if stage else None)
    db, manager, job, worker = _worker_with_result(tmp_path, result)
    try:
        done = worker.process_once()
        assert done is not None and done.status == expected
        if expected == JobStatus.FAILED:
            assert done.error_stage == "clone"
        if expected == JobStatus.NO_IMPACT:
            assert manager.requeue_job(job.id).status == JobStatus.QUEUED
    finally:
        db.close()


def test_runner_spec_fetch_failure_is_failed(monkeypatch: pytest.MonkeyPatch):
    def unreachable(self, source, allow_local_files=False):
        raise RuntimeError("connection reset")

    monkeypatch.setattr("patchpr.integrations.github.client.GitHubClient.fetch_spec", unreachable)
    res = run_github_pr_migration(old_spec_source="https://e/v1", new_spec_source="https://e/v2",
                                  repo_slug="acme/r", token="ghs_t", sandbox_mode="local")
    assert (res.status, res.error_stage) == (GitHubRunStatus.FAILED, "spec_fetch")


def test_runner_clone_failure_is_failed_and_no_impact_is_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    specs = {"v1": (STRIPE / "openapi_v1.json").read_text(), "v2": (STRIPE / "openapi_v2.json").read_text()}
    monkeypatch.setattr("patchpr.integrations.github.client.GitHubClient.fetch_spec",
                        lambda self, source, allow_local_files=False: specs[source.rsplit("/", 1)[-1]])

    def clone_fails(**kw):
        raise RuntimeError("git clone failed: repository not found")

    monkeypatch.setattr("patchpr.integrations.github.runner.clone_workspace", clone_fails)
    res = run_github_pr_migration(old_spec_source="https://e/v1", new_spec_source="https://e/v2",
                                  repo_slug="acme/r", token="ghs_t", sandbox_mode="local")
    assert (res.status, res.error_stage) == (GitHubRunStatus.FAILED, "clone")

    import tempfile

    def clone_empty_repo(**kw):
        tmp = tempfile.TemporaryDirectory(dir=tmp_path)
        (Path(tmp.name) / "repo").mkdir()
        (Path(tmp.name) / "repo" / "unrelated.py").write_text("x = 1\n")
        return tmp, "main", "abc123"

    monkeypatch.setattr("patchpr.integrations.github.runner.clone_workspace", clone_empty_repo)
    res = run_github_pr_migration(old_spec_source="https://e/v1", new_spec_source="https://e/v2",
                                  repo_slug="acme/r", token="ghs_t", sandbox_mode="local", dry_run=True)
    assert res.status == GitHubRunStatus.NO_IMPACT
    assert res.migration_result is not None and res.migration_result.outcome == MigrationOutcome.NO_IMPACT


# --- CLI exit codes ------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "outcome, code",
    [
        (MigrationOutcome.VERIFIED, 0),
        (MigrationOutcome.NO_CHANGES, 0),
        (MigrationOutcome.VERIFICATION_FAILED, 1),
        (MigrationOutcome.APPLY_FAILED, 1),
        (MigrationOutcome.NEEDS_REVIEW, 3),
        (MigrationOutcome.PATCH_GENERATED, 3),
        (MigrationOutcome.NO_IMPACT, 4),
    ],
)
def test_run_exit_codes(outcome, code):
    assert cli.migration_exit_code(outcome) == code


@pytest.mark.parametrize(
    "status, code",
    [
        (GitHubRunStatus.PR_CREATED, 0),
        (GitHubRunStatus.VERIFIED_DRY_RUN, 0),
        (GitHubRunStatus.NO_CHANGES, 0),
        (GitHubRunStatus.FAILED, 1),
        (GitHubRunStatus.VERIFIED_PUSH_FAILED, 1),
        (GitHubRunStatus.PUSHED_PR_FAILED, 1),
        (GitHubRunStatus.NEEDS_REVIEW, 3),
        (GitHubRunStatus.NO_IMPACT, 4),
    ],
)
def test_github_pr_exit_codes(status, code):
    assert cli.github_run_exit_code(status) == code


# --- migration 0007 backfill ------------------------------------------------------------------------
def test_migration_0007_reclassifies_historical_jobs(tmp_path: Path):
    db = Database(db_path=tmp_path / "legacy.db")
    try:
        repo = JobRepository(db)
        repo.init_schema()
        queue, manager = JobQueue(repo), JobManager(repo)

        def legacy_job(finish) -> str:
            job, _ = queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://e/v1",
                                       new_spec_source="https://e/v2", commit_sha=None)
            claimed = queue.claim_next_job("legacy-worker")
            assert claimed is not None and claimed.id == job.id
            finish(job.id, claimed.claim_token)
            return job.id

        kw = lambda tok: {"expected_claimed_by": "legacy-worker", "expected_claim_token": tok}  # noqa: E731
        # How 5c4c198 recorded each case:
        no_changes = legacy_job(lambda j, t: manager.mark_verified(j, details={"outcome": "no_changes"}, **kw(t)))
        verified = legacy_job(lambda j, t: manager.mark_verified(j, details={"outcome": "verified"}, **kw(t)))
        no_impact = legacy_job(lambda j, t: manager.mark_needs_review(
            j, reason="No call sites", stage="verification", details={"outcome": "no_impact"}, **kw(t)))
        auth = legacy_job(lambda j, t: manager.mark_needs_review(j, reason="bad creds", stage="auth", **kw(t)))
        review = legacy_job(lambda j, t: manager.mark_needs_review(
            j, reason="tests failed", stage="verification", details={"outcome": "verification_failed"}, **kw(t)))

        with db.transaction() as tx:
            tx.execute("DELETE FROM schema_migrations WHERE version = ?", ("0007_no_changes_no_impact_statuses",))
        assert run_migrations(db) == ["0007_no_changes_no_impact_statuses"]
        assert run_migrations(db) == []  # idempotent

        status = {j: manager.get_job(j).status for j in (no_changes, verified, no_impact, auth, review)}
        assert status == {
            no_changes: JobStatus.NO_CHANGES,
            verified: JobStatus.VERIFIED,
            no_impact: JobStatus.NO_IMPACT,
            auth: JobStatus.FAILED,
            review: JobStatus.NEEDS_REVIEW,
        }
        # Audit history is append-only and untouched.
        assert json.loads(json.dumps(manager.get_job_events(no_changes)[-1].details))["outcome"] == "no_changes"
    finally:
        db.close()


def test_pipeline_result_model_unchanged_for_no_changes():
    assert MigrationResult(outcome=MigrationOutcome.NO_CHANGES).verification_passed is False
