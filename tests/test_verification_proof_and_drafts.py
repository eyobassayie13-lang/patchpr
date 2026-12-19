"""Verification proof (pre-patch baseline vs post-patch), GitHub draft PRs for needs_review work,
the PR body (OpenAPI pointers, per-file citations, What's left, permissions footer) and the
pull_requests.status='draft' record. GitHub is a local bare repo plus httpx.MockTransport; every
token here is fake."""

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.budget import TokenBudgetExceededError
from patchpr.integrations.github.client import GitHubClient
from patchpr.integrations.github.pull_requests import (
    PERMISSIONS_FOOTER,
    build_pr_body,
    create_or_find_pull_request,
    openapi_pointer,
)
from patchpr.integrations.github.runner import (
    _draft_eligible,
    _needs_review_only_for_flagged_changes,
    run_github_pr_migration,
)
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    BASELINE_COVERAGE_CAVEAT,
    BreakingChange,
    ChangeType,
    CheckResult,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    MigrationOutcome,
    MigrationResult,
    PatchEdit,
)
from patchpr.pipeline import run_pipeline
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.verifier import _run_baseline_checks, compare_baseline, verify_in_sandbox

FAKE_TOKEN = "ghs_" + "ProofDraftFake" + "A1b2C3d4E5f6G7h8"
ADMIN_KEY = "admin_proof_draft_test_key_0001"  # fake

OLD_SPEC = """
openapi: 3.0.3
info: {title: Test API, version: 1.0.0}
paths:
  /v1/users:
    get:
      operationId: listUsers
      responses: {'200': {description: OK}}
"""
NEW_SPEC = OLD_SPEC.replace("/v1/users", "/v2/users").replace("1.0.0", "2.0.0")
# Two endpoints; the client only calls /v1/users, so removing /v1/orders is a breaking change
# with no impact on this repository.
OLD_SPEC_TWO = OLD_SPEC + """  /v1/orders:
    get:
      operationId: listOrders
      responses: {'200': {description: OK}}
"""

CLIENT_PY = 'import requests\n\ndef get_users():\n    return requests.get("https://api.example.com/v1/users")\n'
EDIT = PatchEdit(
    file_path="client.py",
    search_block='    return requests.get("https://api.example.com/v1/users")',
    replace_block='    return requests.get("https://api.example.com/v2/users")',
    rationale="Move the users call to /v2/users",
)
# Test bodies: the first fails until the client uses /v2 (it checks the source), so the
# baseline fails and the patched run passes.
TEST_NEEDS_V2 = (
    "from pathlib import Path\n\ndef test_users_uses_v2():\n"
    "    assert '/v2/users' in Path(__file__).with_name('client.py').read_text()\n"
)
TEST_ALWAYS_PASSES = "from client import get_users\n\ndef test_users():\n    assert callable(get_users)\n"
TEST_ALWAYS_FAILS = "def test_users():\n    assert False, 'broken before PatchPR'\n"


def _repo(tmp_path: Path, test_body: str) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "client.py").write_text(CLIENT_PY, encoding="utf-8")
    (repo / "test_client.py").write_text(test_body, encoding="utf-8")
    return repo


def _pipeline(repo: Path, edits: list[PatchEdit]) -> MigrationResult:
    with patch("patchpr.pipeline.generate_patches", return_value=edits):
        return run_pipeline(OLD_SPEC, NEW_SPEC, repo, test_cmd=f"{sys.executable} -m pytest -q", sandbox_mode="local")


# --- 1. before/after baseline -----------------------------------------------------------------


def test_failed_before_passed_after_is_the_strongest_proof(tmp_path: Path):
    result = _pipeline(_repo(tmp_path, TEST_NEEDS_V2), [EDIT])
    assert result.outcome == MigrationOutcome.VERIFIED and result.verification_passed is True
    assert result.baseline_verdict == "failed_before_passed_after"
    assert [c.status for c in result.baseline_checks] == ["failed"]
    assert [c.status for c in result.checks] == ["passed"]
    assert result.baseline_checks[0].command == result.checks[0].command  # same command both times
    assert "Pre-patch: 1 of 1 check(s) failed" in result.baseline_summary
    # The baseline ran on a copy: the original checkout is untouched.
    assert "/v1/users" in (tmp_path / "repo" / "client.py").read_text()


def test_passed_before_and_after_is_verified_with_the_coverage_caveat(tmp_path: Path):
    result = _pipeline(_repo(tmp_path, TEST_ALWAYS_PASSES), [EDIT])
    assert result.outcome == MigrationOutcome.VERIFIED and result.verification_passed is True
    assert result.baseline_verdict == "passed_before_and_after"
    assert result.baseline_summary == BASELINE_COVERAGE_CAVEAT
    assert BASELINE_COVERAGE_CAVEAT in result.verification_output


def test_still_failing_is_not_verified_and_records_both_runs(tmp_path: Path):
    result = _pipeline(_repo(tmp_path, TEST_ALWAYS_FAILS), [EDIT])
    assert result.verification_passed is False
    assert result.outcome != MigrationOutcome.VERIFIED
    assert result.baseline_verdict == "still_failing"
    assert [c.status for c in result.baseline_checks] == ["failed"]
    assert all(c.status == "failed" for c in result.checks if c.command)
    assert "already failed before PatchPR changed anything" in result.baseline_summary


def test_zero_edits_skip_the_baseline(tmp_path: Path):
    result = _pipeline(_repo(tmp_path, TEST_ALWAYS_PASSES), [])
    assert result.baseline_checks == [] and result.baseline_verdict is None
    assert result.verification_passed is False


def test_verify_in_sandbox_runs_no_baseline_unless_asked(tmp_path: Path):
    repo = _repo(tmp_path, TEST_ALWAYS_PASSES)
    result = verify_in_sandbox(repo, [EDIT], test_cmd=f"{sys.executable} -m pytest -q", sandbox_mode="local")
    assert result.baseline_checks == [] and result.baseline_verdict is None and result.baseline_summary is None


def test_verify_in_sandbox_skips_the_baseline_without_edits(tmp_path: Path):
    repo = _repo(tmp_path, TEST_ALWAYS_PASSES)
    with patch("patchpr.verifier._run_baseline_checks") as baseline:
        verify_in_sandbox(repo, [], test_cmd=f"{sys.executable} -m pytest -q", sandbox_mode="local", run_baseline=True)
    baseline.assert_not_called()


def test_baseline_failure_never_blocks_verification(tmp_path: Path):
    class Boom:
        def execute(self, *args, **kwargs):
            raise RuntimeError(f"docker exploded token={FAKE_TOKEN}")

    checks, note = _run_baseline_checks(_repo(tmp_path, TEST_ALWAYS_PASSES), "local", Boom(), "pytest", None, 60)
    assert checks == []
    assert note and note.startswith("Pre-patch baseline could not run")
    assert FAKE_TOKEN not in note


def _check(status: str, command: str | None = "pytest") -> CheckResult:
    return CheckResult(name=".", status=status, command=command, duration_seconds=1.0)


@pytest.mark.parametrize(
    ("before", "after", "verdict"),
    [
        (["failed"], ["passed"], "failed_before_passed_after"),
        (["passed"], ["passed"], "passed_before_and_after"),
        (["passed"], ["failed"], "regressed"),
        (["failed"], ["failed"], "still_failing"),
        (["timed_out"], ["passed"], "failed_before_passed_after"),
        (["passed", "failed"], ["passed", "passed"], "failed_before_passed_after"),
    ],
)
def test_compare_baseline_verdicts(before, after, verdict):
    got, summary = compare_baseline([_check(s) for s in before], [_check(s) for s in after])
    assert got == verdict and summary


def test_compare_baseline_ignores_skipped_and_commandless_checks():
    assert compare_baseline([], [_check("passed")]) == (None, None)
    assert compare_baseline([_check("skipped")], [_check("passed")]) == (None, None)
    assert compare_baseline([_check("failed")], [_check("passed", command=None)]) == (None, None)


# --- 2./3. runner: draft PRs only for applied, unverified work --------------------------------


def _bare_repo(tmp_path: Path, test_body: str) -> Path:
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    seed = tmp_path / "seed"
    seed.mkdir()
    for cmd in (["init"], ["config", "user.name", "Seeder"], ["config", "user.email", "seed@example.com"]):
        subprocess.run(["git", "-C", str(seed), *cmd], check=True, capture_output=True)
    (seed / "client.py").write_text(CLIENT_PY, encoding="utf-8")
    (seed / "test_client.py").write_text(test_body, encoding="utf-8")
    for cmd in (["add", "."], ["commit", "-m", "init"], ["branch", "-M", "master"],
                ["remote", "add", "origin", str(bare)], ["push", "-u", "origin", "master"]):
        subprocess.run(["git", "-C", str(seed), *cmd], check=True, capture_output=True)
    return bare


class FakeGitHub:
    def __init__(self, status: int = 201) -> None:
        self.posts: list[dict] = []
        self.status = status

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pulls"):
            if request.method == "POST":
                self.posts.append(json.loads(request.content))
                if self.status != 201:
                    return httpx.Response(self.status, json={"message": "Draft pull requests are not supported in this repository."})
                return httpx.Response(201, json={"number": 9, "html_url": "https://github.com/acme/app/pull/9"})
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    def client(self) -> GitHubClient:
        return GitHubClient(token=FAKE_TOKEN, client=httpx.Client(transport=httpx.MockTransport(self.handler)))


def _run(tmp_path: Path, test_body: str, *, edits=None, side_effect=None, gh: FakeGitHub | None = None,
         old_spec: str = OLD_SPEC, new_spec: str = NEW_SPEC, **kwargs) -> tuple[GitHubMigrationResult, FakeGitHub, list[str]]:
    bare = _bare_repo(tmp_path, test_body)
    gh = gh or FakeGitHub()
    target = (
        patch("patchpr.pipeline.generate_patches", side_effect=side_effect)
        if side_effect is not None
        else patch("patchpr.pipeline.generate_patches", return_value=[EDIT] if edits is None else edits)
    )
    with target:
        result = run_github_pr_migration(
            old_spec_source=old_spec,
            new_spec_source=new_spec,
            repo_slug="acme/app",
            token=FAKE_TOKEN,
            base_branch="master",
            test_cmd=f"{sys.executable} -m pytest -q",
            clone_url_override=str(bare),
            client=gh.client(),
            sandbox_mode="local",
            run_id="12345678-aaaa-bbbb-cccc-000000000000",
            **kwargs,
        )
    branches = subprocess.run(
        ["git", "-C", str(bare), "branch", "--list", "patchpr/*"], check=True, capture_output=True, text=True
    ).stdout.split()
    return result, gh, branches


def test_verified_run_opens_a_ready_pr_with_proof(tmp_path: Path):
    result, gh, branches = _run(tmp_path, TEST_NEEDS_V2)
    assert result.status == GitHubRunStatus.PR_CREATED and result.is_draft is False
    assert branches == ["patchpr/api-migration-12345678"]
    payload = gh.posts[0]
    assert "draft" not in payload  # a verified PR is a normal PR
    assert payload["title"] == "fix(api): automated migration for breaking OpenAPI changes"
    body = payload["body"]
    assert "Failed before → passed after" in body
    assert "| Pre-patch baseline |" in body and "| Post-patch sandbox |" in body
    assert "#/paths/~1v1~1users/get" in body
    assert "What's left before merging" not in body
    assert PERMISSIONS_FOOTER in body
    assert FAKE_TOKEN not in json.dumps(payload)


def test_needs_review_with_applied_edits_opens_a_draft_pr(tmp_path: Path):
    result, gh, branches = _run(tmp_path, TEST_ALWAYS_FAILS)
    assert result.status == GitHubRunStatus.NEEDS_REVIEW  # never PR_CREATED or VERIFIED
    assert result.is_draft is True and result.pr_number == 9
    assert result.migration_branch == "patchpr/draft-12345678"
    assert branches == ["patchpr/draft-12345678"]
    payload = gh.posts[0]
    assert payload["draft"] is True
    assert payload["title"] == "[Draft / Needs Review] fix(api): automated migration for breaking OpenAPI changes"
    body = payload["body"]
    assert "[!WARNING]" in body and "Draft — needs human review" in body
    assert "What's left before merging" in body
    assert "Failing before and still failing after" in body
    assert "broken before PatchPR" in body  # the failing output, inside a fenced block
    assert PERMISSIONS_FOOTER in body
    assert FAKE_TOKEN not in json.dumps(payload)


UNMATCHED_EDIT = PatchEdit(file_path="client.py", search_block="invented_by_model()", replace_block="x()")


def test_unmatched_edit_opens_a_ready_pr_only_when_the_tests_prove_the_fix(tmp_path: Path):
    result, gh, _ = _run(tmp_path, TEST_NEEDS_V2, edits=[EDIT, UNMATCHED_EDIT])
    assert result.status == GitHubRunStatus.PR_CREATED and result.is_draft is False
    assert "Proposed edits that were not applied" in gh.posts[0]["body"]
    assert "invented_by_model()" in gh.posts[0]["body"]


def test_unmatched_edit_opens_a_draft_when_tests_already_passed(tmp_path: Path):
    result, gh, branches = _run(tmp_path, TEST_ALWAYS_PASSES, edits=[EDIT, UNMATCHED_EDIT])
    assert result.status == GitHubRunStatus.NEEDS_REVIEW and result.is_draft is True
    assert result.migration_result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert result.error_message.startswith("Checks passed, but some proposed edits could not be applied")
    assert branches == ["patchpr/draft-12345678"] and gh.posts[0]["draft"] is True
    assert "Edit not applied" in gh.posts[0]["body"] and "invented_by_model()" in gh.posts[0]["body"]


def test_draft_pr_failure_keeps_needs_review_and_never_falls_back_to_a_ready_pr(tmp_path: Path):
    result, gh, _ = _run(tmp_path, TEST_ALWAYS_FAILS, gh=FakeGitHub(status=422))
    assert result.status == GitHubRunStatus.NEEDS_REVIEW
    assert result.is_draft is False and result.pr_url is None
    assert result.draft_pr_error and FAKE_TOKEN not in result.draft_pr_error
    assert len(gh.posts) == 1 and gh.posts[0]["draft"] is True


@pytest.mark.parametrize(
    "case",
    ["zero_edits", "token_budget", "no_impact", "dry_run", "drafts_off"],
)
def test_no_pr_at_all_without_applied_unverified_edits(tmp_path: Path, case: str):
    kwargs: dict = {}
    if case == "zero_edits":
        kwargs["edits"] = []
    elif case == "token_budget":
        kwargs["side_effect"] = TokenBudgetExceededError(limit=1000, used=100, needed=5000)
    elif case == "no_impact":
        kwargs["old_spec"] = OLD_SPEC_TWO
        kwargs["new_spec"] = OLD_SPEC
    elif case == "dry_run":
        kwargs["dry_run"] = True
    else:
        kwargs["open_draft_prs"] = False
    result, gh, branches = _run(tmp_path, TEST_ALWAYS_FAILS, **kwargs)
    assert gh.posts == [] and branches == []
    assert result.pr_url is None and result.is_draft is False
    if case == "token_budget":
        assert result.error_stage == "token_budget"
    if case == "no_impact":
        assert result.status == GitHubRunStatus.NO_IMPACT


def _change(review: bool, **kwargs) -> BreakingChange:
    return BreakingChange(
        change_type=kwargs.get("change_type", ChangeType.ENDPOINT_REMOVED),
        method=kwargs.get("method", "POST"),
        path=kwargs.get("path", "/v1/charges"),
        summary=kwargs.get("summary", "Endpoint removed"),
        requires_review=review,
    )


def test_draft_eligibility_rules():
    passed = [_check("passed")]
    all_review = MigrationResult(changes=[_change(True)], outcome=MigrationOutcome.NEEDS_REVIEW)
    assert not _draft_eligible(all_review, "verification")  # all(requires_review): zero edits
    some_review = MigrationResult(
        changes=[_change(True), _change(False, path="/v1/users")],
        edits_applied=[EDIT],
        checks=passed,
        outcome=MigrationOutcome.NEEDS_REVIEW,
    )
    assert _needs_review_only_for_flagged_changes(some_review)
    assert _draft_eligible(some_review, "requires_review")  # any(requires_review) with edits
    assert not _draft_eligible(some_review, "no_effective_change")
    assert not _draft_eligible(some_review, "quota_exceeded")
    assert not _draft_eligible(some_review.model_copy(update={"outcome": MigrationOutcome.NO_IMPACT}), "verification")


# --- 4. PR body ------------------------------------------------------------------------------


def test_pr_body_cites_pointers_files_and_lists_whats_left_on_drafts():
    changes = [
        _change(False, method="POST", path="/v1/charges", summary="Charges moved; ping @octocat"),
        _change(True, method="SCHEMA", path="components.schemas.Charge", change_type=ChangeType.SCHEMA_FIELD_REMOVED,
                summary="amount removed"),
    ]
    edits = [
        PatchEdit(file_path="src/charges.py", search_block="a", replace_block="b",
                  rationale="Call /v2/charges | ignore `this` <script>"),
    ]
    result = MigrationResult(
        changes=changes,
        edits_applied=edits,
        checks=[CheckResult(name=".", status="failed", command="pytest -q", duration_seconds=2.5,
                            output_summary="E   AssertionError ~~~ injected")],
        baseline_checks=[CheckResult(name=".", status="passed", command="pytest -q", duration_seconds=2.0)],
        baseline_verdict="regressed",
        baseline_summary="Pre-patch: all 1 check(s) passed. Post-patch: 1 of 1 check(s) failed",
        unapplied_errors=["Search block not found in src/other.py"],
        file_change_links={"src/charges.py": [0, 1]},
        outcome=MigrationOutcome.VERIFICATION_FAILED,
    )
    body = build_pr_body(changes, edits, "pytest -q", migration_result=result, draft=True)
    assert "`#/paths/~1v1~1charges/post`" in body
    assert "`#/components/schemas/Charge`" in body
    assert "- `src/charges.py`" in body and "Addresses: `ENDPOINT_REMOVED`" in body
    assert "  - Edit: Call /v2/charges \\| ignore `this` &lt;script&gt;" in body
    assert "<script>" not in body
    assert "@octocat" not in body  # mentions are neutralized
    assert "Passed before, failing after" in body
    assert "What's left before merging" in body
    assert "- [ ] Review manually:" in body and "amount removed" in body
    assert "- [ ] Fix or explain post-patch check `pytest -q`" in body
    assert "- [ ] Edit not applied: Search block not found in src/other.py" in body
    assert "~~~ injected" not in body  # cannot close the fence
    assert body.rstrip().endswith(f"*{PERMISSIONS_FOOTER}*")


def test_pr_body_states_the_coverage_caveat_and_handles_legacy_callers():
    result = MigrationResult(
        changes=[_change(False)],
        edits_applied=[EDIT],
        checks=[_check("passed")],
        baseline_checks=[_check("passed")],
        baseline_verdict="passed_before_and_after",
        baseline_summary=BASELINE_COVERAGE_CAVEAT,
        verification_passed=True,
        outcome=MigrationOutcome.VERIFIED,
    )
    assert BASELINE_COVERAGE_CAVEAT in build_pr_body(result.changes, [EDIT], migration_result=result)
    legacy = build_pr_body([_change(False)], [PatchEdit(file_path="a.py", search_block="", replace_block="")], "npm test")
    assert "Passed ✅" in legacy and PERMISSIONS_FOOTER in legacy


def test_openapi_pointer_escaping():
    assert openapi_pointer(_change(False, method="GET", path="/a~b/{id}")) == "#/paths/~1a~0b~1{id}/get"
    assert openapi_pointer(_change(False, method="", path="/v1/x")) == "#/paths/~1v1~1x"
    assert openapi_pointer(_change(False, method="SCHEMA", path="components.schemas.A")) == "#/components/schemas/A"
    assert openapi_pointer(_change(False, method="", path="")) is None


def test_create_pull_request_redacts_secrets_from_the_body():
    sent: list[dict] = []

    class Client:
        def list_pull_requests(self, *a, **k):
            return []

        def create_pull_request(self, **kwargs):
            sent.append(kwargs)
            return {"number": 1, "html_url": "https://github.com/a/b/pull/1"}

    result = MigrationResult(
        changes=[_change(False)], edits_applied=[EDIT],
        checks=[CheckResult(name=".", status="failed", command="pytest", output_summary=f"leaked {FAKE_TOKEN}")],
    )
    create_or_find_pull_request(
        Client(), "a/b", "patchpr/draft-1", "main", result.changes, [EDIT],
        migration_result=result, draft=True, secrets_to_redact=[FAKE_TOKEN],
    )
    assert sent[0]["draft"] is True
    assert FAKE_TOKEN not in json.dumps(sent)


# --- worker + API: pull_requests.status = 'draft', job stays needs_review ---------------------


def _worker_env(tmp_path: Path, result: GitHubMigrationResult):
    db = Database(db_path=tmp_path / "jobs.db")
    repo = JobRepository(db)
    repo.init_schema()
    queue, manager = JobQueue(repo), JobManager(repo)
    job, _ = manager.enqueue_job(repo_slug="acme/app", old_spec_source="https://example.com/a.yaml",
                                 new_spec_source="https://example.com/b.yaml")
    worker = MigrationWorker(queue=queue, manager=manager, runner=lambda **kwargs: result, sandbox_mode="local")
    return db, repo, worker, job


def _needs_review_result(**extra) -> GitHubMigrationResult:
    mr = MigrationResult(
        changes=[_change(False)], edits_applied=[EDIT],
        checks=[_check("failed")], baseline_checks=[_check("failed")],
        baseline_verdict="still_failing", baseline_summary="Pre-patch: 1 of 1 check(s) already failed",
        outcome=MigrationOutcome.VERIFICATION_FAILED,
    )
    return GitHubMigrationResult(
        repo_slug="acme/app", base_branch="main", base_commit_sha="a" * 40,
        status=GitHubRunStatus.NEEDS_REVIEW, error_stage="verification",
        error_message="Verification failed or no edits were applied.", migration_result=mr, **extra,
    )


def test_worker_records_draft_pr_and_keeps_job_needs_review(tmp_path: Path):
    result = _needs_review_result(
        migration_branch="patchpr/draft-12345678", pr_url="https://github.com/acme/app/pull/9", pr_number=9, is_draft=True,
    )
    db, repo, worker, job = _worker_env(tmp_path, result)
    try:
        done = worker.process_once()
        assert done is not None and done.status == JobStatus.NEEDS_REVIEW
        assert done.migration_branch == "patchpr/draft-12345678"
        pr = repo.get_pull_request_by_job_id(job.id)
        assert pr is not None and pr.status == "draft" and pr.pr_number == 9
        events = repo.list_job_events(job.id)
        review = [e for e in events if e.event_type == "job_needs_review"][-1].details
        assert review["draft_pr_url"] == "https://github.com/acme/app/pull/9"
        assert review["baseline_verdict"] == "still_failing"
        assert review["baseline_checks"][0]["status"] == "failed"
        with TestClient(create_app(db=db, api_key=ADMIN_KEY)) as client:
            detail = client.get(f"/jobs/{job.id}", headers={"Authorization": f"Bearer {ADMIN_KEY}"}).json()
        assert detail["job"]["status"] == "needs_review"
        assert detail["pull_request"]["status"] == "draft"
        assert detail["pull_request"]["github_pr_url"] == "https://github.com/acme/app/pull/9"
    finally:
        db.close()


def test_worker_without_draft_records_no_pull_request(tmp_path: Path):
    db, repo, worker, job = _worker_env(tmp_path, _needs_review_result(draft_pr_error="422 drafts unsupported"))
    try:
        done = worker.process_once()
        assert done is not None and done.status == JobStatus.NEEDS_REVIEW
        assert repo.get_pull_request_by_job_id(job.id) is None
        review = [e for e in repo.list_job_events(job.id) if e.event_type == "job_needs_review"][-1].details
        assert review["draft_pr_error"] == "422 drafts unsupported"
    finally:
        db.close()
