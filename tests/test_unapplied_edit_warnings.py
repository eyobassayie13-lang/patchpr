"""Unmatched search blocks are warnings only once failing checks turned green; otherwise never VERIFIED."""

from pathlib import Path

import pytest

from patchpr import pipeline
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CodeTarget,
    MigrationOutcome,
    MigrationResult,
    PatchBatch,
    PatchEdit,
)
from patchpr.verifier import verify_in_sandbox

SRC = 'URL = "/v1/users"\nOTHER = "x"\nDUP = "x"\n'
CHANGE = BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method="GET", path="/v1/users", summary="moved")
GOOD = PatchEdit(file_path="client.py", search_block='"/v1/users"', replace_block='"/v2/users"')
BROKEN = PatchEdit(file_path="client.py", search_block='"/v1/users"', replace_block='"/v3/users"')
UNMATCHED = PatchEdit(file_path="client.py", search_block="invented_by_model()", replace_block="x()")
AMBIGUOUS = PatchEdit(file_path="client.py", search_block='"x"', replace_block='"y"')
FORBIDDEN = PatchEdit(file_path="../outside.py", search_block="a", replace_block="b")


def _verify(tmp_path: Path, edits: list[PatchEdit], *, change: BreakingChange = CHANGE, **kwargs) -> MigrationResult:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "client.py").write_text(SRC, encoding="utf-8")
    (repo / "test_client.py").write_text(
        'from client import URL\n\n\ndef test_url():\n    assert URL == "/v2/users"\n', encoding="utf-8"
    )
    target = CodeTarget(file_path="client.py", language="python", symbol_name="URL", start_line=1, end_line=3,
                        imports_header="", snippet=SRC, matched_changes=[change])
    return verify_in_sandbox(repo, edits, changes=[change], targets=[target], sandbox_mode="local",
                             **{"max_retries": 0, "run_baseline": True, **kwargs})


def test_unmatched_block_is_a_warning_when_checks_pass(tmp_path: Path):
    result = _verify(tmp_path, [GOOD, UNMATCHED], apply_to_repo=True)
    assert result.outcome == MigrationOutcome.VERIFIED and result.verification_passed
    assert result.baseline_verdict == "failed_before_passed_after"
    assert result.edits_applied == [GOOD]
    assert len(result.unapplied_errors) == 1 and "invented_by_model()" in result.unapplied_errors[0]
    assert "Warning: unapplied edit(s)" in result.verification_output
    assert '"/v2/users"' in (tmp_path / "repo" / "client.py").read_text(encoding="utf-8")


def test_proven_fix_is_not_risked_on_a_retry(tmp_path: Path):
    """A retry regenerates the whole file; this one would break the patch that turned the test green."""
    result = _verify(tmp_path, [GOOD, UNMATCHED], client=lambda prompt: PatchBatch(edits=[BROKEN]), max_retries=1)
    assert result.outcome == MigrationOutcome.VERIFIED and result.edits_applied == [GOOD]


def test_still_retried_without_baseline_proof(tmp_path: Path):
    prompts: list[str] = []

    def model(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        return PatchBatch(edits=[])

    result = _verify(tmp_path, [GOOD, UNMATCHED], client=model, max_retries=1, run_baseline=False)
    assert len(prompts) == 1 and "invented_by_model()" in prompts[0]
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW and not result.verification_passed
    assert result.unapplied_errors


def test_checks_that_passed_before_the_patch_need_review(tmp_path: Path):
    """The tests never touch the API, so they cannot show whether a call site was missed."""
    from patchpr.integrations.github.runner import _draft_eligible

    result = _verify(tmp_path, [GOOD, UNMATCHED], test_cmd="python -m pytest -q --collect-only", apply_to_repo=True)
    assert result.baseline_verdict == "passed_before_and_after"
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW and not result.verification_passed
    assert result.unapplied_errors and _draft_eligible(result, "verification")
    assert (tmp_path / "repo" / "client.py").read_text(encoding="utf-8") == SRC


def test_ready_pr_body_lists_unapplied_edits(tmp_path: Path):
    from patchpr.integrations.github.pull_requests import build_pr_body

    result = _verify(tmp_path, [GOOD, UNMATCHED])
    body = build_pr_body([CHANGE], result.edits_applied, migration_result=result)
    assert "Proposed edits that were not applied" in body and "invented_by_model()" in body
    clean = result.model_copy(update={"unapplied_errors": []})
    assert "not applied" not in build_pr_body([CHANGE], result.edits_applied, migration_result=clean)


@pytest.mark.parametrize(
    "edits",
    [
        [UNMATCHED],  # nothing applied
        [BROKEN, UNMATCHED],  # applied, but the check fails
        [GOOD, AMBIGUOUS],
        [GOOD, FORBIDDEN],
        [GOOD, UNMATCHED, FORBIDDEN],
    ],
    ids=["zero-edits", "failed-check", "ambiguous", "policy", "unmatched-and-policy"],
)
def test_other_failures_stay_fatal(tmp_path: Path, edits: list[PatchEdit]):
    result = _verify(tmp_path, edits)
    assert result.outcome in (MigrationOutcome.VERIFICATION_FAILED, MigrationOutcome.NEEDS_REVIEW)
    assert not result.verification_passed and result.unapplied_errors
    assert "checks passed without them" not in result.verification_output


def test_zero_applied_edits_fail_even_when_checks_pass(tmp_path: Path):
    result = _verify(tmp_path, [UNMATCHED], test_cmd="python -m pytest -q --collect-only")
    assert all(c.status == "passed" for c in result.checks)
    assert result.outcome == MigrationOutcome.VERIFICATION_FAILED and not result.verification_passed


def test_review_flagged_change_is_needs_review_and_draft_eligible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from patchpr.integrations.github.runner import (
        _draft_eligible,
        _needs_review_only_for_flagged_changes,
    )

    change = CHANGE.model_copy(update={"requires_review": True})
    verified = _verify(tmp_path, [GOOD, UNMATCHED], change=change)
    assert verified.outcome == MigrationOutcome.VERIFIED  # the verifier alone; the pipeline caps it
    monkeypatch.setattr(pipeline, "diff_openapi_specs", lambda old, new: [change])
    monkeypatch.setattr(pipeline, "locate_affected_targets", lambda repo, changes: [
        CodeTarget(file_path="client.py", language="python", start_line=1, end_line=3, imports_header="",
                   snippet=SRC, matched_changes=[change])])
    monkeypatch.setattr(pipeline, "filter_low_confidence_targets", lambda targets: (targets, 0))
    monkeypatch.setattr(pipeline, "generate_patches", lambda *a, **k: [GOOD, UNMATCHED])
    monkeypatch.setattr(pipeline, "verify_in_sandbox", lambda **k: verified)
    result = pipeline.run_pipeline({"openapi": "3.0.3", "paths": {}}, {"openapi": "3.0.3", "paths": {}}, tmp_path / "repo")
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW and not result.verification_passed
    assert result.unapplied_errors and "Warning: unapplied edit(s)" in result.verification_output
    assert _needs_review_only_for_flagged_changes(result) and _draft_eligible(result, "requires_review")
