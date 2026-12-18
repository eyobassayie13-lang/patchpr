"""Core programmatic migration pipeline for PatchPR."""

from pathlib import Path
from typing import Any, Optional

from patchpr.differ import diff_openapi_specs, load_spec_with_sha256
from patchpr.locator import filter_low_confidence_targets, locate_affected_targets
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CheckResult,
    CodeTarget,
    DependencyPrepResult,
    MigrationOutcome,
    MigrationResult,
    ProviderCredentials,
)
from patchpr.patcher import generate_patches
from patchpr.verifier import verify_in_sandbox

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def _file_change_links(changes: list[BreakingChange], targets: list[CodeTarget]) -> dict[str, list[int]]:
    """Maps each affected file to the indices of the breaking changes located in it."""
    links: dict[str, list[int]] = {}
    for target in targets:
        for matched in target.matched_changes:
            if matched in changes:
                index = changes.index(matched)
                bucket = links.setdefault(target.file_path, [])
                if index not in bucket:
                    bucket.append(index)
    return {path: sorted(indices) for path, indices in links.items()}


def run_pipeline(
    old_spec_source: dict | str | Path,
    new_spec_source: dict | str | Path,
    repo_path: Path | str,
    test_cmd: Optional[str] = None,
    apply: bool = False,
    client: Any = None,
    sandbox_mode: Optional[str] = None,
    dependency_prep: Optional[DependencyPrepResult] = None,
    creds: Optional[ProviderCredentials] = None,
) -> MigrationResult:
    """Runs the full PatchPR pipeline: diff -> locate -> patch -> sandbox verify."""
    resolved_repo = Path(repo_path).resolve()
    if not resolved_repo.is_dir():
        raise FileNotFoundError(f"Repository directory not found: {resolved_repo}")

    # Step 1: Deterministic OpenAPI Differ
    print(f"{CYAN}{BOLD}🔍 [Step 1/3] Detecting breaking OpenAPI changes...{RESET}")
    old_spec, old_spec_sha256 = load_spec_with_sha256(old_spec_source)
    new_spec, new_spec_sha256 = load_spec_with_sha256(new_spec_source)
    changes = diff_openapi_specs(old_spec, new_spec)
    print(f"   Found {len(changes)} breaking change(s).")
    for c in changes:
        field_str = f" (field: {c.field_path})" if c.field_path else ""
        print(f"   - [{c.change_type.value}] {c.method} {c.path}{field_str}: {c.summary}")

    if not changes:
        print(f"{GREEN}✅ No breaking changes detected. Repository is up-to-date.{RESET}")
        return MigrationResult(
            changes=[],
            verification_passed=False,
            outcome=MigrationOutcome.NO_CHANGES,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
        )

    # Step 2: Multi-Language AST Locator
    print(f"\n{CYAN}{BOLD}📍 [Step 2/3] Locating affected call sites and models via AST...{RESET}")
    targets, noise = filter_low_confidence_targets(locate_affected_targets(resolved_repo, changes))
    if noise:
        print(f"   Filtered {noise} low-confidence noise match(es).")
    print(f"   Located {len(targets)} affected code target(s).")
    for t in targets:
        sym = f" [{t.symbol_name}]" if t.symbol_name else ""
        caller = " (caller)" if t.is_caller_reference else ""
        print(f"   - {t.file_path}:{t.start_line}-{t.end_line}{sym}{caller}")

    if not targets:
        if dependency_prep is not None and (not dependency_prep.supported or not dependency_prep.complete):
            return MigrationResult(
                changes=changes,
                targets_found=0,
                verification_passed=False,
                verification_output=dependency_prep.summary,
                outcome=MigrationOutcome.NEEDS_REVIEW,
                checks=[
                    CheckResult(
                        name=dependency_prep.check_name or "dependency_preparation",
                        status="failed" if dependency_prep.supported else "skipped",
                        command=None,
                        duration_seconds=0.0,
                        output_summary=dependency_prep.summary,
                    )
                ],
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
            )
        # No call site means no impact, even for inferred (review-flagged) changes; unsupported or
        # ambiguous ones (external $ref, narrowed unions) still fail closed.
        if any(c.change_type == ChangeType.UNSUPPORTED_OR_AMBIGUOUS_CHANGE for c in changes):
            review_msg = (
                "Manual review required: unsupported or ambiguous OpenAPI changes "
                "(requires_review=True) have no safe auto-patch targets."
            )
            print(f"{YELLOW}⚠️  {review_msg}{RESET}")
            return MigrationResult(
                changes=changes,
                targets_found=0,
                verification_passed=False,
                verification_output=review_msg,
                outcome=MigrationOutcome.NEEDS_REVIEW,
                old_spec_sha256=old_spec_sha256,
                new_spec_sha256=new_spec_sha256,
            )
        print(f"{YELLOW}⚠️  No affected code targets found in repository.{RESET}")
        return MigrationResult(
            changes=changes,
            targets_found=0,
            verification_passed=False,
            verification_output="No call sites or models matched breaking changes.",
            outcome=MigrationOutcome.NO_IMPACT,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
        )

    # Concrete review-flagged changes (inferred renames/moves, enum additions) still get an AI patch and
    # sandbox run so the work can become a draft PR; the outcome is forced off VERIFIED below.
    if all(c.change_type == ChangeType.UNSUPPORTED_OR_AMBIGUOUS_CHANGE for c in changes):
        review_msg = (
            "Manual review required: all detected OpenAPI changes are unsupported or ambiguous "
            "and cannot be safely auto-migrated."
        )
        print(f"{YELLOW}⚠️  {review_msg}{RESET}")
        return MigrationResult(
            changes=changes,
            targets_found=len(targets),
            verification_passed=False,
            verification_output=review_msg,
            outcome=MigrationOutcome.NEEDS_REVIEW,
            old_spec_sha256=old_spec_sha256,
            new_spec_sha256=new_spec_sha256,
        )

    has_review_only_changes = any(c.requires_review for c in changes)

    # Step 3: Constrained AI Patcher & Verification Sandbox
    print(f"\n{CYAN}{BOLD}🛠️  [Step 3/3] Generating AI patches and verifying in sandbox...{RESET}", flush=True)
    if dependency_prep is not None and (not dependency_prep.supported or not dependency_prep.complete):
        initial_edits = []
    else:
        if creds is not None:
            initial_edits = generate_patches(changes, targets, client=client, creds=creds)
        else:
            initial_edits = generate_patches(changes, targets, client=client)
        print(f"   Generated {len(initial_edits)} candidate search/replace edit(s).", flush=True)

    verify_kwargs: dict[str, Any] = {
        "repo_path": resolved_repo,
        "edits": initial_edits,
        "test_cmd": test_cmd,
        "client": client,
        "changes": changes,
        "targets": targets,
        "max_retries": 1,
        "apply_to_repo": apply and not has_review_only_changes,
        "sandbox_mode": sandbox_mode,
        "dependency_prep": dependency_prep,
        # Before -> after evidence: the same checks against the unpatched code (skipped by the
        # verifier when there are no edits or verification cannot run).
        "run_baseline": bool(initial_edits),
    }
    if creds is not None:
        verify_kwargs["creds"] = creds
    result = verify_in_sandbox(**verify_kwargs).model_copy(
        update={
            "old_spec_sha256": old_spec_sha256,
            "new_spec_sha256": new_spec_sha256,
            "file_change_links": _file_change_links(changes, targets),
        }
    )
    if result.baseline_summary:
        result = result.model_copy(
            update={
                "verification_output": (
                    f"{result.verification_output}\n\nPre-patch baseline: {result.baseline_summary}"
                ).strip()
            }
        )

    if has_review_only_changes and result.outcome == MigrationOutcome.VERIFIED:
        review_note = (
            "Manual review required: detected changes include requires_review=True "
            "items that cannot be auto-verified without human sign-off."
        )
        combined_output = f"{review_note}\n\n{result.verification_output}".strip()
        result = result.model_copy(
            update={
                "verification_passed": False,
                "verification_output": combined_output,
                "outcome": MigrationOutcome.NEEDS_REVIEW,
            }
        )

    # Report Summary
    if result.outcome == MigrationOutcome.VERIFIED:
        status_str = f"{GREEN}{BOLD}PASSED{RESET}"
    elif result.outcome == MigrationOutcome.NEEDS_REVIEW:
        status_str = f"{YELLOW}{BOLD}NEEDS REVIEW{RESET}"
    elif result.outcome == MigrationOutcome.APPLY_FAILED:
        status_str = f"{RED}{BOLD}APPLY FAILED{RESET}"
    else:
        status_str = f"{RED}{BOLD}FAILED{RESET}"
    applied_str = (
        f"{GREEN}YES (written to {resolved_repo}){RESET}"
        if (apply and result.verification_passed and result.outcome == MigrationOutcome.VERIFIED)
        else "NO (dry-run sandbox only)"
    )

    print(f"\n{BOLD}{'=' * 56}{RESET}")
    print(f"{BOLD}             PATCHPR MIGRATION REPORT{RESET}")
    print(f"{BOLD}{'=' * 56}{RESET}")
    print(f"Outcome:           {result.outcome.value}")
    print(f"Breaking Changes:  {len(result.changes)}")
    print(f"Targets Found:     {result.targets_found}")
    print(f"Edits Applied:     {len(result.edits_applied)}")
    print(f"Verification:      {status_str}")
    print(f"Applied to Repo:   {applied_str}")
    print(f"{BOLD}{'=' * 56}{RESET}")

    if result.unified_diff:
        print(f"\n{BOLD}--- Unified Diff ---{RESET}")
        print(result.unified_diff)

    if not result.verification_passed and result.verification_output:
        print(f"\n{RED}{BOLD}--- Verification Failure Output ---{RESET}")
        print(result.verification_output)

    return result
