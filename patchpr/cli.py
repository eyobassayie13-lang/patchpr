"""CLI entry point for PatchPR self-maintaining API engine."""

import argparse
from pathlib import Path
import sys
from typing import Any, Optional

from patchpr.differ import diff_openapi_specs, load_spec
from patchpr.locator import locate_affected_targets
from patchpr.models import MigrationResult
from patchpr.patcher import generate_patches
from patchpr.verifier import verify_in_sandbox

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def run_pipeline(
    old_spec_source: str,
    new_spec_source: str,
    repo_path: Path | str,
    test_cmd: Optional[str] = None,
    apply: bool = False,
    client: Any = None,
) -> MigrationResult:
    """Runs the full PatchPR pipeline: diff -> locate -> patch -> sandbox verify."""
    resolved_repo = Path(repo_path).resolve()
    if not resolved_repo.is_dir():
        raise FileNotFoundError(f"Repository directory not found: {resolved_repo}")

    # Step 1: Deterministic OpenAPI Differ
    print(f"{CYAN}{BOLD}🔍 [Step 1/3] Detecting breaking OpenAPI changes...{RESET}")
    old_spec = load_spec(old_spec_source)
    new_spec = load_spec(new_spec_source)
    changes = diff_openapi_specs(old_spec, new_spec)
    print(f"   Found {len(changes)} breaking change(s).")
    for c in changes:
        field_str = f" (field: {c.field_path})" if c.field_path else ""
        print(f"   - [{c.change_type.value}] {c.method} {c.path}{field_str}: {c.summary}")

    if not changes:
        print(f"{GREEN}✅ No breaking changes detected. Repository is up-to-date.{RESET}")
        return MigrationResult(changes=[], verification_passed=True)

    # Step 2: Multi-Language AST Locator
    print(f"\n{CYAN}{BOLD}📍 [Step 2/3] Locating affected call sites and models via AST...{RESET}")
    targets = locate_affected_targets(resolved_repo, changes)
    print(f"   Located {len(targets)} affected code target(s).")
    for t in targets:
        sym = f" [{t.symbol_name}]" if t.symbol_name else ""
        caller = " (caller)" if t.is_caller_reference else ""
        print(f"   - {t.file_path}:{t.start_line}-{t.end_line}{sym}{caller}")

    if not targets:
        print(f"{YELLOW}⚠️  No affected code targets found in repository.{RESET}")
        return MigrationResult(
            changes=changes,
            targets_found=0,
            verification_passed=True,
            verification_output="No call sites or models matched breaking changes.",
        )

    # Step 3: Constrained AI Patcher & Verification Sandbox
    print(f"\n{CYAN}{BOLD}🛠️  [Step 3/3] Generating AI patches and verifying in sandbox...{RESET}", flush=True)
    initial_edits = generate_patches(changes, targets, client=client)
    print(f"   Generated {len(initial_edits)} candidate search/replace edit(s).", flush=True)

    result = verify_in_sandbox(
        repo_path=resolved_repo,
        edits=initial_edits,
        test_cmd=test_cmd,
        client=client,
        changes=changes,
        targets=targets,
        max_retries=1,
        apply_to_repo=apply,
    )

    # Report Summary
    status_str = f"{GREEN}{BOLD}PASSED{RESET}" if result.verification_passed else f"{RED}{BOLD}FAILED{RESET}"
    applied_str = f"{GREEN}YES (written to {resolved_repo}){RESET}" if (apply and result.verification_passed) else "NO (dry-run sandbox only)"

    print(f"\n{BOLD}{'=' * 56}{RESET}")
    print(f"{BOLD}             PATCHPR MIGRATION REPORT{RESET}")
    print(f"{BOLD}{'=' * 56}{RESET}")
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


def build_parser() -> argparse.ArgumentParser:
    """Builds CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="patchpr",
        description="Self-maintaining API engine: OpenAPI diff, AST call-site locator, and verified patching.",
    )
    subparsers = parser.add_subparsers(dest="command")

    run_parser = subparsers.add_parser("run", help="Run full OpenAPI migration pipeline")
    for p in (parser, run_parser):
        p.add_argument("--old", required=False, help="Path or YAML/JSON string for baseline OpenAPI spec")
        p.add_argument("--new", required=False, help="Path or YAML/JSON string for updated OpenAPI spec")
        p.add_argument("--repo", required=False, help="Path to repository to inspect and patch")
        p.add_argument("--test-cmd", default=None, help="Custom test/typecheck verification command")
        p.add_argument("--apply", action="store_true", help="Apply verified patches to repo (default: dry-run sandbox only)")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Main CLI execution handler."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.old or not args.new or not args.repo:
        parser.print_help()
        return 2

    try:
        result = run_pipeline(
            old_spec_source=args.old,
            new_spec_source=args.new,
            repo_path=args.repo,
            test_cmd=args.test_cmd,
            apply=args.apply,
        )
        return 0 if result.verification_passed else 1
    except Exception as exc:
        print(f"{RED}{BOLD}Error: {exc}{RESET}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
