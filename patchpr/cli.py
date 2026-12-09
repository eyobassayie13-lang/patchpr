"""CLI entry point for PatchPR self-maintaining API engine."""

import argparse
from contextlib import contextmanager
import os
import sys
from typing import Iterator, Optional

from patchpr.env import EnvFileError, load_entrypoint_dotenv
from patchpr.integrations.github.client import redact_secret, resolve_github_token
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.models import GitHubMigrationResult, GitHubRunStatus, MigrationOutcome
from patchpr.pipeline import run_pipeline
from patchpr.sandbox.executor import resolve_sandbox_mode

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

__all__ = ["run_pipeline", "build_parser", "main"]


@contextmanager
def _scoped_sandbox_mode(mode: str) -> Iterator[None]:
    """Temporarily applies validated PATCHPR_SANDBOX_MODE for CLI execution."""
    validated = resolve_sandbox_mode(mode)
    prev = os.environ.get("PATCHPR_SANDBOX_MODE")
    os.environ["PATCHPR_SANDBOX_MODE"] = validated
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop("PATCHPR_SANDBOX_MODE", None)
        else:
            os.environ["PATCHPR_SANDBOX_MODE"] = prev


# Exit codes (documented in README "Exit codes"):
EXIT_OK = 0  # verified (or PR created / dry run verified), or the specs did not change
EXIT_FAILED = 1  # verification failed, apply failed, or an infrastructure failure
EXIT_USAGE = 2  # invalid command-line usage
EXIT_NEEDS_REVIEW = 3  # a human must review: nothing was verified automatically
EXIT_NO_IMPACT = 4  # the API changed but no affected code was located


def migration_exit_code(outcome: MigrationOutcome) -> int:
    """Maps a `patchpr run` outcome to the CLI exit code."""
    if outcome in (MigrationOutcome.VERIFIED, MigrationOutcome.NO_CHANGES):
        return EXIT_OK
    if outcome == MigrationOutcome.NO_IMPACT:
        return EXIT_NO_IMPACT
    if outcome in (MigrationOutcome.NEEDS_REVIEW, MigrationOutcome.PATCH_GENERATED):
        return EXIT_NEEDS_REVIEW
    return EXIT_FAILED


def github_run_exit_code(status: GitHubRunStatus) -> int:
    """Maps a `patchpr github-pr` run status to the CLI exit code."""
    if status in (GitHubRunStatus.PR_CREATED, GitHubRunStatus.VERIFIED_DRY_RUN, GitHubRunStatus.NO_CHANGES):
        return EXIT_OK
    if status == GitHubRunStatus.NO_IMPACT:
        return EXIT_NO_IMPACT
    if status == GitHubRunStatus.NEEDS_REVIEW:
        return EXIT_NEEDS_REVIEW
    return EXIT_FAILED


_ENV_FILE_HELP = (
    "Trusted environment file to load (also PATCHPR_ENV_FILE). Without it, only ./.env in the "
    "current directory is read, never parent directories, never when the current directory is "
    "inside --repo, and never for endpoint/sandbox settings such as PATCHPR_BASE_URL."
)


def _load_cli_environment(argv: list[str] | None) -> None:
    """Loads configuration before the full parser reads env-derived defaults (see patchpr.env)."""
    args = list(sys.argv[1:] if argv is None else argv)
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--env-file", default=None)
    pre.add_argument("--repo", default=None)
    known, _ = pre.parse_known_args(args)
    if "action-run" in args:
        # The Action's working directory is the checked-out repository: no implicit .env.
        load_entrypoint_dotenv(mode="none", env_file=known.env_file)
        return
    untrusted: list[str] = []
    if known.repo and "github-pr" not in args:  # github-pr --repo is a slug, cloned elsewhere
        untrusted.append(known.repo)
    load_entrypoint_dotenv(mode="cli", env_file=known.env_file, untrusted_roots=untrusted)


def build_parser() -> argparse.ArgumentParser:
    """Builds CLI argument parser supporting both local and GitHub workflows."""
    default_sandbox = os.environ.get("PATCHPR_SANDBOX_MODE", "").strip().lower() or "local"

    parser = argparse.ArgumentParser(
        prog="patchpr",
        description="Self-maintaining API engine: OpenAPI diff, AST call-site locator, and verified patching.",
    )
    subparsers = parser.add_subparsers(dest="command")

    # Local migration engine run subcommand
    run_parser = subparsers.add_parser("run", help="Run local OpenAPI migration pipeline")
    for p in (parser, run_parser):
        p.add_argument("--old", required=False, help="Path or YAML/JSON string for baseline OpenAPI spec")
        p.add_argument("--new", required=False, help="Path or YAML/JSON string for updated OpenAPI spec")
        p.add_argument("--repo", required=False, help="Path to repository to inspect and patch")
        p.add_argument("--test-cmd", default=None, help="Custom test/typecheck verification command")
        p.add_argument("--apply", action="store_true", help="Apply verified patches to repo (default: dry-run sandbox only)")
        p.add_argument(
            "--sandbox",
            choices=["local", "docker"],
            default=default_sandbox if p is parser else argparse.SUPPRESS,
            help="Verification sandbox backend (default: PATCHPR_SANDBOX_MODE or 'local')",
        )
        p.add_argument(
            "--env-file",
            default=argparse.SUPPRESS,
            help=_ENV_FILE_HELP,
        )

    # GitHub PR Automator subcommand (Milestone 2B)
    gh_parser = subparsers.add_parser("github-pr", help="Automate GitHub clone, verified migration, push, and PR creation")
    gh_parser.add_argument("--old", required=True, help="Path or URL to baseline OpenAPI spec")
    gh_parser.add_argument("--new", required=True, help="Path or URL to updated OpenAPI spec")
    gh_parser.add_argument("--repo", required=True, help="GitHub repository slug (owner/repo)")
    gh_parser.add_argument("--branch", default=None, help="Target base branch (default: remote default branch)")
    gh_parser.add_argument("--test-cmd", default=None, help="Custom test/typecheck verification command")
    gh_parser.add_argument("--dry-run", action="store_true", help="Clone, migrate, and verify without pushing or creating PR")
    gh_parser.add_argument("--allow-dep-install", action="store_true", help="Allow running npm install if node_modules missing (ADR-002 opt-in)")
    gh_parser.add_argument(
        "--sandbox",
        choices=["local", "docker"],
        default="docker",
        help="Verification sandbox backend (default: 'docker'; pass '--sandbox local' explicitly for local runs)",
    )
    gh_parser.add_argument("--env-file", default=argparse.SUPPRESS, help=_ENV_FILE_HELP)

    action_parser = subparsers.add_parser(
        "action-run",
        help="Run PatchPR in GitHub Action mode using INPUT_* / GITHUB_* environment variables",
    )
    action_parser.add_argument("--env-file", default=argparse.SUPPRESS, help=_ENV_FILE_HELP)

    return parser


def _resolve_github_token() -> Optional[str]:
    """Resolves GitHub token from GITHUB_TOKEN or exchanges GitHub App credentials."""
    token, source = resolve_github_token(allow_missing=True)
    if source == "github_app":
        print("🔑 Authenticated via GitHub App installation", flush=True)
    return token


def main(argv: Optional[list[str]] = None) -> int:
    """Main CLI execution handler."""
    try:
        _load_cli_environment(argv)
    except EnvFileError as exc:
        print(f"patchpr: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "action-run":
        from patchpr.integrations.github.action_entrypoint import main as action_main

        return action_main()

    if args.command == "github-pr":
        try:
            sandbox_mode = resolve_sandbox_mode(args.sandbox)
        except Exception as exc:
            result = GitHubMigrationResult(
                repo_slug=args.repo,
                base_branch=args.branch or "HEAD",
                status=GitHubRunStatus.FAILED,
                error_stage="sandbox",
                error_message=redact_secret(str(exc)),
            )
        else:
            try:
                token = _resolve_github_token()
            except Exception as exc:
                result = GitHubMigrationResult(
                    repo_slug=args.repo,
                    base_branch=args.branch or "HEAD",
                    status=GitHubRunStatus.FAILED,
                    error_stage="auth",
                    error_message=redact_secret(str(exc)),
                )
            else:
                with _scoped_sandbox_mode(sandbox_mode):
                    result = run_github_pr_migration(
                        old_spec_source=args.old,
                        new_spec_source=args.new,
                        repo_slug=args.repo,
                        token=token,
                        base_branch=args.branch,
                        test_cmd=args.test_cmd,
                        dry_run=args.dry_run,
                        allow_dependency_install=args.allow_dep_install,
                        allow_local_files=True,
                        sandbox_mode=sandbox_mode,
                    )

        status_color = GREEN if github_run_exit_code(result.status) == EXIT_OK else RED

        print(f"\n{BOLD}{'=' * 60}{RESET}")
        print(f"{BOLD}             PATCHPR GITHUB PR REPORT{RESET}")
        print(f"{BOLD}{'=' * 60}{RESET}")
        print(f"Repository:        {result.repo_slug}")
        print(f"Base Branch:       {result.base_branch}")
        print(f"Base Commit SHA:   {result.base_commit_sha or 'N/A'}")
        print(f"Migration Branch:  {result.migration_branch or 'N/A'}")
        print(f"Run Status:        {status_color}{BOLD}{result.status.value}{RESET}")

        if result.pr_url:
            print(f"Pull Request:      {GREEN}{result.pr_url} (#{result.pr_number}){RESET}")

        if result.error_stage:
            print(f"Failure Stage:     {RED}{result.error_stage}{RESET}")
        if result.error_message:
            print(f"Error Message:     {RED}{result.error_message}{RESET}")

        if result.migration_result:
            v_passed = result.migration_result.verification_passed
            v_color = GREEN if v_passed else RED
            print(f"Outcome:           {result.migration_result.outcome.value}")
            print(f"Sandbox Verified:  {v_color}{'YES' if v_passed else 'NO'}{RESET}")
            print(f"Edits Applied:     {len(result.migration_result.edits_applied)}")
        print(f"{BOLD}{'=' * 60}{RESET}")

        return github_run_exit_code(result.status)

    # Default / 'run' command
    if not args.old or not args.new or not args.repo:
        parser.print_help()
        return 2

    try:
        with _scoped_sandbox_mode(args.sandbox):
            result = run_pipeline(
                old_spec_source=args.old,
                new_spec_source=args.new,
                repo_path=args.repo,
                test_cmd=args.test_cmd,
                apply=args.apply,
            )
        return migration_exit_code(result.outcome)
    except Exception as exc:
        print(f"{RED}{BOLD}Error: {exc}{RESET}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
