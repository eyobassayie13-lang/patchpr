"""GitHub Action entrypoint for PatchPR.

Reads Action configuration from ``INPUT_*`` and ``GITHUB_*`` environment variables,
runs deterministic OpenAPI diff + AST location + sandboxed verification locally,
and opens a Pull Request with verified edits when enabled.
"""

from contextlib import contextmanager
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
from typing import Iterator, Optional

from patchpr.integrations.github.branches import (
    _build_git_env,
    prepare_and_push_migration_branch,
)
from patchpr.integrations.github.client import (
    GitHubClient,
    redact_secret,
    secrets_for_redaction,
)
from patchpr.integrations.github.pull_requests import create_or_find_pull_request
from patchpr.models import (
    MigrationOutcome,
    MigrationResult,
    ProviderCredentials,
    validate_repo_slug,
    validate_verification_command,
)
from patchpr.pipeline import run_pipeline

_MAX_SUMMARY_DIFF_CHARS = 4000
# Exit codes match the CLI (patchpr.cli): 0 ok, 1 failed, 3 needs review, 4 no impact.
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NEEDS_REVIEW = 3
EXIT_NO_IMPACT = 4
_SUCCESS_OUTCOMES = frozenset({"NO_CHANGES", "VERIFIED", "PR_CREATED"})
NO_IMPACT_MESSAGE = (
    "The OpenAPI specs differ with breaking changes, but PatchPR could not locate any affected "
    "code in this repository. This is not a successful migration: the code may be unaffected, "
    "or it may call the API in a way PatchPR cannot see. Review the changes manually, or set "
    "`allow-no-impact: true` to accept this outcome."
)


def action_exit_code(outcome: str, *, error: bool, allow_no_impact: bool = False) -> int:
    """Maps the Action outcome to its exit code (NO_IMPACT fails unless explicitly allowed)."""
    if error:
        return EXIT_FAILED
    if outcome in _SUCCESS_OUTCOMES:
        return EXIT_OK
    if outcome == "NO_IMPACT":
        return EXIT_OK if allow_no_impact else EXIT_NO_IMPACT
    if outcome in ("NEEDS_REVIEW", "PATCH_GENERATED"):
        return EXIT_NEEDS_REVIEW
    return EXIT_FAILED


def _parse_bool(raw: Optional[str], *, default: bool) -> bool:
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if not cleaned:
        return default
    if cleaned in ("1", "true", "yes", "on"):
        return True
    if cleaned in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean input value: {raw!r}")


def _resolve_spec_source(raw: str, working_dir: Path) -> str:
    cleaned = raw.strip()
    if cleaned.startswith(("http://", "https://")):
        return cleaned
    cwd_candidate = Path.cwd() / cleaned
    if cwd_candidate.exists():
        return str(cwd_candidate.resolve())
    repo_candidate = working_dir / cleaned
    if repo_candidate.exists():
        return str(repo_candidate.resolve())
    return cleaned


@contextmanager
def _stripped_github_tokens() -> Iterator[None]:
    """Removes GitHub tokens from os.environ during sandboxed verification (ADR-002)."""
    saved: dict[str, str] = {}
    for key in ("GITHUB_TOKEN", "INPUT_GITHUB_TOKEN"):
        if key in os.environ:
            saved[key] = os.environ.pop(key)
    try:
        yield
    finally:
        for key, value in saved.items():
            os.environ[key] = value


def _git_head_state(repo_dir: Path) -> tuple[str, Optional[str]]:
    """Returns (head_sha, branch_name_or_None) for repo_dir."""
    git_env = _build_git_env()
    sha_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )
    head_sha = sha_proc.stdout.strip()
    ref_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "symbolic-ref", "--short", "HEAD"],
        env=git_env,
        capture_output=True,
        text=True,
    )
    orig_branch = ref_proc.stdout.strip() if ref_proc.returncode == 0 else None
    return head_sha, orig_branch or None


def _restore_git_checkout(
    repo_dir: Path,
    orig_branch: Optional[str],
    head_sha: str,
    temp_branch: Optional[str] = None,
) -> None:
    """Restores git checkout to orig_branch (or head_sha) with a clean tracked tree."""
    git_env = _build_git_env()
    # Discard any uncommitted tracked edits before switching branches so checkout cannot fail.
    subprocess.run(
        ["git", "-C", str(repo_dir), "reset", "--hard", "HEAD"],
        env=git_env,
        capture_output=True,
        text=True,
    )
    target_ref = orig_branch or head_sha
    subprocess.run(
        ["git", "-C", str(repo_dir), "checkout", "-f", target_ref],
        env=git_env,
        capture_output=True,
        text=True,
    )
    if temp_branch and temp_branch != orig_branch:
        subprocess.run(
            ["git", "-C", str(repo_dir), "branch", "-D", temp_branch],
            env=git_env,
            capture_output=True,
            text=True,
        )


def _write_github_outputs(output_path: Optional[str], outputs: dict[str, object]) -> None:
    if not output_path or not output_path.strip():
        return
    path = Path(output_path.strip())
    lines = []
    for key, value in outputs.items():
        safe_val = "" if value is None else str(value).replace("\r", " ").replace("\n", " ")
        lines.append(f"{key}={safe_val}\n")
    with path.open("a", encoding="utf-8") as fh:
        fh.writelines(lines)


def _format_step_summary(
    *,
    outcome: str,
    result: Optional[MigrationResult],
    pr_url: str,
    pr_number: Optional[int],
    migration_branch: str,
    error_message: str,
) -> str:
    lines = ["## PatchPR API Migration Report", "", f"- **Outcome:** `{outcome}`"]
    if migration_branch:
        lines.append(f"- **Migration Branch:** `{migration_branch}`")
    if pr_url:
        pr_label = f"#{pr_number}" if pr_number is not None else pr_url
        lines.append(f"- **Pull Request:** [{pr_label}]({pr_url})")

    if result is not None:
        lines.extend(
            [
                f"- **Breaking Changes:** {len(result.changes)}",
                f"- **Affected Targets:** {result.targets_found}",
                f"- **Edits Applied:** {len(result.edits_applied)}",
            ]
        )
        if result.changes:
            lines.extend(["", "### Breaking Changes"])
            for change in result.changes[:20]:
                field_part = f" (`{change.field_path}`)" if change.field_path else ""
                lines.append(
                    f"- `[{change.change_type.value}]` `{change.method} {change.path}`{field_part}: {change.summary}"
                )
        if result.checks:
            lines.extend(["", "### Verification Checks"])
            for check in result.checks:
                cmd_part = f" (`{check.command}`)" if check.command else ""
                lines.append(f"- **{check.name}**: `{check.status}`{cmd_part}")
        if result.unified_diff:
            diff_text = result.unified_diff.strip()
            if len(diff_text) > _MAX_SUMMARY_DIFF_CHARS:
                diff_text = diff_text[:_MAX_SUMMARY_DIFF_CHARS].rstrip() + "\n... (diff truncated)"
            lines.extend(["", "### Verified Diff", "```diff", diff_text, "```"])

    if error_message:
        lines.extend(["", f"**Error:** {error_message}"])

    lines.append("")
    return "\n".join(lines)


def _write_step_summary(summary_path: Optional[str], content: str) -> None:
    if not summary_path or not summary_path.strip():
        return
    with Path(summary_path.strip()).open("a", encoding="utf-8") as fh:
        fh.write(content)


def _build_action_credentials() -> ProviderCredentials:
    base_creds = ProviderCredentials.from_env()
    raw_provider = os.environ.get("INPUT_PROVIDER", "").strip().lower()
    provider = raw_provider or base_creds.provider
    if provider not in ("groq", "gemini"):
        raise ValueError(f"Unsupported provider {provider!r}; expected 'groq' or 'gemini'.")
    raw_model = os.environ.get("INPUT_MODEL", "").strip()
    model = raw_model or base_creds.model
    return replace(base_creds, provider=provider, model=model)


def main(argv: Optional[list[str]] = None) -> int:
    """Executes the PatchPR GitHub Action workflow and returns an exit code."""
    _ = argv  # Configuration comes strictly from INPUT_* / GITHUB_* env vars.
    output_file = os.environ.get("GITHUB_OUTPUT")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    github_token = (
        os.environ.get("INPUT_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    ).strip()

    creds: Optional[ProviderCredentials] = None
    result: Optional[MigrationResult] = None
    outcome = "FAILED"
    pr_url = ""
    pr_number: Optional[int] = None
    migration_branch = ""
    error_message = ""
    allow_no_impact = False
    extra_secrets: list[str] = list(secrets_for_redaction(github_token))

    def _redact(text: str) -> str:
        secrets = list(extra_secrets)
        if creds is not None:
            secrets.extend(creds.secrets())
        return redact_secret(text, secrets)

    try:
        old_spec_raw = os.environ.get("INPUT_OLD_SPEC", "").strip()
        new_spec_raw = os.environ.get("INPUT_NEW_SPEC", "").strip()
        if not old_spec_raw or not new_spec_raw:
            raise ValueError("Both INPUT_OLD_SPEC and INPUT_NEW_SPEC are required.")

        working_dir_raw = os.environ.get("INPUT_WORKING_DIRECTORY", ".").strip() or "."
        working_dir = Path(working_dir_raw).resolve()
        if not working_dir.is_dir():
            raise FileNotFoundError(f"Working directory not found: {working_dir}")

        raw_test_cmd = os.environ.get("INPUT_TEST_CMD", "").strip()
        test_cmd = validate_verification_command(raw_test_cmd) if raw_test_cmd else None
        open_pr = _parse_bool(os.environ.get("INPUT_OPEN_PR"), default=True)
        dry_run = _parse_bool(os.environ.get("INPUT_DRY_RUN"), default=False)
        allow_no_impact = _parse_bool(os.environ.get("INPUT_ALLOW_NO_IMPACT"), default=False)

        creds = _build_action_credentials()
        old_spec = _resolve_spec_source(old_spec_raw, working_dir)
        new_spec = _resolve_spec_source(new_spec_raw, working_dir)

        with _stripped_github_tokens():
            result = run_pipeline(
                old_spec_source=old_spec,
                new_spec_source=new_spec,
                repo_path=working_dir,
                test_cmd=test_cmd,
                apply=False,
                sandbox_mode="local",
                creds=creds,
            )

        outcome = result.outcome.name
        if result.outcome == MigrationOutcome.VERIFIED and open_pr and not dry_run:
            if not result.edits_applied:
                raise ValueError("Verification succeeded with no edits to commit.")
            repo_slug_raw = os.environ.get("GITHUB_REPOSITORY", "").strip()
            if not repo_slug_raw:
                raise ValueError("GITHUB_REPOSITORY is required when open-pr is enabled.")
            repo_slug = validate_repo_slug(repo_slug_raw)
            if not github_token:
                raise ValueError(
                    "GITHUB_TOKEN (or INPUT_GITHUB_TOKEN) is required when open-pr is enabled."
                )

            head_sha, orig_branch = _git_head_state(working_dir)
            base_branch = (
                os.environ.get("INPUT_BASE_BRANCH", "").strip()
                or os.environ.get("GITHUB_BASE_REF", "").strip()
                or os.environ.get("GITHUB_REF_NAME", "").strip()
                or orig_branch
                or "main"
            )

            pushed_branch = ""
            try:
                pushed_branch = prepare_and_push_migration_branch(
                    workspace_path=working_dir,
                    base_commit_sha=head_sha,
                    edits=result.edits_applied,
                    repo_slug=repo_slug,
                    token=github_token,
                    base_branch=base_branch,
                )
            except Exception as exc:
                outcome = "VERIFIED_PUSH_FAILED"
                error_message = _redact(f"Failed to push migration branch: {exc}")
            finally:
                _restore_git_checkout(
                    working_dir,
                    orig_branch,
                    head_sha,
                    temp_branch=pushed_branch or None,
                )

            if pushed_branch and not error_message:
                migration_branch = pushed_branch
                used_cmd = test_cmd or next(
                    (chk.command for chk in result.checks if chk.command),
                    None,
                )
                try:
                    with GitHubClient(token=github_token) as gh_client:
                        pr_number, pr_url = create_or_find_pull_request(
                            gh_client,
                            repo_slug=repo_slug,
                            migration_branch=migration_branch,
                            base_branch=base_branch,
                            changes=result.changes,
                            edits=result.edits_applied,
                            test_cmd=used_cmd,
                        )
                    outcome = "PR_CREATED"
                except Exception as exc:
                    outcome = "PUSHED_PR_FAILED"
                    error_message = _redact(f"Failed to create pull request: {exc}")
    except Exception as exc:
        error_message = _redact(str(exc))
        print(f"PatchPR Action failed: {error_message}", file=sys.stderr, flush=True)

    outputs = {
        "outcome": outcome,
        "changes-count": len(result.changes) if result is not None else 0,
        "edits-applied": len(result.edits_applied) if result is not None else 0,
        "pr-url": pr_url,
        "pr-number": "" if pr_number is None else pr_number,
        "migration-branch": migration_branch,
    }
    _write_github_outputs(output_file, outputs)
    _write_step_summary(
        summary_file,
        _format_step_summary(
            outcome=outcome,
            result=result,
            pr_url=pr_url,
            pr_number=pr_number,
            migration_branch=migration_branch,
            error_message=error_message,
        ),
    )

    print(
        f"PatchPR Action finished: outcome={outcome}, "
        f"changes={outputs['changes-count']}, edits={outputs['edits-applied']}",
        flush=True,
    )
    if pr_url:
        print(f"Pull Request: {pr_url}", flush=True)
    if error_message:
        print(f"Error: {error_message}", file=sys.stderr, flush=True)
    if outcome == "NO_IMPACT" and not error_message:
        prefix = "::warning::" if allow_no_impact else "::error::"
        print(f"{prefix}{NO_IMPACT_MESSAGE}", file=sys.stderr, flush=True)

    return action_exit_code(outcome, error=bool(error_message), allow_no_impact=allow_no_impact)


if __name__ == "__main__":
    raise SystemExit(main())
