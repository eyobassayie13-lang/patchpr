"""GitHub integration package for Milestone 2B (GitHub PR Automator)."""

from patchpr.integrations.github.branches import prepare_and_push_migration_branch
from patchpr.integrations.github.client import (
    GitHubAppAuth,
    GitHubClient,
    redact_secret,
    resolve_github_token,
    validate_external_https_url,
)
from patchpr.integrations.github.clone import clone_workspace
from patchpr.integrations.github.pull_requests import (
    build_pr_body,
    create_or_find_pull_request,
)
from patchpr.integrations.github.runner import LeaseLostError, run_github_pr_migration

__all__ = [
    "GitHubAppAuth",
    "GitHubClient",
    "LeaseLostError",
    "redact_secret",
    "resolve_github_token",
    "validate_external_https_url",
    "clone_workspace",
    "prepare_and_push_migration_branch",
    "build_pr_body",
    "create_or_find_pull_request",
    "run_github_pr_migration",
]
