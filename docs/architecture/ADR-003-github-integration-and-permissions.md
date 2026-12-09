# ADR-003: GitHub Integration and Repository Permissions

- **Status:** Implemented (verified in v0.7.1 and v0.8.0; amended by unreleased post-v0.8.0 remediation, see CHANGELOG `[Unreleased]`)
- **Date:** 2026-11-25 (Modernized 2026-11-30)
- **Decision owners:** PatchPR maintainers
- **Related milestones:** 2B, 2C, Pre-SaaS Hardening (`v0.7.1`)
- **Related ADRs:** ADR-001, ADR-002, ADR-004

## Context

PatchPR's GitHub PR Automator authenticates as a least-privilege GitHub App, clones target repositories into disposable workspaces, runs the isolated migration engine (`patchpr.pipeline.run_pipeline()`), verifies the migration inside the sandbox before pushing, creates or reconciles a deterministic migration branch, and opens an idempotent pull request against the base branch.

PatchPR enforces strict separation between migration/verification outcomes (`NEEDS_REVIEW`, `NO_CHANGES`, `VERIFIED_DRY_RUN`) and GitHub publication stages (`VERIFIED_PUSH_FAILED`, `PUSHED_PR_FAILED`, `PR_CREATED`), never mutating the customer's default branch.

## Decision

Use a **GitHub App** for repository access. Use short-lived installation access tokens scoped to the installation and repositories involved. Do not use a developer's personal access token as the production authentication model.

### Permissions

Request only the permissions required by the initial workflow:

- **Metadata: read** — identify repositories and installation context.
- **Contents: read and write** — clone/fetch source and push a dedicated migration branch.
- **Pull requests: read and write** — inspect/create the pull request and avoid unnecessary duplicates where the flow can identify an existing run.

Do not request administration, workflow, secrets, checks, issues, organization-membership, or other permissions unless a later feature demonstrates a concrete requirement and the permission change is reviewed. Webhook event subscriptions and webhook secret handling are governed by ADR-004.

### Credentials

- Store the GitHub App private key in deployment secret storage or an equivalently protected local development secret source; never commit it.
- Generate installation tokens just in time and keep their lifetime short.
- Keep tokens in memory or a narrowly scoped credential helper for the Git operation that needs them.
- Do not persist tokens in job records, logs, `.git/config`, branch names, PR descriptions, or subprocess environments used for repository verification.
- Redact authenticated clone URLs and authorization headers from logs and error messages.

### Processes that hold the GitHub App private key

Two processes hold the App private key (`GITHUB_APP_PRIVATE_KEY` or `GITHUB_APP_PRIVATE_KEY_PATH`) and can therefore mint an installation token for **any** installation of the App:

- **Worker** (`patchpr-worker`): clone, push and pull-request creation for each job, with a token for that job's installation only.
- **API server** (`patchpr.api.app:app`): when a tenant registers a repository (`POST /tenants/{id}/repositories`), `installation_repository_access()` mints a strict installation token for the tenant's own installation and lists that installation's repositories to verify ownership of `full_name` and `target_repo`. The check fails closed: 403 if a repository is outside the installation, 503 if GitHub cannot be reached. The token is used for that request only and never stored.

Consequence: the internet-facing API is as sensitive as the worker. A compromise of the API process exposes the App key, and through it every installation's repositories within the App's permissions (contents and pull requests read/write). Deploy the API with the same secret-storage requirements as the worker, give it no other credentials it does not need, and rotate the App key if either process is compromised. Moving the ownership check behind a separate, narrowly scoped service would remove the key from the API; that is not implemented.

### Repository and branch workflow

1. Resolve the target repository and installation context.
2. Fetch the selected base branch and record the exact base commit SHA used for the run.
3. Clone/fetch into a disposable workspace as required by ADR-002.
4. Create a PatchPR-owned branch from the recorded base SHA. Use a run identifier in the branch name so separate runs do not overwrite one another.
5. Invoke the migration engine through the programmatic boundary defined by ADR-001.
6. If no changes are generated, edits are incomplete, verification fails, or sandbox execution fails, do not push and do not create a PR.
7. If verification passes and the diff is non-empty, commit the changes on the PatchPR branch and push that branch.
8. Create a pull request from the PatchPR branch into the original base branch. Include a concise summary of detected breaking changes, files changed, verification status/commands, and relevant limitations. Do not include secrets or unnecessary source-code dumps.

Never force-push, rewrite, or commit directly to the customer's base branch. Do not merge the pull request automatically in Milestone 2B.

### Operational network transport

Require IPv4 transport (`git -4` and `httpx` with `local_address="0.0.0.0"`) for all outbound GitHub API and Git operations to prevent IPv6 socket hangs and connection stalls.

### Result and failure boundaries

Treat these as separate outcomes:

- Migration/verification failed.
- Migration verified, but branch push failed.
- Branch pushed, but pull-request creation failed.
- Pull request created successfully.

- A verified migration is not equivalent to a created PR; failure stages are preserved explicitly in `GitHubMigrationResult.error_stage` and durable job state (ADR-004).
- Deterministic branch naming uses `patchpr/api-migration-<run_id>` (derived from `job.id[:8]` in workers or explicit `--branch` override) with remote branch tree inspection (`git ls-remote`) and open PR lookup (`owner:<branch>`) to prevent duplicate pushes or duplicate PRs across crashes/retries.
- Pre-push stale base detection (`StaleBaseCommitError`) aborts push if the remote base branch moved ahead of the verified `base_commit_sha`.

## Alternatives considered

- **Personal access token:** rejected as the production design because it is tied to an individual and can carry broader or longer-lived access than the app installation needs.
- **GitHub App with broad repository/organization permissions:** rejected because the workflow needs only repository metadata, contents, and pull requests.
- **GitHub Actions as the migration engine:** not selected for the initial architecture because PatchPR is responsible for orchestration and must preserve its independent engine/worker boundary.
- **Push changes directly to the default branch:** rejected because customers must review proposed migrations and failures must not corrupt customer branches.

## Consequences

### Positive

- Access is installation-scoped and can be limited to selected repositories.
- Pull-request review remains the customer approval point.
- GitHub API/transport failures are isolated from engine verification failures.
- The workflow can be tested against a dedicated test repository before broader installation.

### Costs and constraints

- GitHub App registration, installation, permission approval, and secret handling are required.
- Git operations and GitHub REST API operations need separate error handling.
- The system must handle token expiry, rate limits, repository-not-found/permission errors, and races where the base branch changes after the run starts.

## Implementation & Verification (v0.7.1)

- **Modules:** [patchpr/integrations/github/client.py](../../patchpr/integrations/github/client.py), [patchpr/integrations/github/clone.py](../../patchpr/integrations/github/clone.py), [patchpr/integrations/github/branches.py](../../patchpr/integrations/github/branches.py), [patchpr/integrations/github/pull_requests.py](../../patchpr/integrations/github/pull_requests.py), [patchpr/integrations/github/runner.py](../../patchpr/integrations/github/runner.py).
- **Test suites:**
  - `tests/test_github_integration.py`: Least-privilege GitHub App RS256 JWT / installation token flow, SSRF/URL validation, shallow clone & push gating, redaction, PR formatting.
  - `tests/test_worker_reliability.py`: Stale base detection (`StaleBaseCommitError`), idempotent branch push recovery, PR-only resume.
  - `tests/integration/test_system_acceptance.py` (`SYS-08`, `SYS-10`): SSRF blocking and GitHub push/PR crash reconciliation without duplicate PR creation.
