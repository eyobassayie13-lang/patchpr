# ADR-003: GitHub Integration and Repository Permissions

- **Status:** Accepted
- **Date:** 2026-11-25
- **Decision owners:** PatchPR maintainers
- **Related milestone:** 2B
- **Related ADRs:** ADR-001, ADR-002, ADR-004

## Context

Milestone 2B adds the GitHub PR Automator. The architecture blueprint specifies GitHub App authentication with least-privilege permissions, repository clone/fetch, migration branch creation, invocation of the existing engine in an isolated workspace, pushing only verified changes, and pull-request creation.

As of v0.2.0, the repository does not yet contain GitHub integration modules or GitHub credentials handling. The engine itself is a standalone Python package and should remain independent of GitHub.

PatchPR must not write unverified changes to a customer's default branch. It must also distinguish a successful migration from a successful GitHub push or pull-request operation.

## Decision

Use a **GitHub App** for repository access. Use short-lived installation access tokens scoped to the installation and repositories involved. Do not use a developer's personal access token as the production authentication model.

### Permissions

Request only the permissions required by the initial workflow:

- **Metadata: read** — identify repositories and installation context.
- **Contents: read and write** — clone/fetch source and push a dedicated migration branch.
- **Pull requests: read and write** — inspect/create the pull request and avoid unnecessary duplicates where the flow can identify an existing run.

Do not request administration, workflow, secrets, checks, issues, organization-membership, or other permissions unless a later feature demonstrates a concrete requirement and the permission change is reviewed. Webhook event subscriptions and webhook secret handling are addressed by ADR-004 for Milestone 2C.

### Credentials

- Store the GitHub App private key in deployment secret storage or an equivalently protected local development secret source; never commit it.
- Generate installation tokens just in time and keep their lifetime short.
- Keep tokens in memory or a narrowly scoped credential helper for the Git operation that needs them.
- Do not persist tokens in job records, logs, `.git/config`, branch names, PR descriptions, or subprocess environments used for repository verification.
- Redact authenticated clone URLs and authorization headers from logs and error messages.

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

A verified migration is not equivalent to a created PR. Keep enough structured information to report the failure stage accurately. Durable job-state persistence is deferred to ADR-004/Milestone 2C.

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

## Acceptance criteria

- A test GitHub App installation can clone a selected test repository using least-privilege permissions.
- A run creates and pushes a separate migration branch without modifying the base branch.
- A failed or incomplete verification produces no push and no pull request.
- A verified non-empty diff can be pushed and opened as a pull request.
- GitHub credentials are absent from verifier subprocess environments, logs, and committed repository files.
- Push failure and PR-creation failure are reported separately from migration/verification outcomes.
