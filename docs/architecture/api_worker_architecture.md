# API & Worker Architecture

How the FastAPI gateway (`patchpr/api/`), the durable job queue (`patchpr/storage/`,
`patchpr/jobs/`) and the GitHub runner (`patchpr/integrations/github/runner.py`) fit together.
Decisions are recorded in ADR-002 to ADR-004. This page describes the implemented behaviour.

## Processes

| Process | Entry point | Loads `.env` | Needs |
|---|---|---|---|
| API server | `uvicorn patchpr.api.app:app` | yes, from the working directory, when `app` is first accessed | `PATCHPR_API_KEY`, `GITHUB_WEBHOOK_SECRET`, database, `PATCHPR_MASTER_KEY` (BYOK), **GitHub App ID + private key** (repository ownership checks) |
| Worker | `patchpr-worker` | yes, from the working directory | database, Docker, GitHub App ID + private key, `PATCHPR_MASTER_KEY` |
| CLI | `patchpr ...` | yes, from the working directory | as used |

Library code (`run_pipeline`, `resolve_github_token`, `create_app`, the engine modules) never
reads a `.env` file. Programs embedding PatchPR load their own environment.
`PYTHON_DOTENV_DISABLED=1` turns entry-point loading off (the test suite sets it).

## Tenancy and GitHub credentials

- A tenant is created by the platform admin and **must** have a numeric
  `github_installation_id` (`POST /tenants`, otherwise 422). Non-admin keys get 403 before the
  body is validated.
- Tenant jobs only ever use an installation access token minted for **that tenant's**
  installation. `GITHUB_TOKEN` and the platform `GITHUB_APP_INSTALLATION_ID` are never used for
  them. This is enforced in three places:
  1. API: `POST /jobs` for a tenant without an installation returns 409
     `tenant_github_installation_required`.
  2. Worker: a tenant job without an installation fails at stage `auth` before any credential
     or the runner is used, and tenant jobs are run with `require_installation=True`.
  3. Runner and `resolve_github_token(strict_installation=True)`: with an installation ID, the
     token is minted for exactly that installation; caller-supplied tokens are ignored, and
     missing App credentials raise an error instead of falling back to a personal token.
- Repository registration (`POST /tenants/{id}/repositories`) checks that both `full_name`
  and `target_repo` are accessible to the tenant's installation
  (`GET /installation/repositories` with the installation token, paginated, fail closed):

  | Case | Response |
  |---|---|
  | Repo not in the installation | 403 `repository_not_in_installation` |
  | Tenant has no installation | 409 `tenant_github_installation_required` |
  | GitHub unreachable | 503 `repository_access_check_unavailable` |

  Tests inject `create_app(repo_access_verifier=...)`.

## Job lifecycle

`pending/queued -> running -> one terminal state`, with a per-claim fencing token
(`claim_token`) and lease heartbeats.

| Job status | Meaning | Retry |
|---|---|---|
| `verified` | Checks ran and passed **and** the patch changed code | - |
| `pr_created` | Verified and a pull request exists | - |
| `no_changes` | The specs did not differ; nothing to migrate | - |
| `no_impact` | The API changed, but no affected code was located | yes |
| `needs_review` | A person must decide (inferred changes, failed or skipped checks, no effective edit, dependency checks that could not run, ...) | yes |
| `failed` | Infrastructure failure: `auth`, `spec_fetch`, `clone`, `sandbox` preflight, push/PR errors, lease loss | yes |

The runner reports the same outcomes as `GitHubRunStatus` (`NO_CHANGES`, `NO_IMPACT`,
`FAILED`, `NEEDS_REVIEW`, `VERIFIED_DRY_RUN`, `PR_CREATED`, ...). Migration
`0007_no_changes_no_impact_statuses` reclassified historical jobs from their recorded event
outcome; job events are append-only and were not modified.

### What "verified" means

A run is `verified` only if all of the following hold:

1. Every detected change is deterministic. Inferred endpoint moves (no matching
   `operationId`), inferred method changes, field renames, and changes derived from them are
   `requires_review`.
2. A real test/typecheck harness ran and every check passed.
3. The applied edits change code. Zero edits, or comment/whitespace-only edits, end
   `needs_review` with the `no_effective_change` check.

Applying to a repository (`--apply`, or the PR branch) is all-or-nothing. If any edit cannot
be applied, no file is changed.

## Worker sandbox and limits

Worker jobs run in the Docker sandbox. Dependency installation is **disabled** for worker
jobs; see [dependency installation policy](../security/dependency_installation.md).

| Variable | Default | Allowed |
|---|---|---|
| `PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS` | 60 | 1-3600 (also bounded by `PATCHPR_MAX_WORKSPACE_LIFETIME_SECONDS`) |
| `PATCHPR_DOCKER_MEMORY_MB` | 512 (swap = memory) | 64-32768 |
| `PATCHPR_DOCKER_CPUS` | 1.0 | 0.1-16 |
| `PATCHPR_DOCKER_PIDS_LIMIT` | 128 | 16-4096 |
| `PATCHPR_MAX_WORKSPACE_MB` | 128 (workspace tmpfs) | positive |

Invalid or out-of-range values are rejected, never clamped: the run fails at sandbox
preflight (`failed`, stage `sandbox`) before cloning.

## AI retry context

When a verification attempt fails, the retry prompt may include repository files named in the
failure output. Sensitive files are never included:
- `.env*`, keys, lockfiles and CI configuration;
- names containing secret, credential, password, token, api_key or private_key;
- `settings.py` and `local_settings.py`.

Each file is capped at 8 KB and the total at 32 KB, and secret values and assignments are
redacted.
