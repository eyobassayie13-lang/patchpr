# API & Worker Architecture

How the FastAPI gateway (`patchpr/api/`), the durable job queue (`patchpr/storage/`,
`patchpr/jobs/`) and the GitHub runner (`patchpr/integrations/github/runner.py`) fit together.
Decisions are recorded in ADR-002 to ADR-004. This page describes the implemented behaviour.

## Processes

| Process | Entry point | Loads `.env` | Needs |
|---|---|---|---|
| API server | `uvicorn patchpr.api.app:app` | `PATCHPR_ENV_FILE`, else `./.env` in the working directory, when `app` is first accessed | `PATCHPR_API_KEY`, `GITHUB_WEBHOOK_SECRET`, database, `PATCHPR_MASTER_KEY` (BYOK). **No GitHub App key**: do not give it one |
| Worker | `patchpr-worker` | `--env-file`/`PATCHPR_ENV_FILE`, else `./.env` in the working directory | database, Docker, GitHub App ID + private key, `PATCHPR_MASTER_KEY` |
| CLI | `patchpr run`/`github-pr` | `--env-file`/`PATCHPR_ENV_FILE`, else `./.env` in the working directory, with restrictions (below) | as used |
| GitHub Action | `action.yml` / `patchpr action-run` | only an explicit `PATCHPR_ENV_FILE`/`--env-file`; never the checkout's `.env` | provider key, `GITHUB_TOKEN` |

`.env` policy (`patchpr/env.py`):

- Parent directories are never searched, so a checkout cannot plant a `.env` above the
  directory PatchPR is started from.
- An explicit file (`--env-file`, `PATCHPR_ENV_FILE`) is the operator's configuration and is
  trusted fully. A missing explicit file is a usage error (exit 2).
- The API server and worker read `./.env` from their working directory: run them from the
  deployment directory the operator controls, never from a customer checkout.
- The CLI skips `./.env` when the working directory is inside `--repo`, and never takes
  `PATCHPR_BASE_URL`, `OPENAI_BASE_URL`, `PATCHPR_SANDBOX_MODE`, `PATCHPR_SANDBOX_IMAGE`,
  `PATCHPR_TARGET_PYTHON` or `PATCHPR_ALLOWED_*` from an implicit `./.env` (it prints the
  ignored names, never values). Set those in the environment or an explicit env file.
- Variables already in the process environment always win.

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
- Repository registration (`POST /tenants/{id}/repositories`) is asynchronous. The API stores
  the registration as `pending` (202) and never contacts GitHub; it holds no App key. The
  worker's `RepositoryOwnershipVerifier` checks each pending registration with a token for the
  tenant's own installation (`GET /installation/repositories`, paginated) and records the result:

  | Case | Result (`verification_status`, visible in `GET .../repositories`) |
  |---|---|
  | `full_name` and `target_repo` both in the installation | `verified` |
  | Either repo not in the installation | `rejected` (`verification_error` says why) |
  | Tenant has no installation | 409 `tenant_github_installation_required` at registration; `rejected` for legacy rows |
  | GitHub unreachable | stays `pending`, error recorded, retried after 60 s |

  Jobs (`POST /jobs`) and webhooks are accepted only for `verified` repositories. Rows registered
  before migration `0008` were checked synchronously and default to `verified`.

  Trust is withdrawn by signed GitHub events from the tenant's installation: `installation`
  `deleted` → all its repositories `rejected`; `suspend` → `verified` ones back to `pending`
  (re-verified by the worker); `installation_repositories` `removed` → those repositories
  `rejected`. When the worker claims a tenant job it re-checks, before loading any credential, that
  the tenant still has the job's installation and a `verified` repository for it; otherwise the job
  fails with stage `ownership`.

  Pushes that come from no tenant are queued only for repositories listed in
  `PATCHPR_WEBHOOK_ROUTES` (they run on the platform's own credentials); all others are ignored.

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
| `failed` | Infrastructure failure: `auth`, `spec_fetch`, `clone`, `sandbox` preflight, push/PR errors, lease loss; `ownership` (tenant no longer owns the repository); `retry_limit` (claimed `PATCHPR_JOB_MAX_ATTEMPTS` times); `token_budget` (spent before the job started) | yes, until the retry limit |

Every claim increments `attempts`, including the recovery of an expired lease, so a job that
keeps crashing its worker stops after `PATCHPR_JOB_MAX_ATTEMPTS` claims (default 3).
`tokens_used` persists the job's AI usage across attempts; retries never reset it.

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
