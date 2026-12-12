# Changelog

All notable changes to PatchPR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Pre-SaaS remediation after v0.8.0 (`5c4c198`); not released or tagged. Package metadata reads
`0.9.0.dev0`. **Behaviour changes** are marked with ⚠. Most fixes have a regression test that fails
on the code before the fix; tests that only add coverage for behaviour that was already correct are
labelled as such.

### Security
- **API docs off by default (F-5):** ⚠ `/docs`, `/redoc` and `/openapi.json` return 404 unless `PATCHPR_ENABLE_DOCS` is `1`, `true` or `yes`. Tests: `tests/test_tenant_me_and_docs_gate.py`.
- **Tenant credential isolation (F5):**
  - Tenant jobs only ever use their own GitHub App installation's token. `GITHUB_TOKEN` and the platform installation are never substituted.
  - An explicit installation with missing App credentials raises an error instead of falling back to a personal token.
  - ⚠ `POST /tenants` requires a numeric `github_installation_id`; ⚠ `POST /jobs` returns 409 for tenants without one.
  - Tests: `tests/test_tenant_credential_isolation.py`; coverage of clone, push, PR and PR-resume tokens (already correct, no code change): `tests/test_github_credential_paths.py`.
- **Repository ownership (F6):**
  - ⚠ Registration checks that `full_name` and `target_repo` belong to the tenant's installation: 403 if not, 503 if GitHub is unreachable (fail closed).
  - ⚠ The check runs in the worker, not the API: `POST /tenants/{id}/repositories` returns 202 with `verification_status: pending`; the worker marks it `verified` or `rejected`, and only verified repositories accept jobs and webhooks. The API no longer needs or holds the GitHub App private key. Migration `0008` (additive) adds the verification columns; existing rows default to `verified`. Tests: `tests/test_repo_verification.py`.
- **Database connection pool saturation (staging N-1):**
  - More concurrent database users than pooled connections (`PATCHPR_DB_POOL_MAX`, default 10) now wait for a free connection, up to `PATCHPR_DB_POOL_TIMEOUT` seconds (default 30), instead of failing at once with `PoolError`; the API runs synchronous endpoints on up to 40 threads. A wait that times out raises `DatabaseBusyError`, which the API answers with 503 `database_busy` and `Retry-After` (metric `patchpr_db_busy_total`). A failed checkout never keeps a slot.
  - Tests: `tests/test_n1_db_pool_saturation.py`; PostgreSQL: `tests/integration/test_postgres_security_fixes.py`.
- **Bounded retries and persistent token budgets (staging F-4):**
  - ⚠ Every claim, lease recovery included, increments `migration_jobs.attempts`. A job claimed `PATCHPR_JOB_MAX_ATTEMPTS` times (default 3) is failed with stage `retry_limit` instead of being claimed again; `POST /jobs/{id}/retry` returns 409 at the limit. Previously a job that crashed its worker was reclaimed forever.
  - `max_tokens_per_job` now bounds a job's total AI usage across all attempts and retries (`migration_jobs.tokens_used`); previously each claim started a fresh in-memory budget. Each call's worst case is reserved with one atomic, claim-fenced database update and settled to actual use afterwards (refunded when the provider answered with an error). A crash leaves the reservation charged (over-count, never under-count); a worker that lost its lease cannot reserve more. A job whose budget was spent by earlier attempts ends `failed` (stage `token_budget`) without running. The `patchpr_ai_tokens_total` metric counts each claim's own usage once.
  - Migration `0011_job_attempts_and_token_usage` (additive) backfills `attempts` from recorded `job_claimed` events.
  - Tests: `tests/test_f4_retry_and_token_budget.py`; PostgreSQL: `tests/integration/test_postgres_security_fixes.py`.
- **Credentials in `test_cmd` (staging F-3):**
  - ⚠ `POST /jobs` returns 422 when `test_cmd` contains a credential (token formats, URL passwords, `--api-key X` / `--password=X` style flags, `Authorization: Bearer X`); the response does not echo the value. The storage layer refuses it too, for any caller. `test_cmd` runs in a sandbox with no network and no secrets, so it never needs one; previously it was redacted in responses only, but stored raw (and therefore in backups) and written into the pull request description.
  - Migration `0010_redact_stored_test_cmd_credentials` redacts such values in existing rows (data only; rows stay loadable). Copies in older backups are not changed: rotate any credential that was ever put in a test command.
  - Detection is best-effort: an opaque value passed positionally or under an innocuous flag name is not recognised.
  - Tests: `tests/test_f3_test_cmd_secrets.py`.
- **Credentials in request logs (staging F-2):**
  - uvicorn's access log, which wrote full request targets including query strings, is disabled (by the app and with `--no-access-log` in the service image). Each request is logged once as JSON on `patchpr.access`: method, route template, status, duration, client, path without query (matched routes only; length otherwise), and the names of declared query parameters (others as `[other]`); values are never logged.
  - uvicorn's server messages go through the JSON, redacting formatter. Every log line has query strings and fragments stripped from URLs (`?[query removed]`), and `httpx`/`httpcore` request lines (outbound URLs, e.g. signed spec URLs) are no longer logged at INFO.
  - Redaction recognises PatchPR tenant API keys (`ppr_tnt_…`).
  - Tests: `tests/test_f2_access_log.py` (runs the real `uvicorn` command; plain, percent-encoded, malformed and bare-name query strings, credentials in paths).
- **Unregistered GitHub installations (staging F-1):**
  - ⚠ A push that does not come from a tenant (unknown installation, or none) is queued only if its repository is listed in `PATCHPR_WEBHOOK_ROUTES`; otherwise it is ignored (200, `unregistered_installation` / `repository_not_routed`). Previously any signed push was queued as a platform job on the operator's GitHub App and AI credentials.
  - Installation events from a tenant's installation revoke trust: `installation` `deleted` rejects all its repositories, `suspend` returns verified ones to pending (the worker re-verifies), `installation_repositories` `removed` rejects the removed ones. Events for unknown installations change nothing.
  - The worker re-checks ownership when it claims a tenant job, before loading any credential: the tenant must still have the job's installation and a verified repository for it, otherwise the job fails with stage `ownership`.
  - Tests: `tests/test_f1_installation_ownership.py`. Existing webhook and worker tests now register a verified repository or route first (setup only; no assertion changed).
- **Tenant-scoped `delivery_id`:** ⚠ `POST /jobs` idempotency keys are private to the caller. Previously a tenant reusing another tenant's key received that tenant's job. No schema change; keys stored before the upgrade do not match new requests. Tests: `tests/test_delivery_id_tenant_scope.py`.
- **Secrets and AI providers (F8, N1):**
  - Files with sensitive names (`.env*`, keys, credentials) are not used as retry context; context is capped at 8 KB per file and 32 KB in total.
  - Prompts and retry context are content-redacted before every provider call (Groq, Gemini, OpenAI-compatible): token formats, URL and connection-string passwords, values of secret-named assignments, and echoes of values learned from the repository.
  - The AI retry is skipped when the repository secret scan is incomplete (file or size limits).
  - Redaction is best-effort: a secret with no recognisable format or name is not detected.
  - Tests: `tests/test_retry_context_safety.py`, `tests/test_llm_prompt_secret_redaction.py`, `tests/test_prompt_redaction_closure.py`, `tests/test_secret_detection_limits.py`.
- **Secrets in job records and logs:** sandbox output is redacted before truncation; job records, job events, `GET /jobs/{id}`, CLI output, Action logs and step summaries get the same content redaction. Tests: `tests/test_output_redaction.py`.
- **`.env` loading (F11):**
  - ⚠ Only the CLI, the worker and the served API app load `.env`, and only from the working directory (no parent-directory search). Library code never reads one.
  - `--env-file` / `PATCHPR_ENV_FILE` load an explicit, trusted file; a missing explicit file is a usage error.
  - ⚠ The CLI ignores `./.env` when the working directory is inside `--repo`, and never takes endpoint, sandbox or allowlist settings (`PATCHPR_BASE_URL`, `OPENAI_BASE_URL`, `PATCHPR_SANDBOX_*`, `PATCHPR_TARGET_PYTHON`, `PATCHPR_ALLOWED_*`) from an implicit `./.env`. `patchpr action-run` reads no implicit `.env`.
  - Tests: `tests/test_dotenv_loading.py`, `tests/test_dotenv_policy.py`.
- **Local sandbox mode** is documented as not an isolation boundary: repository code runs with the user's real `HOME`, files and network (README, SECURITY.md).

- **Shared rate limits:** ⚠ API and webhook rate limits are counted in the database (migration `0009`, table `rate_limit_counters`), so they hold across API replicas; `PATCHPR_RATE_LIMIT_BACKEND=memory` restores per-process counters. A store failure returns 503. Tests: `tests/test_shared_rate_limit.py`.
- **Tenant cost and sandbox limits:** ⚠ `max_tokens_per_job` is enforced on every AI call of a tenant job (retries and fallbacks included; exhausted budget ends `needs_review`, stage `token_budget`). ⚠ Workers refuse tenant jobs unless running in the Docker sandbox. Tests: `tests/test_token_budget_and_tenant_sandbox.py`.

### Fixed
- **Token budget with reasoning models (Staging Milestone 2, Finding B):** ⚠ calls to reasoning models (`openai/gpt-oss-*`, `qwen/qwen3*`) are sent only when the job budget leaves prompt + 2048 output tokens (other models: 256); otherwise the job stops at stage `token_budget` with no provider call. A budget-clamped Groq request rejected with "max completion tokens reached" also ends as `token_budget` instead of `migration` (the reservation is refunded, as for other provider errors). Tests: `tests/test_m2_finding_b_reasoning_budget.py`.
- **Locator: renamed imports (L-1):** calls through `from mod import func as f` (Python) and `import { func as f }` (TS/JS) are located. Tests: `tests/test_differ_locator_accuracy.py`.
- **`examples/live_demo` (E-1):** v2 is now a deterministic breaking change (same `operationId`, no inferred renames), so the demo can be migrated unattended; the inferred-move review case remains as a unit test.
- **Staging teardown (H-1):** `deploy/staging/down.sh` and `checks.py` remove the restore helper with its anonymous volume (`docker rm -fv`).
- **Atomic apply (F7, N3):** `--apply` is all-or-nothing, and failed writes are rolled back. Tests: `tests/test_atomic_apply.py`.
- **Verification correctness (F1):**
  - ⚠ Zero-edit and comment- or whitespace-only patches are `needs_review` (`no_effective_change`), not `verified`.
  - ⚠ `verified` requires every auto-migratable change the locator matched to code to be covered by an effective edit in one of its targets; otherwise `needs_review` (`incomplete_change_coverage`). Changes that matched no code are reported in the output.
  - Tests: `tests/test_verification_statuses.py`, `tests/test_change_coverage.py`.
- **Job statuses and exit codes (F9, N2):**
  - ⚠ New `no_changes` and `no_impact` job statuses. Migration `0007` reclassifies existing rows from their recorded event outcome (checked against rows produced by the real v0.8.0 worker).
  - ⚠ Auth, spec-fetch, clone and sandbox-preflight failures are `failed`.
  - ⚠ CLI exit codes: 3 = needs review, 4 = no impact (previously 1 and 0).
  - ⚠ The GitHub Action exits like the CLI; `NO_IMPACT` fails the step unless `allow-no-impact: "true"`. Tests: `tests/test_action_exit_codes.py`.
- **Strict differ (F2):** ⚠ endpoint moves and method changes not matched by `operationId`, every field rename, and changes derived from them are `requires_review`.
- **Differ edge cases:** a pure path-parameter rename (`/users/{id}` -> `/users/{userId}`) is no longer reported as a moved endpoint; ⚠ a success status replaced (`200` -> `201`) is reported for review instead of being ignored, and ambiguous multi-status replacements are not paired. Tests: `tests/test_differ_edge_cases.py`.
- **Locator (F3):** callers are traced by what a symbol is (no more `cfg.get` false positives), and real data models are required. Tests: `tests/test_differ_locator_accuracy.py`.
- **Prompt (F4):** no demo-fixture identifiers in the patch prompt.
- **Worker dependencies (F10):** the worker explicitly passes `allow_dependency_install=False`, and review reasons explain it. Installation stays disabled; see `docs/security/dependency_installation.md`. Tests: `tests/test_worker_deps_and_limits.py`.
- **Documentation (F13):**
  - Added `api_worker_architecture.md` and `live_integration_testing.md`; updated the support matrix (review-only runs, coverage gate, status replacement), ADR statuses, ADR-003 (API holds the App key) and ADR-004 (`delivery_id` scope).
  - The README Action example pins a commit SHA: the documented exit codes and inputs are not in any published tag yet.

### Added
- **`GET /tenants/me`:** a tenant `ppr_tnt_` key reads its own tenant metadata (id, name, slug, installation, limits, created_at; never the key or its hash), for a UI backend. Invalid, missing or deleted keys get 401; the admin key gets 403. Tests: `tests/test_tenant_me_and_docs_gate.py`.
- **JavaScript support:** `.js`, `.jsx`, `.mjs` and `.cjs` are parsed, with endpoint detection, caller tracing, ESM, CommonJS and JSX.
- **URL detection:** URL constants and `+`/f-string/template URL building are resolved.
- **Configurable limits (F12):** `PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS`, `PATCHPR_DOCKER_MEMORY_MB`, `PATCHPR_DOCKER_CPUS`, `PATCHPR_DOCKER_PIDS_LIMIT`. All are range-checked and fail closed.
- **Action input** `allow-no-impact`; CLI and worker option `--env-file`.
- **Deployment:** `docker/Dockerfile.service` (API and worker, non-root UID 10010), `deploy/compose.yaml` staging stack (PostgreSQL, API, worker; API holds no GitHub App key), `.dockerignore`, and `docs/deployment.md`. The worker refuses to start in Docker mode when `TMPDIR` is unusable, since workspaces would otherwise silently land where the Docker daemon cannot see them. Schema migrations are serialized across processes with a PostgreSQL advisory lock.
- **Observability:** JSON logs with content redaction (`PATCHPR_LOG_FORMAT`, `PATCHPR_LOG_LEVEL`) for the API server and worker; Prometheus `/metrics` on the API and on the worker (`--metrics-port`), off unless `PATCHPR_METRICS_TOKEN` is set and then bearer-protected. Counters: HTTP requests and latency per route template, jobs by status and tenant, AI tokens per tenant, repository verifications, rate-limit rejections, jobs in progress. Tests: `tests/test_observability.py`.

## [0.8.0] - 2026-12-04

### Added
- **GitHub Action (`action.yml`, `patchpr/integrations/github/action_entrypoint.py`):** Companion composite action with an isolated entrypoint, outputs (`outcome`, `changes-count`, `edits-applied`, `pr-url`, `pr-number`, `migration-branch`) and a Markdown step summary.
- **Multi-tenant BYOK API (Milestone 3A):** Tenants, tenant repositories, write-only provider keys with envelope encryption (`PATCHPR_MASTER_KEY`, migration `0006`), per-installation webhooks, and data purge.

### Note
- The `v0.8.0` tag's package metadata still reported `0.7.1`; the version is synced to `0.8.0` on `remediation/pre-saas`.

## [0.7.1] - 2026-11-30

### Added & Fixed
- **Deterministic Run Branch & Crash Reconciliation (`patchpr/jobs/worker.py`, `patchpr/integrations/github/runner.py`, `patchpr/integrations/github/branches.py`, `patchpr/integrations/github/pull_requests.py`):** Passed `run_id=job.id` to derive deterministic migration branches (`patchpr/api-migration-{job.id[:8]}`) and ensured recovery workers detect already-pushed remote branches (`git ls-remote`) and open PRs (`owner:<branch>`) without duplicating pushes or pull requests (`SYS-10`).
- **Dependency Install Network Policy Enforcement (`patchpr/sandbox/workspace.py`):** Extended `validate_dependency_manifests()` to block private/loopback/link-local/metadata URLs and custom index/proxy overrides in `.npmrc`, `package.json`, `package-lock.json` (`resolved` URLs), `pip.conf`/`pip.ini`, and `pyproject.toml`, routing non-compliant repositories to `NEEDS_REVIEW` (`dependency_prep_incomplete`) (`SYS-07`).
- **Fail-Closed Mid-Worker Docker Unavailability (`patchpr/models.py`, `patchpr/sandbox/executor.py`, `patchpr/integrations/github/runner.py`, `patchpr/jobs/worker.py`):** Introduced `SandboxUnavailableError` and guaranteed that Docker daemon/container execution failures mid-worker transition jobs to `failed` (`error_stage="sandbox"`) with zero silent fallback to `--sandbox local` (`SYS-09`).
- **Pre-SaaS System Acceptance Suite (`tests/integration/test_system_acceptance.py`):** Added failure-injection tests `SYS-01` through `SYS-10` covering concurrent lease races, crashed worker reclaim, webhook replay idempotency, untrusted patch/test-tampering rejection, runaway process/output/quota bounds, partial monorepo failure fail-closed guarantees, dependency network isolation, SSRF/external `$ref` blocking, Docker unavailability fail-closed behavior, and GitHub PR crash reconciliation.
- **PR-Gated CI & Documentation Release Sync (`.github/workflows/ci.yml`, `docs/architecture/`, `LICENSE`, `README.md`):** Enabled `standard-tests`, `package-install-test`, `docker-integration`, and `postgres-integration` on every push/PR; upgraded `live-external` with real Docker PR execution (`dry_run` input) and automatic PR/branch cleanup; updated `ADR-001` through `ADR-005` to `Implemented (Verified in v0.7.1)`; and added the Customer CLI & Agent Skill Execution Grant to `LICENSE`.

## [0.7.0] - 2026-11-30

### Added
- **Expanded OpenAPI 3.0/3.1 Differ & Escalation Matrix (`patchpr/models.py`, `patchpr/differ.py`, `patchpr/pipeline.py`, `docs/architecture/openapi_support_matrix.md`):** Added 10 new `ChangeType` detectors (`PARAMETER_REMOVED`, `PARAMETER_TYPE_CHANGED`, `ENUM_VALUE_REMOVED`, `RESPONSE_STATUS_REMOVED`, `REQUEST_MEDIA_TYPE_REMOVED`, `RESPONSE_MEDIA_TYPE_REMOVED`, `REQUEST_BODY_REQUIRED_CHANGED`, `SECURITY_REQUIREMENT_ADDED`, `CONSTRAINT_TIGHTENED`, `UNSUPPORTED_OR_AMBIGUOUS_CHANGE`), expanded HTTP method coverage (`HEAD`, `OPTIONS`, `TRACE`), `requires_review=True` escalation for external `$ref`s and narrowed multi-branch `oneOf`/`anyOf` compositions, and documented the complete support matrix.
- **Deterministic AI Patch Safety Policies (`patchpr/patcher.py`, `patchpr/verifier.py`):** Added `validate_patch_policy()` enforcing file/line budgets, forbidden/sensitive path denials (`.github/`, `Dockerfile*`, `docker-compose*`, lockfiles, `.env*`, `*.pem`, `*.key`, non-target files), AST target region overlap (`+/- 5` lines or top import section), and test-assertion weakening guards (`[POLICY VIOLATION]`).
- **Root + Subproject Monorepo Verification (`patchpr/verifier.py`):** Extended `detect_verifiers()` to discover depth-1 and depth-2 subprojects alongside root-level suites, deduplicated by `(resolved_cwd, command)`.
- **Repository Verification Profiles & End-to-End `test_cmd` Propagation (`patchpr/models.py`, `patchpr/api/routes/jobs.py`, `patchpr/storage/migrations.py`, `patchpr/storage/repositories.py`, `patchpr/jobs/worker.py`, `patchpr/integrations/github/runner.py`, `patchpr/verifier.py`):** Added optional `.patchpr.yaml`/`.patchpr.yml` support and end-to-end `test_cmd` DB column (`0005_job_test_cmd`) and API/worker propagation gated against a strict runner allowlist and shell-injection rejection (`invalid_verification_profile` -> `NEEDS_REVIEW`).
- **Isolated Lockfile & Containerized Dependency Preparation (`patchpr/sandbox/workspace.py`, `patchpr/sandbox/executor.py`, `patchpr/integrations/github/clone.py`):** Required `package-lock.json` for `npm ci` and strict `==` pinning in `requirements.txt` (rejecting VCS/URL/local paths with `dependency_prep_incomplete` -> `NEEDS_REVIEW`), and executed dependency fetching inside an ephemeral unprivileged Docker container before `--network=none` offline verification in `docker` mode.

## [0.6.2] - 2026-11-29

### Added
- **Resource & Workspace Disk Quotas (`patchpr/sandbox/workspace.py`, `patchpr/integrations/github/clone.py`, `patchpr/verifier.py`, `patchpr/jobs/worker.py`):** Added `WorkspaceQuotaExceededError` and `enforce_workspace_quotas()` (`PATCHPR_MAX_REPO_BYTES`, `PATCHPR_MAX_FILE_COUNT`, `PATCHPR_MAX_WORKSPACE_BYTES`), shallow single-branch cloning (`--depth 1 --single-branch --no-tags`), pre/post verification quota gating (`NEEDS_REVIEW`, `quota_exceeded`), and bounded `PATCHPR_WORKER_CONCURRENCY` worker execution.
- **Explicit Dependency Preparation Support Policy (`patchpr/models.py`, `patchpr/sandbox/workspace.py`, `patchpr/integrations/github/clone.py`, `patchpr/verifier.py`):** Added `DependencyPrepResult`, explicit policy enforcement for standard Python (`requirements.txt`, `pyproject.toml`) and Node/TS (`package-lock.json`, `package.json`) layouts, and `NEEDS_REVIEW` + `dependency_preparation` `CheckResult` reporting for unsupported managers or failed/incomplete `--ignore-scripts` / `--only-binary=:all:` installs.
- **PostgreSQL Connection Pool, Versioned Schema Migrations, Readiness & Cursor Pagination (`patchpr/storage/database.py`, `patchpr/storage/migrations.py`, `patchpr/storage/repositories.py`, `patchpr/api/app.py`, `patchpr/api/routes/jobs.py`):** Added `psycopg2.pool.ThreadedConnectionPool` (`PATCHPR_DB_POOL_MAX`), transactional `schema_migrations` (`0001`–`0003`), `GET /health/ready` readiness probe (`200` / `503`), and Base64 `(created_at, id)` cursor pagination on `GET /jobs`.

### Changed
- **Proprietary Licensing:** Updated `pyproject.toml`, `README.md`, and `LICENSE` to Proprietary / All Rights Reserved (`v0.6.2`).

## [0.6.1] - 2026-11-29

### Fixed
- **Postgres Live Test Isolation & DB Safety Guards (`tests/integration/test_postgres_live.py`):** Removed global `DELETE FROM migration_jobs` cleanup, added fail-closed checks refusing runs when `PATCHPR_TEST_DATABASE_URL` matches `DATABASE_URL` or targets a non-`test` database without `PATCHPR_CONFIRM_DISPOSABLE_TEST_DB=1`, and isolated execution inside a disposable per-run PostgreSQL schema (`CREATE SCHEMA patchpr_test_<run_tag>` / `DROP SCHEMA ... CASCADE`).
- **Immutable Spec Snapshot Replay (`patchpr/storage/repositories.py`, `patchpr/jobs/worker.py`, `patchpr/integrations/github/runner.py`):** Prevented `record_spec_provenance()` and job transitions from overwriting recorded SHA-256 spec hashes (`SpecProvenanceMismatchError`), replayed stored `spec_snapshots` with SHA-256 verification on retries without re-fetching mutable URLs, and failed closed (`needs_review` at `spec_provenance`) when a >5 MB spec without a stored snapshot mutates remotely.

### Security
- **SSRF DNS-Rebinding, Port & Proxy Hardening (`patchpr/integrations/github/client.py`):** Restricted spec fetches to HTTPS port `443` by default (configurable via `PATCHPR_ALLOWED_SPEC_PORTS`), enforced `trust_env=False` on SSRF-protected spec-fetching `httpx.Client` instances to block ambient proxy bypass, and eliminated DNS-rebinding TOCTOU by returning the validated public IPv4 from `validate_external_https_url()` and pinning TCP connections directly to that IP with `Host` and TLS `sni_hostname` headers across every redirect hop.

## [0.6.0] - 2026-11-29

### Added
- **Hardening Sprint H1 (API, SSRF & Git Security):** Fail-closed Bearer token auth (`PATCHPR_API_KEY`), in-memory sliding-window rate limiting (`429`), streaming request body size caps (`413`), HTTPS-only SSRF validation with DNS private/metadata IP blocking and 15 MB spec cap, ephemeral `GIT_ASKPASS` credential isolation, and explicit approved-file git staging.
- **Hardening Sprint H2 (Worker Reliability & Docker-Default Automation):** Fail-closed `docker` sandbox default for `github-pr` and `patchpr-worker`, pinned `docker/Dockerfile.sandbox` versions, background worker lease heartbeat renewal and pre-push/pre-PR lease fencing, idempotent remote branch checks, and `POST /jobs/{id}/retry` verified-stage resume.
- **Hardening Sprint H3 (Outcomes, Provenance, Benchmarks & CI):** Explicit `MigrationOutcome` and `CheckResult` reporting (with strict `NEEDS_REVIEW` when no test/typecheck harness is detected), SHA-256 spec provenance on `MigrationResult` and `migration_jobs`, content-addressed `spec_snapshots` table (5 MB body cap) with idempotent SQLite/Postgres schema upgrades, opt-in `docker_live` and `postgres_live` suites, deterministic demo benchmarks, and `.github/workflows/ci.yml`.
- **Hardening Sprint H4 (Packaging & Docs):** Single-source `__version__ = "0.6.0"`, console scripts (`patchpr`, `patchpr-worker`), modular optional extras (`gemini`, `github`, `server`, `postgres`, `all`, `dev`) with lazy imports, and production repository documentation (`README.md`, `.env.example`, `CHANGELOG.md`, `SECURITY.md`, `LICENSE`).

## [0.5.0] - 2026-11-28

### Added
- Hardened ADR-002 Docker container sandbox executor (`patchpr/sandbox/` and `docker/Dockerfile.sandbox`) enforcing `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, unprivileged UID/GID `10001:10001`, CPU/memory/PID caps, output truncation/redaction, and timeout container cleanup.
- `--sandbox local|docker` CLI option and `PATCHPR_SANDBOX_MODE` configuration.

## [0.4.0] - 2026-11-27

### Added
- Milestone 2C FastAPI webhook gateway (`POST /webhooks/github`, `GET /health`, `/jobs` inspection API) with constant-time HMAC-SHA256 verification and `X-GitHub-Delivery` deduplication.
- Persistent PostgreSQL (Neon) and SQLite storage (`webhook_deliveries`, `migration_jobs`, `job_events`, `pull_requests`), `FOR UPDATE SKIP LOCKED` job queue, expired lease recovery, and standalone worker CLI.

## [0.3.0] - 2026-11-26

### Added
- Milestone 2B GitHub App integration (`patchpr/integrations/github/`) with RS256 JWT minting, short-lived installation token exchange, disposable workspace cloning (`git -4`), migration branch creation, verified-only push gating, and pull request creation.
- Programmatic `patchpr/pipeline.py` entry point enforcing ADR-001 engine independence.

## [0.2.0] - 2026-11-24

### Added
- Milestone 2A OpenAPI 3.1 support (`allOf`, nullable unions), cyclic `$ref` protection, and Stripe-scale breaking change diffing.
- Groq primary (`openai/gpt-oss-120b` / `openai/gpt-oss-20b`) and Gemini Flash fallback with IPv4 transport, bottom-up 3-tier dependency ordering, monorepo verification, path containment, and sandbox environment allowlisting.

## [0.1.0] - 2026-11-17

### Added
- Milestone 1 deterministic OpenAPI 3.0 differ, Tree-sitter Python & TypeScript AST call-site locator, constrained search/replace patcher, temporary-directory verification sandbox, and initial `patchpr` CLI.
