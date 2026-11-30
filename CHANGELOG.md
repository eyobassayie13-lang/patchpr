# Changelog

All notable changes to PatchPR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
