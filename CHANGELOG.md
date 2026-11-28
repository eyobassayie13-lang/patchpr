# Changelog

All notable changes to PatchPR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
