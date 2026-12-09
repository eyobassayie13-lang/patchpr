# PatchPR Architecture Decision Records

These ADRs are based on the [PatchPR System Architecture Blueprint](system_architecture_blueprint.md) and document the accepted and implemented architecture through **v0.7.1** (Core Migration Engine, GitHub PR Automator, FastAPI Webhook Gateway, Durable Worker Queue, Hardened Docker Sandbox, and Pre-SaaS Hardening).

## Decision index

| ADR | Decision | Status | Primary Implementation & Verification |
|---|---|---|---|
| [ADR-001](ADR-001-modular-monolith-and-engine-boundaries.md) | Modular monolith and migration-engine boundaries | Implemented (v0.8.0 + unreleased remediation) | `patchpr/pipeline.py`, `patchpr/differ.py`, `patchpr/locator.py`, `patchpr/patcher.py`, `patchpr/verifier.py`, `patchpr/cli.py`, `tests/test_jobs_and_storage.py`, `tests/test_differ.py`, `tests/test_locator.py` |
| [ADR-002](ADR-002-worker-execution-and-sandbox-security.md) | Worker execution and sandbox security | Implemented (v0.8.0 + unreleased remediation) | `patchpr/sandbox/executor.py`, `patchpr/sandbox/workspace.py`, `patchpr/verifier.py`, `docker/Dockerfile.sandbox`, `tests/test_docker_sandbox.py`, `tests/test_security_boundaries.py`, `tests/test_verification_profiles_and_deps.py`, `tests/integration/test_docker_live.py`, `tests/integration/test_system_acceptance.py` |
| [ADR-003](ADR-003-github-integration-and-permissions.md) | GitHub App integration and repository permissions | Implemented (v0.8.0 + unreleased remediation) | `patchpr/integrations/github/client.py`, `patchpr/integrations/github/clone.py`, `patchpr/integrations/github/branches.py`, `patchpr/integrations/github/pull_requests.py`, `patchpr/integrations/github/runner.py`, `tests/test_github_integration.py`, `tests/test_worker_reliability.py`, `tests/integration/test_system_acceptance.py` |
| [ADR-004](ADR-004-job-lifecycle-and-webhook-idempotency.md) | Job lifecycle, persistence, and webhook idempotency | Implemented (v0.8.0 + unreleased remediation) | `patchpr/api/app.py`, `patchpr/api/routes/`, `patchpr/api/security/`, `patchpr/storage/`, `patchpr/jobs/`, `tests/test_webhooks_api.py`, `tests/test_api_security.py`, `tests/test_jobs_and_storage.py`, `tests/test_worker_reliability.py`, `tests/integration/test_postgres_live.py`, `tests/integration/test_system_acceptance.py` |
| [ADR-005](ADR-005-ai-provider-abstraction-and-patch-contract.md) | AI provider abstraction and structured patch contract | Implemented (v0.8.0 + unreleased remediation) | `patchpr/models.py`, `patchpr/patcher.py`, `patchpr/verifier.py`, `tests/test_patcher_and_cli.py`, `tests/test_patch_policies.py`, `tests/test_packaging.py` |

## Architecture Summary (v0.7.1; see CHANGELOG for v0.8.0 and unreleased changes)

- **Core Migration Engine (`patchpr/pipeline.py`, `differ.py`, `locator.py`, `patcher.py`, `verifier.py`):** Executes independently via CLI (`patchpr run` / `patchpr diff` / `patchpr locate`) or Python API with zero FastAPI, SQLite/PostgreSQL, or GitHub SDK runtime dependencies.
- **GitHub PR Automator (`patchpr/integrations/github/`):** Authenticates via least-privilege GitHub App installation tokens, performs shallow single-branch IPv4 clones with SSRF/URL validation and disk quotas, runs isolated verification, pushes verified deterministic branches (`patchpr/api-migration-<run_id>`), and opens or reconciles idempotent pull requests.
- **Webhook Gateway & Durable Worker (`patchpr/api/`, `patchpr/storage/`, `patchpr/jobs/`):** Verifies HMAC-SHA256 webhook signatures, deduplicates `X-GitHub-Delivery` keys, persists versioned SQLite/PostgreSQL migrations and keyset-paginated jobs, enforces per-claim UUID fencing tokens (`claim_token`) with lease expiry checks, and fails closed when Docker or safety policies abort execution.
- **Supporting Specifications:** [OpenAPI Support Matrix](openapi_support_matrix.md), [API & Worker Architecture](api_worker_architecture.md), and [Live Integration Testing Guide](live_integration_testing.md).
- **Security policies:** [Dependency installation policy](../security/dependency_installation.md).
