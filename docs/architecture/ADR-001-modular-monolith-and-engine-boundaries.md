# ADR-001: Modular Monolith and Engine Boundaries

- **Status:** Implemented (verified in v0.7.1 and v0.8.0; amended by unreleased post-v0.8.0 remediation, see CHANGELOG `[Unreleased]`)
- **Date:** 2026-11-25 (Modernized 2026-11-30)
- **Decision owners:** PatchPR maintainers
- **Related milestones:** 2A, 2B, 2C, Pre-SaaS Hardening (`v0.7.1`)
- **Related ADRs:** ADR-002, ADR-003, ADR-004, ADR-005

## Context

PatchPR provides a standalone Python migration engine and CLI alongside GitHub PR automation, an isolated sandbox executor, and a FastAPI + SQLite/PostgreSQL worker control plane. Its core responsibilities are deterministic OpenAPI 3.0/3.1 breaking-change detection, AST-based target discovery, constrained AI patch generation (`PatchBatch`), and real test/typecheck verification inside an isolated workspace.

As established by the architecture blueprint, PatchPR preserves a modular monolith with strict separation between the pure migration engine (`patchpr/`) and integration/delivery adapters (`patchpr/integrations/`, `patchpr/api/`, `patchpr/jobs/`, `patchpr/storage/`).

## Decision

Adopt a **modular monolith with an independently executable migration engine**. Add only the modules needed for real responsibilities, and keep integration/orchestration code outside the core migration logic.

### Boundaries

1. **Migration engine (`patchpr/`)** owns OpenAPI loading/diffing, deterministic code location, structured patch generation, patch application, verification, and migration result models.
2. **GitHub integration (`patchpr/integrations/github/`)** owns GitHub App authentication, repository fetch/clone, branch operations, push, and pull-request API calls. It must not reimplement diffing, locating, patching, or verification.
3. **Automation orchestration (`patchpr/integrations/github/runner.py`)** coordinates the GitHub lifecycle around `patchpr.pipeline.run_pipeline()`: prepare workspace, invoke migration, inspect the structured `MigrationResult`, push only verified changes, then create or reconcile a PR.
4. **CLI (`patchpr/cli.py`)** remains a user-facing adapter delegating programmatic orchestration to `patchpr/pipeline.py` and `patchpr/integrations/github/runner.py`.
5. **Webhook/API (`patchpr/api/`) and persistence (`patchpr/storage/`, `patchpr/jobs/`)** remain decoupled from the core engine; core engine modules must not import FastAPI, database drivers, or GitHub SDK/HTTP clients. Multitenant organizations, dashboards, and billing remain future SaaS concerns.

### Engine invocation boundary

`patchpr/pipeline.py` exposes `run_pipeline(...) -> MigrationResult` as the stable programmatic entry point called by both `patchpr/cli.py` and `patchpr/integrations/github/runner.py`.

GitHub and worker orchestration consume the structured result (`outcome`, `verification_passed`, `edits_applied`, `unified_diff`, `checks`, and `verification_output`), never parsing CLI stdout.

## Alternatives considered

- **Keep all logic in the CLI:** rejected because GitHub automation would have to call presentation-oriented CLI code or parse its output.
- **Make the engine depend on FastAPI, PostgreSQL, or GitHub SDKs:** rejected because it would prevent independent CLI/library use and couple the core to replaceable infrastructure.
- **Split into microservices immediately:** rejected as unnecessary operational and network complexity for the current project stage.
- **Reorganize the whole repository to match the target tree:** rejected because the blueprint explicitly calls for gradual evolution and the current engine is already implemented.

## Consequences

### Positive

- The same engine can be called locally, from GitHub automation, or later from a worker.
- GitHub failures can be reported separately from migration/verification failures.
- GitHub, storage, and hosting choices remain replaceable.
- The 2B scope stays small and avoids prematurely building the SaaS platform.

### Costs and constraints

- A small programmatic orchestration boundary must be maintained separately from CLI presentation.
- Module boundaries need tests so integrations cannot bypass the engine's verification gate.
- Avoid adding empty packages or interfaces before a concrete consumer exists.

## Implementation & Verification (v0.7.1)

- **Core engine modules:** [patchpr/models.py](../../patchpr/models.py), [patchpr/differ.py](../../patchpr/differ.py), [patchpr/locator.py](../../patchpr/locator.py), [patchpr/patcher.py](../../patchpr/patcher.py), [patchpr/verifier.py](../../patchpr/verifier.py), [patchpr/pipeline.py](../../patchpr/pipeline.py), [patchpr/cli.py](../../patchpr/cli.py).
- **Verified acceptance criteria:**
  - The engine runs from the CLI (`patchpr run` / `patchpr diff` / `patchpr locate`) without GitHub credentials or a database (`tests/test_patcher_and_cli.py`, `tests/test_packaging.py`).
  - Core modules have zero runtime dependencies on FastAPI, SQLite/PostgreSQL storage, or `patchpr.integrations.github`, enforced automatically by `tests/test_jobs_and_storage.py`.
  - GitHub integration calls `run_pipeline()` and gates publication strictly on structured `MigrationResult` (`tests/test_github_integration.py`, `tests/integration/test_system_acceptance.py`).
