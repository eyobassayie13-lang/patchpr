# ADR-001: Modular Monolith and Engine Boundaries

- **Status:** Accepted
- **Date:** 2026-11-25
- **Decision owners:** PatchPR maintainers
- **Related milestones:** 2B, 2C, 3
- **Related ADRs:** ADR-002, ADR-003, ADR-004, ADR-005

## Context

PatchPR currently consists of a Python package and CLI. Its core responsibilities are deterministic OpenAPI breaking-change detection, AST-based target discovery, constrained AI patch generation, and verification in a temporary workspace. As of v0.2.0, the codebase contains these modules under `patchpr/`:

- `models.py`
- `differ.py`
- `locator.py`
- `patcher.py`
- `verifier.py`
- `cli.py`

There is no GitHub integration, HTTP API, database, job queue, worker package, or SaaS layer as of v0.2.0. The architecture blueprint recommends a modular monolith while keeping the migration engine independently executable. It also says not to reorganize existing modules merely to match a proposed folder diagram.

Milestone 2B must add GitHub repository operations and PR creation without making the core engine depend on GitHub, FastAPI, PostgreSQL, or a SaaS runtime.

## Decision

Adopt a **modular monolith with an independently executable migration engine**. Add only the modules needed for real responsibilities, and keep integration/orchestration code outside the core migration logic.

### Boundaries

1. **Migration engine (`patchpr/`)** owns OpenAPI loading/diffing, deterministic code location, structured patch generation, patch application, verification, and migration result models.
2. **GitHub integration (`patchpr/integrations/github/`)** owns GitHub App authentication, repository fetch/clone, branch operations, push, and pull-request API calls. It must not reimplement diffing, locating, patching, or verification.
3. **Automation orchestration** coordinates the GitHub lifecycle around the engine: prepare workspace, invoke migration, inspect the structured result, push only verified changes, then create a PR.
4. **CLI** remains a user-facing adapter. It should not become the place where GitHub API details or future HTTP request handling live.
5. **Webhook/API and persistence modules** are deferred until Milestone 2C. Authentication, organizations, dashboards, monitoring, and billing remain Milestone 3 concerns.

### Engine invocation boundary

The current `run_pipeline()` function is in `patchpr/cli.py`. For 2B, expose a stable, programmatic engine entry point that returns `MigrationResult` without requiring a GitHub module to parse terminal output. The smallest suitable change is to extract the orchestration into `patchpr/pipeline.py` and let `cli.py` call it, **only as part of the actual integration need**. Do not move every existing module or add speculative abstractions.

GitHub orchestration must consume the structured result (`verification_passed`, `edits_applied`, `unified_diff`, and `verification_output`), not infer success from printed text or process output alone.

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

## Implementation notes

- Keep the existing engine modules in place unless the new boundary requires a focused extraction.
- Keep `MigrationResult` and patch models as explicit contracts.
- The GitHub layer must call the engine once per prepared checkout/workspace and must not contain a second implementation of any engine stage.
- Do not add FastAPI or a persistent job queue as part of ADR-001's 2B work.

## Acceptance criteria

- The engine can still be run from the existing CLI without GitHub credentials or a database.
- A Python caller can invoke the engine and receive a `MigrationResult` directly.
- GitHub integration code imports the engine through its public programmatic boundary.
- Unit tests can exercise the engine without mocking GitHub or starting a web server.
