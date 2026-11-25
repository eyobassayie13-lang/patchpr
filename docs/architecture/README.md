# PatchPR Architecture Decision Records

These ADRs are based on the [PatchPR System Architecture Blueprint](system_architecture_blueprint.md) (November 2026) and the codebase as of v0.2.0.

All five records document accepted architectural boundaries and implementation choices; they reflect the architecture roadmap across Milestones 2B, 2C, and 3.

## Decision index

| ADR | Decision | Implementation timing |
|---|---|---|
| [ADR-001](ADR-001-modular-monolith-and-engine-boundaries.md) | Modular monolith and migration-engine boundaries | Establish before Milestone 2B; apply incrementally |
| [ADR-002](ADR-002-worker-execution-and-sandbox-security.md) | Worker execution and sandbox security | Required safety constraints for 2B; durable worker/queue integration in 2C |
| [ADR-003](ADR-003-github-integration-and-permissions.md) | GitHub App integration and repository permissions | Milestone 2B |
| [ADR-004](ADR-004-job-lifecycle-and-webhook-idempotency.md) | Job lifecycle, persistence, and webhook idempotency | Architecture now; implementation in Milestone 2C |
| [ADR-005](ADR-005-ai-provider-abstraction-and-patch-contract.md) | AI provider abstraction and structured patch contract | Preserve current contract in 2B; extract provider adapters incrementally |

## Important scope distinction

Milestone 2B is the GitHub PR Automator: obtain a repository, create a migration branch, run the existing engine in a disposable/isolated workspace, verify the result, push only verified changes, and open a pull request. It does **not** require the FastAPI webhook gateway, persistent job queue, delivery deduplication, dashboard, or SaaS data model. Those belong to Milestone 2C or later.

ADR-004 is included because the architecture blueprint lists it as one of the initial ADRs, not because its webhook implementation should be pulled into Milestone 2B.

## Baseline observations as of v0.2.0

As of v0.2.0, the codebase contains `patchpr/models.py`, `differ.py`, `locator.py`, `patcher.py`, `verifier.py`, and `cli.py`, plus tests and examples. It does not yet contain GitHub integration modules, a FastAPI application, persistent job storage, a worker/queue package, or a `providers/` package. The existing `run_pipeline()` orchestration is in `patchpr/cli.py`; `MigrationResult`, `PatchEdit`, and `PatchBatch` are in `patchpr/models.py`.

The current verifier copies a repository to a temporary directory, then runs detected/configured commands using `subprocess.run(..., shell=True)` and a copy of the parent environment. The patch application helper resolves a target path but does not currently reject a resolved path outside the workspace root. These are implementation facts that the security ADR treats as prerequisites to safe automation, not as already-solved protections.
