# ADR-005: AI Provider Abstraction and Structured Patch Contract

- **Status:** Accepted
- **Date:** 2026-11-25
- **Decision owners:** PatchPR maintainers
- **Related milestones:** 2A, 2B, 2C
- **Related ADRs:** ADR-001, ADR-002

## Context

PatchPR uses AI only to propose constrained source edits. Deterministic OpenAPI diffing and AST discovery identify what changed and where. The verifier, not the model, decides whether a candidate migration passes configured checks.

As of v0.2.0, a provider-neutral Pydantic contract is already defined in `patchpr/models.py`:

- `PatchEdit`: `file_path`, `search_block`, `replace_block`, and optional `rationale`.
- `PatchBatch`: a list of `PatchEdit` objects.
- `MigrationResult`: detected changes, target count, edits, verification status/output, and unified diff.

The current `patchpr/patcher.py` contains both patch-generation logic and provider-specific Gemini/Groq networking, retries, fallback behavior, and response parsing. Gemini responses are requested in structured JSON mode; provider responses are converted/validated into `PatchBatch`. There is not yet a separate `providers/` package or a formal provider interface. The project guidance says to keep provider networking, timeouts, retries, and structured-output handling separate from patch logic, while creating an abstraction only when it removes real duplication.

The current `pyproject.toml` imports a direct use of `httpx` in the patcher through the existing implementation, but does not list `httpx` as a direct project dependency. Depending on a transitive dependency is not a reliable dependency contract.

## Decision

Keep **`PatchBatch` as the provider-neutral structured patch contract**. Provider adapters may differ in API, model names, retry behavior, and response formats, but they must return a validated `PatchBatch` to the patch-generation orchestration. Providers propose edits; they do not approve, apply, or verify them.

### Contract responsibilities

- `PatchEdit` represents one exact search/replace proposal against a relative repository path.
- `PatchBatch` is the only accepted structured output shape from a provider.
- Provider-specific response objects, SDK types, HTTP status objects, and raw response text must not leak into the core migration result contract.
- Validate provider output before it reaches the edit-application stage. Invalid JSON, malformed fields, unsupported shapes, empty required values, unsafe paths, or ambiguous edits must be rejected or recorded as unapplied-edit failures.
- Preserve the existing invariant that search blocks must match uniquely. Do not let a model choose whether verification is considered successful.

The path-containment requirement is enforced by deterministic edit-application code and is also specified in ADR-002. Pydantic parsing alone is not a filesystem security control.

### Provider boundary

Move provider-specific networking and response handling behind a small provider boundary when doing so removes the current coupling in `patchpr/patcher.py`. The boundary should expose only the minimum operation needed by patch generation (submit the prompt/context and return a validated `PatchBatch`). Keep model selection and API calls out of edit-application and verification code.

The initial adapters may support the providers already present in the code:

- Gemini through `google-genai` structured output.
- Groq/OpenAI-compatible chat completions through `httpx` JSON response handling.

Do not introduce a large plugin registry, dynamic provider loading, or configuration framework. A small protocol/base type plus concrete adapters is sufficient only if it makes the existing provider logic independently testable and replaceable.

### Reliability and secrets

- Keep retries bounded and limited to retryable/transient provider failures; do not retry malformed patches as though they were network errors.
- Keep provider fallback explicit and configurable. A fallback may change the model/provider, but it must not relax the patch contract or verification gate.
- Use explicit HTTP timeouts and the project's existing IPv4 transport requirement for direct `httpx` requests.
- Declare directly imported runtime libraries such as `httpx` as direct dependencies in `pyproject.toml` rather than relying on a transitive install.
- API keys must be available only to the patch-generation process that needs them. They must not be inherited by repository verification commands, logged, or placed in `MigrationResult`/job records.
- Send only the relevant code context discovered by the locator, not an unnecessary full-repository dump.

### Deterministic approval gate

The accepted flow remains:

1. Deterministic OpenAPI diff.
2. Deterministic AST target discovery.
3. AI returns a structured `PatchBatch` proposal.
4. Deterministic validation and constrained application in a disposable workspace.
5. Independent test/typecheck verification.
6. Only a verified, non-empty diff may proceed to GitHub push/PR creation (ADR-003).

No provider may bypass or override steps 4–6.

## Alternatives considered

- **Let each provider return arbitrary text and parse it throughout the engine:** rejected because it spreads provider-specific assumptions and weakens the patch contract.
- **Let the model directly edit files or declare its own patch successful:** rejected because model output is probabilistic and must not approve itself.
- **Build a general-purpose provider plugin framework now:** rejected as premature. The existing provider choices need a small replaceable boundary, not a framework.
- **Keep all provider networking permanently inside patch-application logic:** rejected because it couples model transport/retries to deterministic code-editing behavior and makes provider tests harder to isolate.

## Consequences

### Positive

- Gemini and Groq can be replaced without changing the `PatchEdit`/`PatchBatch` contract.
- Provider failures can be tested independently from patch application and verification.
- Malformed model output is contained at a single boundary.
- The deterministic-first safety model remains intact.

### Costs and constraints

- Provider-specific code may need a focused extraction from `patchpr/patcher.py`.
- The shared Pydantic contract must be versioned carefully if future providers need additional capabilities.
- Direct dependencies and provider-specific timeout/retry tests must be maintained.

## Implementation notes

- Preserve the current `PatchEdit`, `PatchBatch`, and `MigrationResult` concepts; do not create a second competing patch schema for GitHub automation.
- Do not refactor provider code merely to create directories. Extract adapters when doing so gives a clear, independently testable boundary.
- Keep provider credentials and raw responses out of GitHub job persistence.

## Acceptance criteria

- Each configured provider returns a validated `PatchBatch` or a typed/clear failure.
- Tests can exercise provider response parsing without making live network requests.
- Provider retry/fallback behavior is bounded and does not weaken schema validation.
- `apply_edits_safely()` remains the deterministic edit gate and rejects unsafe paths/ambiguous search blocks.
- Verification independently determines success; provider output alone can never authorize a push or PR.
- Direct runtime imports are declared as project dependencies.
