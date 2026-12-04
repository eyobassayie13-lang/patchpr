# PatchPR (Self-Maintaining API Engine) - Project Guidelines

This file is the source of truth for AI coding agents working in this repository.

## Architecture Overview
A CLI & library engine that detects breaking OpenAPI 3.0/3.1 schema changes, locates affected Python and TypeScript client call sites via AST, generates minimal verified patches, and gates output behind real test/typecheck execution.

## Architectural Authority
Follow `docs/architecture/system_architecture_blueprint.md`. 
1. The migration engine (`patchpr/`) must remain independently executable via CLI with zero web or database dependencies.
2. Verified patches and PR creation are separate stages. Never bypass the sandbox verification gate.
3. Do not create speculative or empty folder abstractions. Keep diffs minimal and YAGNI-driven (ponytail mode).

## Core Stack
- Language: Python 3.12+
- Schema Validation & Models: `pydantic` (v2)
- AST Parsing: `tree-sitter`, `tree-sitter-python`, `tree-sitter-typescript`
- AI Patching (Step 2+): Groq primary (`openai/gpt-oss-120b` with `openai/gpt-oss-20b` fallback) via `httpx` and `google-genai` Flash fallback (`gemini-3.8-flash`, `gemini-3.6-flash`, `gemini-3.5-flash-lite`). Configurable via `PATCHPR_PROVIDER` (defaults to `"groq"` if `GROQ_API_KEY` is present, else `"gemini"`) and `PATCHPR_MODEL`.
- Testing: `pytest`

## Strict Rules for the Agent
1. Deterministic first, AI second: OpenAPI diffing and AST call-site discovery MUST be 100% deterministic Python—never ask an LLM to guess what changed in an OpenAPI spec.
2. Never overwrite customer files without running verification (tests/typecheck) or creating a rollback/temp workspace.
3. Follow `ponytail` (YAGNI): small, modular files under `patchpr/`, zero unnecessary frameworks or bloated abstractions.
4. Keep `tree-sitter` compliant with modern `>=0.22` Python bindings (`Language(tspython.language())`, `Parser(lang)`).
5. Always verify changes by running pytest (and TypeScript checks tsc --noEmit / npm test when modifying TS fixtures or verifiers) before marking any task complete.
6. Outbound HTTP calls via httpx must enforce IPv4 (local_address="0.0.0.0") and explicit timeouts (30–90s) to prevent IPv6 socket hangs.
7. Python 3.12 compatibility: Every type used in annotations (Any, Optional, etc.) must be explicitly imported at module top—do not rely on Python 3.14 PEP 649 deferred evaluation.