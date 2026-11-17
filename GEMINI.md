# PatchPR (Self-Maintaining API Engine) - Project Guidelines

This file is the source of truth for AI coding agents working in this repository.

## Architecture Overview
A CLI & library engine that detects breaking OpenAPI 3.0/3.1 schema changes, locates affected Python and TypeScript client call sites via AST, generates minimal verified patches, and gates output behind real test/typecheck execution.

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
5. Always verify changes by running `pytest` before marking any task complete.