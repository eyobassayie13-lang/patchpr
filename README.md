# PatchPR

**Deterministic OpenAPI 3.0/3.1 breaking change differ and self-maintaining API migration engine.**

PatchPR detects breaking changes between OpenAPI specifications deterministically, locates affected **Python**, **TypeScript** and **JavaScript** call sites and data models via Tree-sitter AST analysis, generates constrained search/replace patches with Groq or Gemini, and gates every output behind real test and typecheck execution in an isolated sandbox.

For architectural boundaries and design decisions, see [docs/architecture/README.md](docs/architecture/README.md) and [System Architecture Blueprint](docs/architecture/system_architecture_blueprint.md).

Benchmark on real and synthetic repositories, misses included: [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Installation

Core migration engine & CLI (Python 3.12+):

```bash
pip install -e .
```

Full installation (Gemini fallback, GitHub App integration, FastAPI Webhook Gateway, PostgreSQL persistence, and pytest):

```bash
pip install -e ".[all,dev]"
```

Available optional extras:
- `gemini`: `google-genai` fallback provider
- `github`: `PyJWT` + `cryptography` for GitHub App authentication
- `server`: `fastapi` + `uvicorn` for the Webhook & Job HTTP API
- `postgres`: `psycopg2-binary` for PostgreSQL/Neon persistence
- `all`: all optional runtime extras above
- `dev`: `pytest`

## Environment Setup

Copy `.env.example` to `.env` and populate only the credentials required for your workflow:

```bash
cp .env.example .env
```

Never commit `.env` or private keys (`*.pem`) to version control.

`.env` is loaded only by the entry points (`patchpr`, `patchpr-worker`, and the API server when `patchpr.api.app:app` is served), and only from the current working directory, never from parent directories. Pass `--env-file PATH` (or set `PATCHPR_ENV_FILE`) to load a specific trusted file. Because the CLI is often run near untrusted checkouts, it does not read `./.env` when the current directory is inside `--repo`, and it never takes endpoint, sandbox or allowlist settings (`PATCHPR_BASE_URL`, `OPENAI_BASE_URL`, `PATCHPR_SANDBOX_MODE`, `PATCHPR_SANDBOX_IMAGE`, `PATCHPR_TARGET_PYTHON`, `PATCHPR_ALLOWED_*`) from an implicit `./.env`: put those in the environment or an explicit `--env-file`. The GitHub Action never reads the checkout's `.env`. Importing PatchPR or calling `run_pipeline()` from your own code never reads a `.env` file. Set `PYTHON_DOTENV_DISABLED=1` to disable loading entirely. Full policy: [API & Worker Architecture](docs/architecture/api_worker_architecture.md).

## Usage

### 1. Local CLI Migration (`patchpr run`)

Dry-run (default; inspects sandbox diff without modifying your checkout):

```bash
patchpr run \
  --old examples/live_demo/openapi_v1.json \
  --new examples/live_demo/openapi_v2.json \
  --repo examples/live_demo/client_repo
```

Apply verified patches to the target repository only after sandbox checks pass:

```bash
patchpr run \
  --old examples/live_demo/openapi_v1.json \
  --new examples/live_demo/openapi_v2.json \
  --repo /path/to/client_repo \
  --sandbox docker \
  --apply
```

#### Exit codes

| Code | `patchpr run` outcome | `patchpr github-pr` status |
|---|---|---|
| 0 | `verified`, `no_changes` | `PR_CREATED`, `VERIFIED_DRY_RUN`, `NO_CHANGES` |
| 1 | `verification_failed`, `apply_failed`, errors | `FAILED` (auth, spec fetch, clone, sandbox), `VERIFIED_PUSH_FAILED`, `PUSHED_PR_FAILED` |
| 2 | invalid usage | invalid usage |
| 3 | `needs_review` | `NEEDS_REVIEW` |
| 4 | `no_impact` (API changed, no affected code found) | `NO_IMPACT` |

#### What "verified" means

A run is `verified` only if every detected change is deterministic, a real test or typecheck harness ran and passed, and the applied edits actually change code. Inferred endpoint moves (no matching `operationId`), inferred method changes and field renames are `requires_review`, so those runs end `needs_review` (the attempted patch can still become a draft PR); a run where no code calls a changed endpoint is `no_impact`, unless a change is unsupported or ambiguous (such as an external `$ref`), which stays `needs_review`. So do zero-edit and comment-only patches. A proposed edit whose search text matches nothing is only a warning (`unapplied_errors`, also listed in the pull request) when the applied edits turned failing checks green; if the checks also passed before the patch, the run ends `needs_review`. `--apply` writes the verified edits all-or-nothing: if any of them cannot be applied, no file is changed.

### 2. Automated GitHub Pull Request (`patchpr github-pr`)

`github-pr` defaults to `--sandbox docker` and fails closed if Docker is unavailable.

```bash
patchpr github-pr \
  --old https://raw.githubusercontent.com/org/api/v1/openapi.yaml \
  --new https://raw.githubusercontent.com/org/api/v2/openapi.yaml \
  --repo org/client-repo \
  --branch main \
  --dry-run
```

Remove `--dry-run` to push a `patchpr/api-migration-*` branch and open a pull request when verification succeeds.

### 3. GitHub Action Usage

Run PatchPR automatically inside any GitHub Actions workflow using the repository's own dependencies and test harness:

```yaml
- uses: actions/checkout@v4
# Pin a full commit SHA. The behaviour described below (exit codes, allow-no-impact, .env
# handling) is unreleased: the v0.8.0 tag predates it, exits 0 on NO_IMPACT and has no
# allow-no-impact input. Use a release tag once the next version is published.
- uses: eyob-dev/patchpr@<full-commit-sha>
  with:
    old-spec: https://raw.githubusercontent.com/org/api/v1/openapi.yaml
    new-spec: https://raw.githubusercontent.com/org/api/v2/openapi.yaml
  env:
    GROQ_API_KEY: ${{ secrets.GROQ_API_KEY }}
```

Outputs include `outcome`, `changes-count`, `edits-applied`, `pr-url`, `pr-number`, and `migration-branch`, plus a Markdown job summary in `$GITHUB_STEP_SUMMARY`.

The step's exit code follows the CLI: `0` for `VERIFIED`, `PR_CREATED` and `NO_CHANGES`; `3` for `NEEDS_REVIEW`; `4` for `NO_IMPACT`; `1` for failures (`VERIFICATION_FAILED`, `VERIFIED_PUSH_FAILED`, `PUSHED_PR_FAILED`, invalid input). `NO_IMPACT` means the API changed but PatchPR located no affected code, which is not proof the code is unaffected, so it fails the step by default. Set `allow-no-impact: "true"` to accept it; the step then passes with a warning annotation.

Trust model: the Action verifies with `--sandbox local` and runs the checked-out repository's own tests (and may use its `.venv`/`venv` interpreter), exactly as the repository's CI already does. Use it on `push` or same-repository pull requests; do not run it on `pull_request_target` for untrusted forks.

### 4. Webhook Gateway & Background Worker

Start the FastAPI webhook and job API server (`PATCHPR_API_KEY` and `GITHUB_WEBHOOK_SECRET` required; multi-tenant deployments also need `PATCHPR_MASTER_KEY`; the API needs no GitHub App key, only the worker holds it):

```bash
uvicorn patchpr.api.app:app --host 0.0.0.0 --port 8000
```

Run the standalone background worker (polls PostgreSQL or local SQLite queue):

```bash
patchpr-worker --sandbox docker
# Or process a single queued job and exit:
patchpr-worker --once --sandbox docker
```

Endpoints exposed by the gateway:
- `GET /health` (liveness) and `GET /health/ready` (DB + schema readiness)
- `POST /webhooks/github` (HMAC-SHA256 `X-Hub-Signature-256` + `X-GitHub-Delivery` deduplication). Pushes are queued only for a tenant's verified repository or for a repository listed in `PATCHPR_WEBHOOK_ROUTES` (platform credentials); all others are ignored. GitHub `installation` / `installation_repositories` removals revoke the tenant's repositories.
- `GET /jobs`, `GET /jobs/{job_id}`, `POST /jobs`, `POST /jobs/{job_id}/retry` (Bearer `PATCHPR_API_KEY` auth)
- `POST /tenants` (admin; `github_installation_id` required) and `/tenants/{id}/repositories`, `/tenants/{id}/keys/{provider}` (tenant key). `GET /tenants/me` returns the calling tenant's own metadata (tenant key only). A registered repository starts `pending`; the worker verifies that it belongs to the tenant's own GitHub App installation and marks it `verified` or `rejected`, and only verified repositories accept jobs and webhooks. Tenant jobs only ever use that installation's token.

Job statuses: `verified`, `pr_created`, `no_changes`, `no_impact`, `needs_review`, `failed` (infrastructure: auth, spec fetch, clone, sandbox). See [API & Worker Architecture](docs/architecture/api_worker_architecture.md). Dependency installation is disabled for worker jobs ([policy](docs/security/dependency_installation.md)).

### 5. Hosted (multi-tenant) deployment

See [docs/deployment.md](docs/deployment.md): service image (`docker/Dockerfile.service`), reference stack (`deploy/compose.yaml`), worker-host security, scaling, metrics and the operations checklist.

### 6. MCP server (Claude Code, Cursor)

`patchpr-mcp` serves PatchPR over MCP (stdio). Tools: `patchpr_diff`, `patchpr_locate` (deterministic, no AI), `patchpr_patch` (AI patch; `dry_run=true` by default never writes to the repo) and `patchpr_verify` (allowlisted `test_cmd`, before/after sandbox run, Docker by default, `apply=false` by default). Specs are local files or HTTPS URLs (SSRF-protected fetch); results are secret-redacted.

```bash
claude mcp add patchpr -- patchpr-mcp
```

Cursor (`.cursor/mcp.json`):

```json
{ "mcpServers": { "patchpr": { "command": "patchpr-mcp" } } }
```

`patchpr_patch` and `patchpr_verify` use the AI provider configured in the environment (see [Environment Setup](#environment-setup)).

## Docker Verification Sandbox

Build the hardened unprivileged verification image (`python:3.12.8-slim-bookworm` + Node 22 + TypeScript 5.9.3 + `pytest`, running as UID/GID `10001:10001`):

```bash
docker build -f docker/Dockerfile.sandbox -t patchpr-sandbox:latest .
```

Use `--sandbox docker` (default for `github-pr` and `patchpr-worker`) or set `PATCHPR_SANDBOX_MODE=docker`.

Limits (out-of-range values fail closed at sandbox preflight):

| Variable | Default | Range |
|---|---|---|
| `PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS` | 60 | 1-3600 |
| `PATCHPR_DOCKER_MEMORY_MB` | 512 | 64-32768 |
| `PATCHPR_DOCKER_CPUS` | 1.0 | 0.1-16 |
| `PATCHPR_DOCKER_PIDS_LIMIT` | 128 | 16-4096 |

## Supported Languages

- **Python** (`.py`): `requests`, `httpx`, URL constants, `+` / f-string URL building, wrapper call tracing, data models (`BaseModel`, `TypedDict`, `NamedTuple`, `@dataclass`, attrs), verified via `pytest`.
- **TypeScript / TSX** (`.ts`, `.tsx`, `.mts`, `.cts`): `fetch` / template URLs, URL constants, interfaces / type aliases, caller tracing, verified via `tsc --noEmit` and `npm test`.
- **JavaScript / JSX** (`.js`, `.jsx`, `.mjs`, `.cjs`): ESM, CommonJS `require`, JSX, template URLs, URL constants and caller tracing (parsed with the TSX grammar), verified via `npm test`.

Caller tracing follows what a symbol is: a function is traced through direct calls and calls on an imported module (`api.get()`); a method is traced through attribute calls. An unrelated `cfg.get()` is never treated as a caller of a function named `get`.

## Known Limitations & Security Boundary

- **Sandbox Boundary (ADR-002):** `--sandbox local` copies the repository to a temporary directory with a sanitized environment allowlist, which isolates ordinary file edits and keeps credential variables out of the child environment, **not** arbitrary untrusted code execution. Repository tests run as your user with your real `HOME` and network, so they can read anything you can (`~/.ssh`, `~/.aws`, `~/.config`, browser profiles) and send it anywhere; PatchPR's output redaction cannot stop that. Use local mode only on repositories you already trust to run on your machine. Use `--sandbox docker` (which enforces `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, UID `10001`, CPU/memory/PID limits, and timeout container teardown) for untrusted repositories.
- **No Test Harness (`needs_review`):** If no test or typecheck harness is detected/configured, PatchPR never marks the migration `verified` or applies edits; it records a `skipped` check and sets `outcome = "needs_review"`.
- **Single-Repo / Monorepo Discovery:** Auto-detection covers standard Python (`pytest`) and Node/TypeScript (`tsconfig.json`, `package.json`) layouts; pass `--test-cmd` for custom build/test pipelines.

## Troubleshooting

- **IPv6 Socket Hangs:** Outbound `httpx` clients and `git` commands force IPv4 (`local_address="0.0.0.0"` and `git -4`). Ensure outbound IPv4 routing is available for LLM and GitHub API calls.
- **Groq 429 TPM Rate Limits:** Set `PATCHPR_PROVIDER=groq` with `GROQ_API_KEY`. PatchPR automatically parses Groq retry-after intervals (`<= 20s` waits and retries once), falls back from `openai/gpt-oss-120b` to `openai/gpt-oss-20b`, and falls back to Gemini Flash if `GEMINI_API_KEY` is configured.
- **Live Integration & System Acceptance Tests:** `pytest -v` executes the offline core suite plus `tests/integration/test_system_acceptance.py` (`SYS-01`–`SYS-10` failure-injection acceptance suite) and skips opt-in `docker_live` / `postgres_live` suites by default. Run opt-in live suites with:
  ```bash
  pytest -m docker_live -v
  PATCHPR_TEST_DATABASE_URL="postgresql://..." pytest -m postgres_live -v
  ```
- **Known Verification Constraints:**
  - Dependency pre-installation uses `package-lock.json` (`npm ci --ignore-scripts`), or PyPI requirements from `requirements.txt` and PEP 621 `[project].dependencies` (version ranges allowed; wheels only via `--only-binary=:all:`, dependencies of dependencies resolved, the project itself never built). It rejects custom indexes, VCS/URL/path/editable entries and non-public/metadata registry URLs (`NEEDS_REVIEW`), and runs container verification offline (`--network=none`).
  - Mid-worker Docker unavailability fails closed as `failed` (`error_stage="sandbox"`) with zero silent fallback to `--sandbox local`.

## License

Proprietary — All Rights Reserved, including a **Customer CLI & Agent Skill Execution Grant** for licensed customer developer/CI execution. See [LICENSE](LICENSE) for full terms.
