# PatchPR

**Deterministic OpenAPI 3.0/3.1 breaking change differ and self-maintaining API migration engine.**

PatchPR detects breaking changes between OpenAPI specifications deterministically, locates affected **Python** and **TypeScript** call sites and data models via Tree-sitter AST analysis, generates constrained search/replace patches with Groq or Gemini, and gates every output behind real test and typecheck execution in an isolated sandbox.

For architectural boundaries and design decisions, see [docs/architecture/README.md](docs/architecture/README.md) and [System Architecture Blueprint](docs/architecture/system_architecture_blueprint.md).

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
- uses: eyob-dev/patchpr@v0.7.1
  with:
    old-spec: https://raw.githubusercontent.com/org/api/v1/openapi.yaml
    new-spec: https://raw.githubusercontent.com/org/api/v2/openapi.yaml
  env:
    GROQ_API_KEY: ${{ secrets.GROQ_API_KEY }}
```

Outputs include `outcome`, `changes-count`, `edits-applied`, `pr-url`, `pr-number`, and `migration-branch`, plus a Markdown job summary in `$GITHUB_STEP_SUMMARY`.

### 4. Webhook Gateway & Background Worker

Start the FastAPI webhook and job API server (`PATCHPR_API_KEY` and `GITHUB_WEBHOOK_SECRET` required):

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
- `POST /webhooks/github` (HMAC-SHA256 `X-Hub-Signature-256` + `X-GitHub-Delivery` deduplication)
- `GET /jobs`, `GET /jobs/{job_id}`, `POST /jobs`, `POST /jobs/{job_id}/retry` (Bearer `PATCHPR_API_KEY` auth)

## Docker Verification Sandbox

Build the hardened unprivileged verification image (`python:3.12.8-slim-bookworm` + Node 22 + TypeScript 5.9.3 + `pytest`, running as UID/GID `10001:10001`):

```bash
docker build -f docker/Dockerfile.sandbox -t patchpr-sandbox:latest .
```

Use `--sandbox docker` (default for `github-pr` and `patchpr-worker`) or set `PATCHPR_SANDBOX_MODE=docker`.

## Supported Languages

- **Python** (`.py`): `requests`, `httpx`, wrapper call tracing, `BaseModel` / `TypedDict` / `@dataclass` models, verified via `pytest`.
- **TypeScript / TSX** (`.ts`, `.tsx`): `fetch` / template URLs, interfaces / type aliases, caller tracing, verified via `tsc --noEmit` and `npm test`.

## Known Limitations & Security Boundary

- **Sandbox Boundary (ADR-002):** `--sandbox local` copies the repository to a temporary directory with a sanitized environment allowlist, which isolates ordinary file edits and secrets from child env, **not** arbitrary untrusted code execution. Use `--sandbox docker` (which enforces `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, UID `10001`, CPU/memory/PID limits, and timeout container teardown) for untrusted repositories.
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
- **Known Verification Constraints (`v0.7.1`):**
  - Dependency pre-installation requires `package-lock.json` (`npm ci`) or exact `==` pinned `requirements.txt`, rejects custom indexes or non-public/metadata registry URLs (`NEEDS_REVIEW`), and runs container verification offline (`--network=none`).
  - Mid-worker Docker unavailability fails closed as `failed` (`error_stage="sandbox"`) with zero silent fallback to `--sandbox local`.

## License

Proprietary — All Rights Reserved, including a **Customer CLI & Agent Skill Execution Grant** for licensed customer developer/CI execution. See [LICENSE](LICENSE) for full terms.
