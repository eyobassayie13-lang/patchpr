# Security Policy & Architecture Boundaries

PatchPR executes verification commands on target client repositories and fetches external OpenAPI specifications. Security boundaries are enforced independently of LLM output and repository test results (see [ADR-002](docs/architecture/ADR-002-worker-execution-and-sandbox-security.md), [ADR-003](docs/architecture/ADR-003-github-integration-and-permissions.md), and [ADR-004](docs/architecture/ADR-004-job-lifecycle-and-webhook-idempotency.md)).

## Trust Boundaries & Controls

### 1. Sandbox Execution (ADR-002)
- **Container Isolation (`--sandbox docker`, default for automation & worker):** Runs repository test/typecheck commands inside `patchpr-sandbox:latest` with `--network=none`, `--read-only`, ephemeral `/tmp` tmpfs (`noexec,nosuid,size=64m`), `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, unprivileged UID/GID `10001:10001`, `--cpus=1.0`, `--memory=512m`, `--pids-limit=128`, and guaranteed `docker rm -f` cleanup on timeout.
- **Local Mode (`--sandbox local`, CLI default and the GitHub Action):** Not an isolation boundary. Commands run as the invoking user with the real `HOME` and network; only the environment variables are reduced to an allowlist. Repository code can read the user's files (`~/.ssh`, cloud credentials) by path. `HOME` is deliberately not replaced: doing so would break toolchains installed under it (pyenv, nvm, user-site packages) without protecting files reachable by absolute path. Use Docker mode for any repository you would not run locally anyway.
- **Path & Symlink Containment:** `resolve_contained_path()` and `apply_edits_safely()` reject absolute paths, `..` traversal, and symlinks resolving outside the workspace root. Docker workspace setup strips escaping symlinks before mounting `/workspace`.
- **Fail-Closed Verification Gate:** No repository files are overwritten (local `--apply`) or pushed to GitHub unless edits apply cleanly and at least one real verification check runs and passes (`MigrationOutcome.VERIFIED`). Missing test harnesses result in `MigrationOutcome.NEEDS_REVIEW`.

### 2. HTTP API & Webhook Gateway
- **Webhook Verification:** `POST /webhooks/github` requires a configured `GITHUB_WEBHOOK_SECRET` (fails closed with HTTP `500` if unset) and validates `X-Hub-Signature-256` over raw bytes using `hmac.compare_digest`.
- **Job API Authentication:** All `/jobs` endpoints fail closed with HTTP `503` when `PATCHPR_API_KEY` is unset and reject missing/invalid Bearer tokens with `401`.
- **Body Caps & Rate Limiting:** ASGI middleware aborts oversized payloads before full buffering (`1 MB` on `/jobs`, `5 MB` on `/webhooks/github` -> `413`), and sliding-window per-client rate limiting enforces `PATCHPR_RATE_LIMIT_PER_MIN` (`429`). Rate-limit counters are kept in the shared database by default (`PATCHPR_RATE_LIMIT_BACKEND=database`), so limits hold across API replicas; if the counter store is unavailable, requests get `503` (fail closed).

### 3. SSRF & Spec Fetching Controls
- Remote spec fetching in automated/API modes rejects local file paths (`allow_local_files=False`), requires `https://` without embedded credentials, restricts ports to `443` by default (configurable via `PATCHPR_ALLOWED_SPEC_PORTS`), enforces `trust_env=False` for direct validated egress (ignoring ambient `HTTP_PROXY`/`HTTPS_PROXY`), resolves DNS once and pins the validated public IPv4 address (`Host` + TLS `sni_hostname`) to prevent DNS-rebinding TOCTOU while blocking loopback, private, link-local (`169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast, reserved, and IPv4-mapped IPv6 addresses, restricts redirects to at most 3 re-validated hops, enforces optional `PATCHPR_ALLOWED_SPEC_HOSTS`, and caps downloads at 15 MB.

### 4. Credential Isolation & Secret Redaction
- Verification subprocesses receive only a minimal `SAFE_ENV_ALLOWLIST`; `GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, `GITHUB_APP_PRIVATE_KEY`, and `DATABASE_URL` are stripped.
- Git clone/push operations use ephemeral `0o700` `GIT_ASKPASS` scripts with `GIT_TERMINAL_PROMPT=0` so tokens never appear in process `argv` or `.git/config`.
- Error messages, logs, sandbox outputs, and persisted `job_events` pass through secret redaction (`redact_secret` / `sanitize_text` / `sanitize_details`).
- Redaction is best-effort, content-based (`patchpr/redaction.py`): known token formats (GitHub, Stripe, AWS, Slack, JWT, private keys), URL and connection-string passwords, values assigned to secret-looking names (`DB_PASS = ...`, `password: ...`), and every echo of a value learned from the repository's own files. It cannot recognise an arbitrary secret with no recognisable format or name (for example a random string printed on its own). AI retries are skipped when the repository scan is incomplete.

## Safe Source Archiving

When exporting or distributing source archives, use `git archive` so untracked `.env` files, `.git/`, `venv/`, `node_modules/`, and local `.db` files are never included:

```bash
git archive --format=tar.gz --prefix=patchpr-0.6.1/ HEAD -o patchpr-0.6.1.tar.gz
```

## Reporting a Vulnerability

If you discover a security vulnerability, please do not open a public issue with exploit details. Report it privately to the PatchPR maintainers via GitHub Security Advisories or private repository contact with reproduction steps and affected commit/version.
