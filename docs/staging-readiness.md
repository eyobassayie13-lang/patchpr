# PatchPR — Private Staging Readiness Assessment

Date: 2026-12-10 · Assessed commit: `ded0ee0` on `fix/post-remediation-audit` (at assessment time unpushed, unmerged, untagged;
`v0.8.0` → `5c4c198` unchanged) · Scope: assessment and preparation only. Nothing was deployed,
pushed, tagged or exposed beyond `127.0.0.1`.

## 0. Remediation status (update, same day)

Sections 1-9 are the assessment of `ded0ee0`. F-1 to F-4 were then fixed, each in its own commit
with regression tests written first; F-5 and the risks R-1 to R-7 are unchanged.

| Finding | Status | Commit | Verified by |
|---|---|---|---|
| F-1 untenanted installations run platform jobs | Fixed | `4db2d91` | `tests/test_f1_installation_ownership.py` (17), PostgreSQL race test, staging W-07 |
| F-2 query strings in access logs; plain-text server logs | Fixed | `c7c18f3` | `tests/test_f2_access_log.py` (6, real `uvicorn` command), staging M-05, X-06 |
| F-3 raw `test_cmd` stored, in backups and PR body | Fixed for new jobs; stored rows redacted by migration `0010` | `09deb3a` | `tests/test_f3_test_cmd_secrets.py` (35), PostgreSQL migration test, staging X-01, X-04 |
| F-4 unlimited retries; budget reset per claim | Fixed | `4ba15c6` | `tests/test_f4_retry_and_token_budget.py` (15), PostgreSQL concurrency tests, staging R-05, R-06 |
| F-5 `/docs`, `/redoc`, `/openapi.json` unauthenticated | Fixed: off unless `PATCHPR_ENABLE_DOCS` is `1`/`true`/`yes` | (this change) | `tests/test_tenant_me_and_docs_gate.py` |

Staging harness: `34de7d0` (no longer able to touch other Compose projects or the real
`deploy/*.env`), `230df2e` and the harness commit after `4ba15c6` (live R-05/R-06).

Staging verification after all fixes (fresh stack, same harness plus live R-05/R-05b/R-06):
**57 PASS · 0 FAIL · 2 BLOCKED (V-03, K-02: no test GitHub App / AI keys) · 1 RISK (X-05) · 1 INFO**,
nothing left running afterwards. Per-commit runs: before fixes 50/5; after F-1 51/4; after F-2
53/2; after F-3 54/1.

New finding while testing:

| ID | Sev. | Finding | Recommendation |
|---|---|---|---|
| N-1 | Medium | **Fixed** (see the commit after `4b1ebac`): the PostgreSQL pool raised `PoolError` at once when exhausted while the API runs up to 40 threads. Checkout now waits up to `PATCHPR_DB_POOL_TIMEOUT` and then answers 503. | Load-test before real traffic. |

Residual limits of the fixes:
- F-1: jobs queued **before** the upgrade by an untenanted installation are not re-checked by the
  worker (it cannot see `PATCHPR_WEBHOOK_ROUTES`); drain or inspect the queue before upgrading.
  Platform webhook jobs for routed repositories still use platform credentials by design.
- F-2: redaction stays best-effort for free-text log messages; query strings are removed from URLs
  in every line, and request logs never contain query values. Reverse-proxy logs are outside the app.
- F-3: credential detection in `test_cmd` is best-effort (an opaque value passed positionally or
  under an innocuous flag is not recognised). Older backups still contain whatever was stored;
  rotate any credential ever placed in a test command.
- F-4: a provider call that times out keeps its full reservation (prompt + output cap), so flaky
  networks can exhaust a budget sooner than real usage would. `PATCHPR_JOB_MAX_ATTEMPTS` must be
  set to the same value for API and worker.

## 0a. Staging Milestone 2: live GitHub App and AI provider (2026-12-11/12)

Run on a dedicated Ubuntu 24.04 KVM VM (Docker 29.10.2, Compose v5.8.1), images built from
`0b6283e` on `chore/bump-base-images` (base-image bump, not yet merged to `master`), with a private
test GitHub App in a test organization and a Groq key (tenant BYOK, `openai/gpt-oss-20b`).
The stack was torn down afterwards and all secrets on the VM were shredded.

| Check | Result | Evidence |
|---|---|---|
| Fake-credential harness on `0b6283e` | 57 PASS · 0 FAIL · 2 BLOCKED · 1 RISK (X-05) | `deploy/staging/checks.py` |
| V-03 live ownership verification | **PASS** | org repo → `verified`; repo outside the installation and `octocat/Hello-World` → `rejected` |
| Live PR (Phase 2) | **PASS** (PR.1–PR.6, PR.8) | job `pr_created` on attempt 1, 3,784 tokens; PR from `patchpr/…` by the App's bot, `client.py` only; sandbox `pytest -q` passed; no secrets in PR body or logs |
| K-02 live token budget | **PASS, pre-call scope** (K-02.1–K-02.6) | `max_tokens_per_job` 1400: job ends `token_budget` before any provider call, stays so across retries with 0 tokens and 0 provider calls, 4th retry → 409; Groq usage unchanged |
| K-02 mid-run stop | **Not demonstrated** (Finding B) | — |
| Revocation (Phase 4) | **PASS** | repo removed from installation → job `failed` at `clone`, 0 tokens; re-added → job passes clone again |
| Trivy 0.77.0 (HIGH/CRITICAL, fixable) | service **0**; sandbox 22 (RA-1); `postgres:16-alpine` 26 (RA-2) | before the bump: 85 / 128 / 26 |

New findings:

| ID | Sev. | Finding | Status |
|---|---|---|---|
| B (K-02) | Medium | The budget gives each provider call `max_tokens` = remaining − estimated prompt and refuses only below 256. Groq's allowed tenant models all reason first, so a tight budget ends in Groq `400 json_validate_failed` ("max completion tokens reached…"), reported as `error_stage` `migration`, not `token_budget`; the reservation is refunded as "not billed" (`patcher.py:589-590`). Groq did not bill those calls in this run, so no under-count occurred. | **Fixed in code, unit-tested; live re-run pending.** Reasoning models (`openai/gpt-oss-*`, `qwen/qwen3*`) now need prompt + 2048 output tokens before a call is sent (others keep 256); below that the call is refused with `token_budget` and 0 provider calls. A budget-clamped request that Groq rejects with "max completion tokens" is also reported as `token_budget`. Such 400s are still refunded (Groq did not bill them in this run). Live K-02 mid-run stop against Groq not yet re-verified. Tests: `tests/test_m2_finding_b_reasoning_budget.py` |
| RA-1 | Medium | Sandbox: npm-bundled `tar` 7.5.22 (22 HIGH); every npm line (10/11/12) bundles it. Reachable via `npm ci` on tenant repos, contained by the sandbox. | Risk-accepted until 2027-01-10 or before beta |
| RA-2 | Low | `postgres:16-alpine`: `gosu` built with Go 1.24.6 (1 CRITICAL + 25 HIGH). Runs once at container start to drop privileges; not reachable. Upstream has no rebuild yet. | Risk-accepted until 2027-01-10 or before beta |
| L-1 | Low | Locator: calls through aliased imports (`from m import f as g`) are not traced, so such call sites are missed. Test files reached via callers become AI edit targets (one provider call each). | **Fixed (renamed imports)**: `from m import f as g; g()` and TS `import { f as g }` are now traced (`import m as x; x.f()` already was). Test files as caller targets: unchanged, open |
| E-1 | Low | `examples/live_demo` cannot reach `pr_created` unattended: its v2 renames `payer`→`payer_id` and `charge_id`→`payment_id`, which the differ can only infer (`requires_review`), and its test is a caller target. The test org used a v2 without renames. | **Fixed**: `live_demo` v2 now keeps `operationId` `createCharge`, `payer` and `charge_id` (4 changes, none `requires_review`); its test fails on v1. The inferred-move review case is kept as a unit test. Not re-run live |
| H-1 | Low | `deploy/staging/down.sh` leaves the anonymous volume of the `patchpr-staging-restore` helper (`checks.py` starts it with `docker run -d`, `down.sh` removes it without `-v`). | **Fixed**: `down.sh` and `checks.py` remove it with `docker rm -fv`. Not re-run live |

Still untested: a K-02 stop between two successful provider calls (Finding B fix, not yet re-run
live), the Gemini provider, load, and any multi-host topology.

## 0b. B-7: live GitHub webhooks (2026-12-12)

Verified against a live, publicly reachable PatchPR API on Render Free (Docker image) with Neon Free
PostgreSQL (`sslmode=require`, schema at migration `0011`), receiving deliveries from the test
GitHub App. **Result: PASS.**

| Check | Result | Evidence |
|---|---|---|
| Unsigned webhook | **PASS** | rejected `401` |
| Real GitHub HMAC (`X-Hub-Signature-256`) | **PASS** | GitHub-signed deliveries accepted |
| Push to a `pending` repository | **PASS** | `200` `ignored` / `repo_not_registered_for_tenant` |
| `openapi.json` push to a `verified` repository | **PASS** | `202` `queued` |
| Redelivery (same `X-GitHub-Delivery`) | **PASS** | `200` `duplicate`, same `job_id` |
| Push changing only `README.md` | **PASS** | `200` `ignored` / `no_openapi_spec_changed` |
| `installation_repositories` / `removed` | **PASS** | `200` `revoked`; repository immediately `rejected` |

Notes: Render Free and Neon Free are a test setup, not a production tier. At the time of this run
`/docs` and `/openapi.json` were unauthenticated on the public host (F-5); they are now disabled by
default (section 0).

## 1. Verdict

**Ready for a private staging deployment with fake or test-only credentials, on a dedicated host,
reachable only by operators.** Every staging control that could be exercised locally behaves as
designed: 50 of 50 runnable control checks pass on a live stack (PostgreSQL 16, API, containerized
worker, real Docker sandbox).

**Not ready for a staging run that uses a real GitHub App installed outside a test organization,
real AI-provider keys, or any customer.** Five defects were confirmed on the live stack (section
4). Two of them (F-1, F-4) let costs or actions escape tenant controls once real credentials exist.
Two verification areas are blocked on test credentials that do not exist yet (section 7).

Passing unit tests and these checks is not evidence of production readiness. No external
penetration test, load test, image vulnerability scan or failure-injection under load was run.

## 2. What was inspected

| Item | State |
|---|---|
| Git | Branch `fix/post-remediation-audit`, tree clean, 6 remediation commits on top of `a495cb1`; none modified |
| `docs/deployment.md` | Matches HEAD; requirements converted to the checklist in section 3 |
| `docker/Dockerfile.service` | python:3.12.8-slim-bookworm + docker:27.5.1-cli; non-root UID 10010; healthcheck `/health` |
| `docker/Dockerfile.sandbox` | Verification image, UID 10001 |
| `deploy/compose.yaml` | postgres:16-alpine, api, worker; validated with `docker compose config -q` |
| Toolchain used | Docker Engine 29.9.2, Compose 5.6.1, Python 3.14 venv (host tests) |

## 3. Deployment prerequisites checklist

Status: ☑ verified in this assessment · ☐ operator action required · ⚠ decision required

**Host**
- ☐ Dedicated VM for the worker (the Docker socket is root-equivalent; `docs/deployment.md`). Nothing else of value on it.
- ☐ Docker Engine with Compose v2 supporting `--wait` (verified on Engine 29.9.2 / Compose 5.6.1).
- ☐ Optional hardening: rootless Docker or gVisor (`runsc`) for sandboxes.
- ☐ Host firewall: no inbound except SSH (operators) and, if used, the reverse proxy.
- ☑ API publishes only on `127.0.0.1` (S-05).

**Images**
- ☐ `docker compose -f deploy/compose.yaml --profile build build` (service + sandbox images).
- ☐ Vulnerability scan of both images (**not done here**: no scanner installed; see B-6).
- ☐ Pin base images by digest for anything beyond staging.

**Filesystem**
- ☐ Work directory owned by the worker UID, same absolute path on host and in container:
  `sudo install -d -o 10010 -g 10010 -m 0700 /var/lib/patchpr/work` (worker refuses to start otherwise; verified in `ded0ee0`).
- ☐ GitHub App private key file readable by UID 10010 (mounted read-only). A root-owned `0600` file will not be readable. **Not exercised here** (fake key, world-readable).

**Secrets** (all generated fresh for staging; never reuse production values)
- ☐ `POSTGRES_PASSWORD`: **URL-safe** (hex). It is interpolated unescaped into `DATABASE_URL`; `@ / : ? #` break the connection string.
- ☐ `PATCHPR_API_KEY`, `GITHUB_WEBHOOK_SECRET`, `PATCHPR_METRICS_TOKEN`: random, ≥ 32 chars.
- ☐ `PATCHPR_MASTER_KEY`: 32 random bytes, base64. **Escrow it separately from database backups**: without it, restored tenant keys are unrecoverable (B-04).
- ☐ `deploy/api.env`, `deploy/worker.env`: mode 0600, git-ignored (verified ignored).
- ⚠ Secrets are plain environment variables, readable via `docker inspect` by anyone with Docker access (X-05). Acceptable for staging only if Docker access = operators.

**GitHub** (blocks live V-03 / end-to-end PR flow)
- ⚠ A **private** test GitHub App, installed only on a dedicated test organization with throwaway repos. Never the production App.
- ⚠ Webhook delivery path: GitHub must reach `POST /webhooks/github`, which conflicts with "no internet exposure". Options: (a) replay signed payloads locally (what the harness does); (b) a relay such as smee.io (a third party sees payloads; test data only); (c) a temporary authenticated tunnel. Decide before live webhook testing.
- ☐ Fix or mitigate F-1 before installing any App that people outside the test org can install.

**AI providers** (blocks live K-02)
- ⚠ Test-only provider keys with a hard spend cap at the provider. Leave **platform** keys (`GROQ_API_KEY`, `GEMINI_API_KEY`) unset in `worker.env` until F-1 is fixed.

**Operations**
- ☐ Backups: scheduled `pg_dump -Fc`, encrypted, with a tested restore (procedure verified: B-01–B-04).
- ☐ Prometheus scraping API and worker with `PATCHPR_METRICS_TOKEN`; alerts from `docs/deployment.md`.
- ☐ Log shipping. Disable or redact uvicorn access logs first (F-2).
- ☐ Reverse proxy with TLS **only if** operators need remote access; otherwise SSH port-forward to `127.0.0.1:8000`.

## 4. Findings

Severity is for a staging deployment that later receives real test credentials.

| ID | Sev. | Finding | Evidence | Recommended fix (not implemented: assessment only) |
|---|---|---|---|---|
| **F-1** | High | A signed `push` from a GitHub installation that belongs to **no tenant** is queued as a **platform job**. It runs with the operator's GitHub App installation token and platform AI keys if configured. Anyone able to install the App can trigger AI spend and PRs outside every tenant limit. | W-07: `202 queued`, stored `tenant_id NULL`, `installation_id 990099`. Code: `patchpr/api/routes/webhooks.py` `else:` branch uses `PATCHPR_WEBHOOK_ROUTES` with an empty default and still enqueues. | Multi-tenant mode: ignore pushes whose installation has no tenant; or enqueue platform jobs only for repos explicitly listed in `PATCHPR_WEBHOOK_ROUTES`. Interim: private App and no platform AI keys. |
| **F-2** | Medium | uvicorn access log writes request paths **with query strings** verbatim, bypassing redaction. Server and access logs are plain text, not JSON. | X-06: `?access_token=ghp_…` found verbatim. M-05: 12–13 plain-text lines per run. | Run uvicorn with `--no-access-log` and log requests in middleware without query strings, or route uvicorn loggers through `JsonFormatter`. Same review for the reverse proxy's access log. |
| **F-3** | Medium | `test_cmd` is redacted **on output** only. The raw value is stored in `migration_jobs` and therefore in every backup. | X-01/X-02 pass (API shows `[REDACTED]`). X-04: raw token present in `migration_jobs.test_cmd`. | Reject or redact secrets in `test_cmd` before persistence (the worker needs the command, not a secret). Interim: document that `test_cmd` must not contain secrets. |
| **F-4** | Medium | No attempt counter or retry limit. A job that crashes or hangs its worker is reclaimed after every lease expiry, forever. Each claim builds a **new** `TokenBudget`, so `max_tokens_per_job` does not bound total spend across reclaims. | R-05: events `job_claimed ×2` and no counter column. Code: `claim_next_job` recovers any expired lease; `_with_token_budget` creates `TokenBudget(limit)` per claim. | Add `attempts` (additive migration) plus `max_attempts` → `failed` with stage `poison`; carry budget usage across attempts. |
| **F-5** | Low | `/docs`, `/redoc` and `/openapi.json` are served without authentication. | Route listing. | Disable docs in service mode or require auth. **Fixed (section 0): disabled unless `PATCHPR_ENABLE_DOCS`.** |
| R-1 | Risk | Worker controls the Docker daemon (root-equivalent on its host). | By design (S-08). | Dedicated VM; rootless Docker or gVisor. |
| R-2 | Risk | Secrets in environment variables are visible via `docker inspect`; `DATABASE_URL` contains the DB password. | X-05. | File-mounted secrets or a secret manager for anything beyond staging. |
| R-3 | Risk | Worker has no container healthcheck: a hung (not crashed) worker stays "running". | `healthcheck: {disable: true}`. | Alert on `patchpr_worker_jobs_in_progress` and job age; or a heartbeat file healthcheck. |
| R-4 | Risk | Crash recovery waits for lease expiry: default 300 s per stuck job. | R-03 recovered in 5 s only because the test lease was 5 s. | Acceptable; tune `--lease-seconds` if needed. |
| R-5 | Risk | `backend` network has outbound internet for all services, including PostgreSQL. | compose.yaml | Separate `internal: true` network for PostgreSQL. |
| R-6 | Risk | GitHub API base URL is hard-coded, so ownership checks and PR creation cannot run against a mock. | `client.py` `api_base="https://api.github.com"`. | Real test App required (V-03 BLOCKED). |
| R-7 | Risk | During a database outage, API requests get `503` (rate-limit store fails closed). | P-01: recovered 2 s after restart. | Expected; alert on it. |

## 5. Staging design (as tested)

```
operator ──ssh -L──> 127.0.0.1:8000 ─> api (UID 10010, read-only, no caps) ─┐
signed webhook replay (harness) ────────────────────────────────────────────┤
                                                                             ├─> postgres:16 (named volume)
worker (read-only, no caps, docker group, work dir bind-mounted at same path)┘
   └─> Docker daemon ─> sandbox (UID 10001, --network=none, read-only, limits)
```

- `deploy/staging/up.sh`: generates fresh random secrets, staging env files and a fake (unregistered)
  App key into `$PATCHPR_STAGING_DIR` (default `~/.cache/patchpr-staging`, created with umask 077),
  and starts Compose project `patchpr-staging` with `deploy/staging/compose.staging.yaml`, which
  points the services at those env files. The real `deploy/*.env` files are never read, written or
  deleted. It refuses to start without the sandbox image, and the stack runs with `GITHUB_APP_ID` **empty**, so the worker makes
  no GitHub calls.
- `deploy/staging/checks.py`: stdlib-only driver for the verification plan below; prints
  PASS/FAIL/BLOCKED/RISK with evidence and writes `results.json`. A crashed phase is reported as
  FAIL, never skipped.
- `deploy/staging/down.sh`: removes only Compose project `patchpr-staging` (containers, network, its
  volume), the two fixed-name helper containers and the generated state; it exits with an error
  instead of guessing when no staging state exists. `checks.py` likewise refuses to run against any
  other Compose project.

Isolation guarantees of the test run: no real credentials; API on loopback; webhook jobs that would
fetch specs from GitHub are deleted while the worker is stopped; job spec URLs use the reserved
`.invalid` TLD; BYOK provider keys are written through the vault directly (the API's key-save
endpoint validates keys against the provider over the internet, so it is not called).

## 6. Security verification matrix

| Requirement | Control | Check(s) | Result |
|---|---|---|---|
| API cannot act on GitHub | No App key or Docker socket in API container or env | S-06, S-07 | PASS |
| Least privilege, API | UID 10010, read-only rootfs, `cap_drop ALL`, no-new-privileges | S-04 | PASS |
| Not internet-exposed | Loopback-only port | S-05 | PASS |
| Image hygiene | No `.env`, keys, `.git`, tests in image | S-09 | PASS |
| Image CVEs | Scanner | — | BLOCKED (B-6) |
| Repo ownership before jobs | Pending until worker verifies; jobs refused meanwhile | V-01, V-02, W-03 | PASS |
| Fail closed without GitHub | Stays pending with reason; retries | V-03a | PASS |
| Ownership decision vs real GitHub | Worker App check | V-03 | BLOCKED (B-1) |
| Webhook authenticity | HMAC-SHA256; tampered body rejected | W-01, W-02 | PASS |
| Webhook idempotency | `X-GitHub-Delivery` dedupe | W-05 | PASS |
| Cross-tenant webhook | B's installation cannot trigger A's repo | W-06 | PASS |
| Untenanted installations | Not processed in SaaS mode | W-07 | **FAIL (F-1)** |
| Tenant isolation, API | Cross-tenant reads/writes/deletes and admin ops refused | T-01, T-02 | PASS |
| No platform-credential fallback | Tenant job without BYOK key fails `provider_auth` | R-04 | PASS |
| Token budget | Per-tenant cap stored; enforced per AI call | K-01; offline tests | PASS (config) / BLOCKED live (B-2) |
| Token budget across retries | Budget survives reclaim | R-05 (code) | **FAIL (F-4)** |
| Distributed rate limiting | Shared DB counters across replicas; per-tenant buckets | L-01, L-02, L-03 | PASS (exactly 30/50 allowed across 2 replicas) |
| Sandbox isolation | UID 10001, no secrets, no docker.sock, no App key, read-only, `network=none` | D-01–D-04 | PASS |
| Crash recovery | Expired lease reclaimed by another worker | R-02, R-03 | PASS |
| Poison-job containment | Attempt limit | R-05 | **FAIL (F-4)** |
| Process restart | SIGKILL'd worker and API restarted by policy | U-01, U-02 | PASS |
| DB restart tolerance | API recovers without restart; pool reconnects | P-01, P-02 | PASS |
| Persistence | Data and migrations survive `down`/`up` | P-03 | PASS |
| Backup confidentiality | BYOK keys encrypted in dump | B-01 | PASS |
| Restore | Fresh PG16 restore; counts match; schema ready | B-02, B-03 | PASS |
| Key escrow | Wrong master key cannot decrypt (InvalidTag) | B-04 | PASS (proves the master key must be escrowed) |
| Metrics access | 401 without/wrong/admin token; 200 with metrics token (API and worker) | M-01, M-03 | PASS |
| Metrics cardinality/leak | Route templates only | M-02 | PASS |
| Log redaction, app | No staging secret in any container log | X-03 | PASS |
| Log redaction, access log | Query strings | X-06 | **FAIL (F-2)** |
| Secrets at rest | No secrets in job rows/events | X-04 | **FAIL (F-3)** |
| Structured logs | App JSON / uvicorn JSON | M-04 / M-05 | PASS / **FAIL (F-2)** |
| Secret exposure via Docker | Env vars visible to `docker inspect` | X-05 | RISK (R-2) |

## 7. Test execution report

**Offline (host, `venv/bin/python`)**

| Suite | Command | Result |
|---|---|---|
| Unit/integration | `pytest -q` | 428 passed, 3 deselected (opt-in markers) |
| Docker live | `pytest -m docker_live` | 2 passed |
| PostgreSQL live | `pytest -m postgres_live` (earlier today, same HEAD) | 1 passed |
| Lint | `uvx ruff check patchpr tests` | 823 findings (baseline 825; no new ones) |

**Live private staging (`deploy/staging/checks.py`)**: fresh stack per run, all torn down afterwards.

Final run: **50 PASS · 5 FAIL · 2 BLOCKED · 1 RISK · 1 INFO**, reproduced identically by two
further runs of the in-repo copy of the harness. The last run's secret scan (X-03) covered all 120
log lines of the run, including those from before the `down`/`up` persistence test.

| Area | IDs | Pass | Fail | Blocked |
|---|---|---|---|---|
| Startup & hardening | S-01–S-10 | 10 | 0 | 0 |
| Metrics & observability | M-01–M-05 | 4 | 1 (M-05) | 0 |
| Tenant isolation | T-01–T-02 | 2 | 0 | 0 |
| Repository ownership | V-01, V-02, V-03a, V-03 | 3 | 0 | 1 |
| Docker sandbox | D-01–D-04 | 4 | 0 | 0 |
| Webhooks | W-00–W-07 | 7 | 1 (W-07) | 0 |
| Crash recovery & retries | R-01–R-05 | 4 | 1 (R-05) | 0 |
| Token budget | K-01, K-02 | 1 | 0 | 1 |
| Distributed rate limiting | L-01–L-03 | 3 | 0 | 0 |
| Startup & recovery | U-01–U-02 | 2 | 0 | 0 |
| PostgreSQL persistence | P-01–P-03 | 3 | 0 | 0 |
| Backup & restore | B-01–B-04 | 4 | 0 | 0 |
| Secret redaction | X-01–X-06 | 3 | 2 (X-04, X-06) | 0 (+X-05 RISK) |

Selected evidence:
- L-02: two replicas, 25 requests each, concurrently → 15 + 15 allowed, 10 + 10 denied (limit 30).
- R-02/R-03: simulated worker claimed the job, exited 137 mid-job; the real worker reclaimed it after the 5 s lease and finished it (`failed`, `provider_auth`: correct for a tenant without a key).
- U-01/U-02: SIGKILL from the host to the container's main process; both back in ≤ 6 s (API healthy).
- P-01: API ready 2 s after a PostgreSQL restart with no API restart.
- B-02: restored row counts identical (tenants 4, jobs 1, repositories 2, keys 1, events 5, migrations 9).
- D-03: sandbox could not connect to `postgres:5432` or `1.1.1.1:53`.

Harness defects found and fixed during the assessment (none affected product code):
`docker kill` counts as a manual stop and is never restarted, so crashes are now simulated by
SIGKILL from the host. A helper exec'd into the stopped worker. A keyword-only argument was passed
positionally. A start-up log race. The job-detail response shape was wrong. `kill -9 0` was reachable
when a container was down and killed the harness's own process group, so it is now guarded.
`GPG_KEY` (the Python base image's public release-key fingerprint) was a false positive. The secret
scan missed logs discarded by `compose down`, so they are now saved first.

## 8. Remaining blockers

| # | Blocker | Blocks | Needed |
|---|---|---|---|
| B-1 | No test GitHub App / test org | V-03 live verification, clone/push/PR end-to-end, App-key file permissions | Private test App + test org + throwaway repos (owner action) |
| B-2 | No test AI provider keys | K-02 live token-budget enforcement, full migration run | Spend-capped test keys (owner action) |
| ~~B-3~~ | F-1 untenanted installations run as platform jobs | — | Resolved in `4db2d91` |
| ~~B-4~~ | F-4 no retry limit; budget resets per claim | — | Resolved in `4ba15c6` |
| ~~B-5~~ | F-2 / F-3 secrets in access logs and in `test_cmd` at rest | Old backups only (see section 0) | Resolved in `c7c18f3`, `09deb3a` |
| ~~B-9~~ | N-1 connection pool fails fast under concurrency | — | Fixed; a load test is still outstanding |
| B-6 | No image vulnerability scan | Image sign-off | Install a scanner (e.g. Trivy); a change outside the repo, so not done |
| ~~B-7~~ | Webhook delivery path undecided | — | Resolved 2026-12-12: live GitHub webhooks to a public Render Free API + Neon Free PostgreSQL, all checks PASS (section 0b) |
| B-8 | Dedicated staging host not provisioned | Any non-laptop staging | Infrastructure (owner action) |
| — | Not attempted | Load/soak test, external pentest, DR drill on real infra, alert rules | Out of scope here |

## 9. Commands to run when staging is ready

All from the repository root. Review `deploy/staging/up.sh` before running it.

```sh
# 0. State directory for generated fake secrets and results (outside the repo, mode 0700)
export PATCHPR_STAGING_DIR=~/.cache/patchpr-staging
install -d -m 0700 "$PATCHPR_STAGING_DIR"
docker compose version          # must support `up --wait`

# 1. Build the sandbox image (up.sh builds the service image)
docker build -f docker/Dockerfile.sandbox -t patchpr-sandbox:latest .

# 2. Start private staging (fake secrets, API on 127.0.0.1:18090, no GitHub App ID)
deploy/staging/up.sh
. "$PATCHPR_STAGING_DIR/secrets.env"

# 3. Run the verification plan (stdlib Python 3.10+; ~6 minutes)
python3 deploy/staging/checks.py | tee "$PATCHPR_STAGING_DIR/checks.log"
#    results: $PATCHPR_STAGING_DIR/results.json ; expected today: 50 PASS, 5 FAIL, 2 BLOCKED

# 4. Offline suites on the same commit
venv/bin/python -m pytest -q
venv/bin/python -m pytest -q -m docker_live
PATCHPR_TEST_DATABASE_URL=postgresql://... venv/bin/python -m pytest -q -m postgres_live

# 5. Manual backup drill (stack running)
docker exec patchpr-staging-postgres-1 pg_dump -U patchpr -d patchpr -Fc > "$PATCHPR_STAGING_DIR/backup.dump"

# 6. Tear down (removes this stack's containers, network, volume and env files only)
deploy/staging/down.sh
```

When B-1 and B-7 are resolved, the live GitHub steps are: put the test App ID in
`deploy/worker.env`, mount its key with `GITHUB_APP_PRIVATE_KEY_FILE` (readable by UID 10010),
register a test-org repository, and confirm `verification_status` becomes `verified` and, for a
repository outside the installation, `rejected`.
