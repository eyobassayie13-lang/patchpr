# PatchPR — Project Status

**As of:** 2026-12-13 · **Branch:** `feat/tenant-me-and-disable-public-docs` (on `master`
`d0b2447`, which includes PRs #1–#3) · **Version:** `0.9.0.dev0`, unreleased (last release tag
`v0.8.0` → `5c4c198`, unchanged)

**Staging Milestone 2 (live test GitHub App + Groq key, dedicated VM) is done:** V-03, a real PR,
K-02 (pre-call scope) and revocation pass. The new medium finding (B) is fixed in code and
unit-tested; a live re-run of the K-02 mid-run stop against Groq is still pending.
Details: `docs/staging-readiness.md` section 0a.

**B-7 (live GitHub webhooks) passed on 2026-12-12** against a public Render Free API with Neon Free
PostgreSQL (schema `0011`): signature checks, pending/verified routing, redelivery dedupe, non-spec
pushes and live repository removal all behave as designed. Details: section 0b.

## Bottom line: are we ready for SaaS?

**No — not for a public or paying SaaS launch.** The code is ready for the next step: a
**private staging run with a real test GitHub App and spend-capped AI keys**, followed by a
**closed beta** with a few trusted tenants once that run passes.

| Stage | Ready? | What stands in the way |
|---|---|---|
| Private staging, fake credentials, local or dedicated host | **Yes** | Nothing. Verified: 57 PASS, 0 FAIL on a live stack |
| Private staging with a real **test** GitHub App + test AI keys | **Yes, verified 2026-12-11/12** | Nothing; live GitHub webhooks verified 2026-12-12 (B-7) |
| Closed beta (a few trusted tenants, no SLA) | **Not yet** | Live re-check of Finding B (K-02 mid-run), backups, basic alerting |
| Public / paying SaaS | **No** | Everything in "Not code" below, plus a load test and an external penetration test |

All security findings from the staging assessment that could be fixed in code are fixed (F-1 to
F-4, N-1). What remains is mostly infrastructure, credentials, operations and legal work, which
cannot be done from this repository.

## What the code does today (verified)

| Control | Status | Evidence |
|---|---|---|
| Tenant isolation (API, keys, repos, jobs) | Done | Unit + staging T-01/T-02 |
| Repository ownership verified by the worker; API holds no GitHub App key | Done | Staging V-01..V-03a, S-06/S-07; live V-03 (Milestone 2) |
| End-to-end migration opens a real PR (App bot, client code only, sandbox tests pass) | Done | Milestone 2 PR.1–PR.6, PR.8 |
| Removing a repo from the installation stops jobs before any AI call | Done | Milestone 2 RV.2/RV.3 |
| Only tenants or explicitly routed repos can trigger work (F-1) | Done | 17 tests + staging W-07 |
| Installation removal/suspension revokes repositories; worker re-checks ownership before using credentials | Done | F-1 tests incl. races (SQLite + PostgreSQL) |
| API docs (`/docs`, `/redoc`, `/openapi.json`) off by default; `PATCHPR_ENABLE_DOCS` opts in (F-5) | Done | `tests/test_tenant_me_and_docs_gate.py` |
| Webhook HMAC auth and redelivery dedupe | Done | Staging W-01..W-06; live GitHub deliveries (B-7, 2026-12-12) |
| Docker sandbox: non-root, no network, read-only, no secrets | Done | Staging D-01..D-04, docker-live tests |
| Per-tenant token budget, persisted across retries and crashes (F-4) | Done (pre-call refusal verified live; Finding B fixed and unit-tested, mid-run stop not yet re-verified live) | 15 tests + PostgreSQL + staging R-06 + live K-02 |
| Bounded retries; crash-looping jobs stop (F-4) | Done | Staging R-05/R-05b |
| Shared rate limits across API replicas | Done | Staging L-01..L-03 |
| No credentials in request logs; JSON logs everywhere (F-2) | Done | Real-`uvicorn` tests + staging M-05/X-06 |
| No credentials stored via `test_cmd` (F-3) | Done (best-effort detection) | 35 tests + staging X-01/X-04 |
| DB connection pool waits instead of failing under concurrency (N-1) | Done | 5 tests + PostgreSQL test |
| Crash recovery, restarts, DB restart, persistence | Done | Staging R-01..R-04, U-01/U-02, P-01..P-03 |
| Backup and restore (encrypted tenant keys) | Procedure verified | Staging B-01..B-04 |
| Metrics (token-protected) and structured logs | Done | Staging M-01..M-05 |

Test results on the final commit: **506 offline tests passed**, **2 Docker sandbox tests passed**,
**7 PostgreSQL 16 tests passed**, staging **57 PASS · 0 FAIL · 2 BLOCKED · 1 RISK**. Lint: no new
findings (823, baseline 825).

## Open items

### Blockers you must resolve (owner actions, not code)

None open. Done in Milestone 2: B-1 (test App + org), B-2 (Groq key; Gemini untested), B-6 (Trivy:
see RA-1, RA-2 below), B-8 (dedicated VM). Done 2026-12-12: B-7 (live GitHub webhooks to a public
Render Free API + Neon Free PostgreSQL; `docs/staging-readiness.md` section 0b).

### Remaining code / config risks (known, accepted for staging)

| ID | Sev. | Item |
|---|---|---|
| R-2 | Medium | Secrets are env vars, readable via `docker inspect` by anyone with Docker access; use a secret manager in production |
| R-3 | Low | No container healthcheck for the worker; rely on metrics alerts |
| R-5 | Low | PostgreSQL's network has outbound internet in the reference compose file |
| — | Medium | Secret redaction (logs, `test_cmd`) is best-effort; opaque values without a telling name are not detected |
| — | Medium | Sandboxes are ordinary containers, not VMs; consider gVisor/Kata for untrusted tenant code |
| — | Low | F-4 over-counts tokens when a provider call times out (budget may run out early on flaky networks) |
| — | Low | Untenanted jobs queued before this upgrade are not re-checked; drain the queue before upgrading |
| B | Medium | Reasoning models and a tight token budget: **fixed in code** (2048-token floor for `openai/gpt-oss-*` / `qwen/qwen3*`, truncation 400 → `token_budget`); live K-02 mid-run re-run pending |
| RA-1 | Medium | Sandbox: npm-bundled `tar` 7.5.22 (22 HIGH, no npm release fixes it); risk-accepted until 2027-01-10 / before beta |
| RA-2 | Low | `postgres:16-alpine` `gosu` Go stdlib CVEs (not reachable); risk-accepted until 2027-01-10 / before beta |
| L-1 | Low | Calls through renamed imports are now traced (fixed); test files still become AI edit targets |
| E-1 / H-1 | Low | Fixed: `live_demo` is now an unattended breaking change; `down.sh` removes the restore helper's volume (neither re-run live) |

### Not code (required before any public SaaS)

- External **penetration test**.
- **Load / soak test** (N-1 fixed the pool failure mode, but capacity is unmeasured).
- **Billing** and plan enforcement.
- **Terms of service, privacy policy, data-processing agreement.** Tenant code is sent to the
  tenant's chosen AI provider with the tenant's own key.
- **Operations:** TLS reverse proxy, secret manager, key rotation, encrypted backups with a
  scheduled restore drill, `PATCHPR_MASTER_KEY` escrow, alerting, on-call, incident response,
  status page.

## Recommended next steps, in order

1. Done (Milestone 2): VM, image scan, test App and keys, V-03, K-02 (pre-call), live PR, revocation.
2. Done: base images merged (PR #1); Finding B, H-1, E-1, L-1 fixed in code. Next live run: re-run
   K-02 for a mid-run stop against Groq and the `live_demo` path to `pr_created`.
3. Done 2026-12-12: B-7 live GitHub webhooks. Still: review RA-1/RA-2 by 2027-01-10.
4. Done: F-5 (docs off by default). Still: move secrets to a secret manager, add alerting; run a
   load test.
5. Closed beta with 2–3 trusted tenants. In parallel: pentest, legal documents, billing.
6. Only then: public launch and a `v0.9.0` release tag.

## Where to look

- `docs/staging-readiness.md`: the full assessment, security matrix, per-check evidence, and the
  status of each finding (section 0).
- `docs/deployment.md`: how to deploy, scale and operate.
- `deploy/staging/`: reproducible private staging (`up.sh`, `checks.py`, `down.sh`).
- `CHANGELOG.md` `[Unreleased]`: every behaviour change, with its tests.

## Commit history of this work (oldest first, after `22e2fd8`)

| Commit | Change |
|---|---|
| `e320106` | Staging readiness assessment |
| `34de7d0` | Staging scripts can no longer touch other Compose projects or real env files |
| `4db2d91` | F-1: no work for installations no tenant owns |
| `c7c18f3` | F-2: no query strings or credentials in request logs |
| `09deb3a` | F-3: credentials in `test_cmd` refused; stored ones redacted |
| `230df2e` | Staging check updated for F-3 |
| `4ba15c6` | F-4: bounded retries; token budget persisted across retries |
| `4b1ebac` | Live staging checks for F-4; assessment status update |
| `cbe53a2` | N-1: wait for a free DB connection instead of failing |
| `9e14ad1` | Status summary |
| `0b6283e` | Base images bumped and pinned by digest (Trivy: service 0 fixable HIGH/CRITICAL) |
| `7e950c3` | Staging Milestone 2 results |
| `6d486c5`…`9a38e4e` | Fixes for Milestone 2 findings B, H-1, E-1, L-1; master CI fix (PR #2) |
| `c2fdb42` | B-7 live GitHub webhooks: PASS (PR #3) |
| (this change) | `GET /tenants/me`; F-5 fixed (API docs off unless `PATCHPR_ENABLE_DOCS`) |
