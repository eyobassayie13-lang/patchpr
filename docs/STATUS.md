# PatchPR — Project Status

**As of:** 2026-12-10 · **Branch:** `master` (fast-forwarded from `fix/post-remediation-audit`) ·
**Version:** `0.9.0.dev0`, unreleased (last release tag `v0.8.0` → `5c4c198`, unchanged)

## Bottom line: are we ready for SaaS?

**No — not for a public or paying SaaS launch.** The code is ready for the next step: a
**private staging run with a real test GitHub App and spend-capped AI keys**, followed by a
**closed beta** with a few trusted tenants once that run passes.

| Stage | Ready? | What stands in the way |
|---|---|---|
| Private staging, fake credentials, local or dedicated host | **Yes** | Nothing. Verified: 57 PASS, 0 FAIL on a live stack |
| Private staging with a real **test** GitHub App + test AI keys | **Yes, once you create them** | B-1, B-2, B-7 below (owner actions, not code) |
| Closed beta (a few trusted tenants, no SLA) | **Not yet** | The live end-to-end run above, image scan, dedicated worker host, backups, basic alerting |
| Public / paying SaaS | **No** | Everything in "Not code" below, plus a load test and an external penetration test |

All security findings from the staging assessment that could be fixed in code are fixed (F-1 to
F-4, N-1). What remains is mostly infrastructure, credentials, operations and legal work, which
cannot be done from this repository.

## What the code does today (verified)

| Control | Status | Evidence |
|---|---|---|
| Tenant isolation (API, keys, repos, jobs) | Done | Unit + staging T-01/T-02 |
| Repository ownership verified by the worker; API holds no GitHub App key | Done | Staging V-01..V-03a, S-06/S-07 |
| Only tenants or explicitly routed repos can trigger work (F-1) | Done | 17 tests + staging W-07 |
| Installation removal/suspension revokes repositories; worker re-checks ownership before using credentials | Done | F-1 tests incl. races (SQLite + PostgreSQL) |
| Webhook HMAC auth and redelivery dedupe | Done | Staging W-01..W-06 |
| Docker sandbox: non-root, no network, read-only, no secrets | Done | Staging D-01..D-04, docker-live tests |
| Per-tenant token budget, persisted across retries and crashes (F-4) | Done | 15 tests + PostgreSQL + staging R-06 |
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

| # | Item | Why it matters |
|---|---|---|
| B-1 | Create a **private test GitHub App** and a test organization with throwaway repos | Ownership checks, clone, push and PR creation have never run against real GitHub |
| B-2 | Get **spend-capped test AI keys** (Groq/Gemini) | Token budgets are proven with mocks only, not with a real provider |
| B-7 | Decide how GitHub webhooks reach a private staging API (replay / relay / tunnel) | Live GitHub-originated webhooks are untested |
| B-6 | Run an **image vulnerability scan** (e.g. Trivy) on both images | Base images are pinned by tag from 2024–2025; CVEs unknown |
| B-8 | Provision a **dedicated worker host/VM** | The worker's Docker access is root-equivalent on its host |

### Remaining code / config risks (known, accepted for staging)

| ID | Sev. | Item |
|---|---|---|
| F-5 | Low | `/docs`, `/redoc`, `/openapi.json` are unauthenticated |
| R-2 | Medium | Secrets are env vars, readable via `docker inspect` by anyone with Docker access; use a secret manager in production |
| R-3 | Low | No container healthcheck for the worker; rely on metrics alerts |
| R-5 | Low | PostgreSQL's network has outbound internet in the reference compose file |
| — | Medium | Secret redaction (logs, `test_cmd`) is best-effort; opaque values without a telling name are not detected |
| — | Medium | Sandboxes are ordinary containers, not VMs; consider gVisor/Kata for untrusted tenant code |
| — | Low | F-4 over-counts tokens when a provider call times out (budget may run out early on flaky networks) |
| — | Low | Untenanted jobs queued before this upgrade are not re-checked; drain the queue before upgrading |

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

1. B-8 + B-6: provision the worker VM and scan the images.
2. B-1 + B-2 + B-7: create the test GitHub App, test org and capped AI keys; pick the webhook path.
3. Run `deploy/staging/` on that host with the test credentials and complete the two blocked
   checks (V-03 live ownership verification, K-02 live token budget), plus one real
   end-to-end migration that opens a PR in a test repo.
4. Fix F-5, move secrets to a secret manager, add alerting; run a load test.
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
| (this file) | Status summary |
