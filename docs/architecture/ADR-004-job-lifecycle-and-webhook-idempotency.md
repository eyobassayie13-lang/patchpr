# ADR-004: Job Lifecycle, Persistence, and Webhook Idempotency

- **Status:** Implemented (verified in v0.7.1 and v0.8.0; amended by unreleased post-v0.8.0 remediation, see CHANGELOG `[Unreleased]`)
- **Date:** 2026-11-25 (Modernized 2026-11-30)
- **Decision owners:** PatchPR maintainers
- **Related milestones:** 2C, Pre-SaaS Hardening (`v0.7.1`)
- **Related ADRs:** ADR-001, ADR-002, ADR-003

## Context

PatchPR provides a FastAPI webhook gateway and job control API, constant-time HMAC-SHA256 webhook verification, persistent versioned storage (PostgreSQL with bounded `ThreadedConnectionPool` and `FOR UPDATE SKIP LOCKED`, plus SQLite for local dev/testing), `X-GitHub-Delivery` webhook deduplication, keyset cursor pagination (`/jobs`), `/health` readiness checks, and a standalone durable worker (`patchpr-worker`).

Every job enforces explicit ADR-004 state transitions, immutable SHA-256 OpenAPI spec snapshots (`spec_snapshots`), and per-claim UUID fencing tokens (`claim_token`) with active lease expiry checks.

## Decision

PatchPR uses a **FastAPI webhook gateway, PostgreSQL-backed job lifecycle, and separately executable worker**. The webhook handler validates, deduplicates, and records an event; it never performs the migration itself.

### Webhook acceptance flow

1. Receive the raw request body and required GitHub delivery/event headers.
2. Verify `X-Hub-Signature-256` against the raw body using the configured webhook secret and a constant-time comparison.
3. Reject invalid signatures before processing event content.
4. Accept only configured/relevant event types and actions.
5. Use GitHub's delivery identifier (`X-GitHub-Delivery`) as the idempotency key. Enforce uniqueness in PostgreSQL so concurrent/retried deliveries cannot create multiple jobs for the same delivery.
6. In a database transaction, record the delivery and create the corresponding pending/queued job.
7. Return a success response promptly after the accepted event/job has been durably recorded. Do not wait for repository cloning, model calls, tests, pushing, or PR creation.

If persistence fails before the event is durably accepted, return an error so GitHub can retry. A duplicate delivery already recorded should return a successful response without creating another job.

### Initial queue choice

Use a PostgreSQL-backed queue for the first implementation rather than adding Redis or a separate broker immediately. Workers claim queued jobs atomically, use a bounded lease/claim mechanism to recover jobs after worker interruption, and record state transitions. Revisit a dedicated queue only when throughput/concurrency or operational requirements justify it.

### Job states

Use the lifecycle from the architecture blueprint, with explicit separation between verification and GitHub publication:

| State | Meaning |
|---|---|
| `pending` | Request accepted and job record created |
| `queued` | Waiting for a worker |
| `running` | Diff, locate, patch, and verification are in progress |
| `verified` | Migration passed the configured checks and the patch changed code |
| `pr_created` | GitHub pull request was successfully opened |
| `no_changes` | The specs did not differ; nothing to migrate |
| `no_impact` | The API changed, but no affected code was located |
| `needs_review` | Safe automatic migration could not be established |
| `failed` | Processing or an integration operation failed (including auth, spec fetch, clone, and sandbox preflight) |

> **Amendment (pre-SaaS remediation, 2026-12):** `no_changes` and `no_impact` were split out of
> `verified` and `needs_review` (migration `0007_no_changes_no_impact_statuses`), and
> infrastructure failures moved from `needs_review` to `failed`, so a status never claims more
> than was proven.

Do not collapse `verified` and `pr_created`. A migration may be verified while its push or PR creation fails. Preserve the failure stage in structured job details/events.

### Persistence and audit trail

Use PostgreSQL for job and delivery persistence. The logical data model should include at minimum:

- A migration job with an internal UUID, repository reference, source/API reference where applicable, base commit SHA, status, and timestamps.
- A webhook delivery record with a unique delivery ID, event type, received timestamp, and processing outcome.
- Append-only job events recording state transitions and relevant non-secret details.
- Pull-request metadata associated with the job, including the PR URL and status.

Do not store installation tokens, App private keys, provider API keys, or other credentials in job rows or event JSON. Keep credentials in a dedicated secret store or protected credential mechanism. Scope customer-owned data by organization when the SaaS data model is introduced.

### Retry and duplicate processing

Assume webhook delivery and worker execution are **at least once**, not exactly once. Make effects idempotent:

- Unique delivery ID prevents duplicate jobs from GitHub delivery retries.
- A `delivery_id` supplied to `POST /jobs` is an idempotency key private to the caller: it is stored as `api:<tenant id or _platform>:<key>`, so two tenants (or a tenant and the platform key) may use the same key without seeing or blocking each other's jobs, and an API key can never match a GitHub `X-GitHub-Delivery` GUID (stored unprefixed). Responses show the caller's key without the namespace.
- A job has a stable internal ID used to identify its branch/PR operation.
- A worker re-checks current job state before performing a non-repeatable transition.
- Branch and PR operations should detect an existing result for that job before creating another one.
- Persist each meaningful state transition so an interrupted worker can be diagnosed and safely resumed or marked failed.

## Alternatives considered

- **Run migrations inside the webhook request:** rejected because GitHub expects a prompt response and may retry; long work would hold request resources and create duplicate side effects.
- **No delivery deduplication:** rejected because webhook retries could trigger duplicate jobs, branches, or PRs.
- **In-memory queue:** rejected because jobs would be lost on process restart and would not support durable status tracking.
- **Redis or a dedicated broker from day one:** deferred because the blueprint identifies a database-backed queue as sufficient for the first MVP.
- **Treat verified and PR-created as the same state:** rejected because GitHub publication can fail after verification succeeds.

## Consequences

### Positive

- Webhook handlers remain short and resilient to retries.
- Job progress and outcomes survive process restarts.
- Duplicate deliveries do not create duplicate jobs.
- Migration/verification and GitHub publication failures remain distinguishable.

### Costs and constraints

- PostgreSQL schema, transactional job creation, worker claiming, recovery, and state-transition rules must be implemented and tested.
- At-least-once worker execution requires idempotent GitHub side effects.
- The webhook secret and database credentials need secure operational handling.

## Implementation & Verification (v0.7.1)

- **Modules:** [patchpr/api/app.py](../../patchpr/api/app.py), [patchpr/api/routes/webhooks.py](../../patchpr/api/routes/webhooks.py), [patchpr/api/routes/jobs.py](../../patchpr/api/routes/jobs.py), [patchpr/api/security/auth.py](../../patchpr/api/security/auth.py), [patchpr/api/security/rate_limit.py](../../patchpr/api/security/rate_limit.py), [patchpr/api/security/signatures.py](../../patchpr/api/security/signatures.py), [patchpr/storage/database.py](../../patchpr/storage/database.py), [patchpr/storage/migrations.py](../../patchpr/storage/migrations.py), [patchpr/storage/repositories.py](../../patchpr/storage/repositories.py), [patchpr/jobs/queue.py](../../patchpr/jobs/queue.py), [patchpr/jobs/manager.py](../../patchpr/jobs/manager.py), [patchpr/jobs/worker.py](../../patchpr/jobs/worker.py).
- **Test suites:**
  - `tests/test_webhooks_api.py` & `tests/test_api_security.py`: Constant-time HMAC verification, `X-GitHub-Delivery` deduplication, bearer auth, sliding-window rate limiting, body-size limits, cursor pagination, readiness probes.
  - `tests/test_jobs_and_storage.py` & `tests/test_pre_saas_hardening.py`: Versioned schema migrations (`0001`–`0005`), ADR-004 state-machine transition guards, Postgres connection pooling.
  - `tests/test_worker_reliability.py`, `tests/integration/test_postgres_live.py`, and `tests/integration/test_system_acceptance.py` (`SYS-01`, `SYS-02`, `SYS-03`, `SYS-09`, `SYS-10`).
