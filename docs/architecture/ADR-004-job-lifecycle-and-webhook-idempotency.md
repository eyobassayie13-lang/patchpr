# ADR-004: Job Lifecycle, Persistence, and Webhook Idempotency

- **Status:** Accepted (Implementation deferred to Milestone 2C)
- **Date:** 2026-11-25
- **Decision owners:** PatchPR maintainers
- **Related milestone:** 2C
- **Related ADRs:** ADR-001, ADR-002, ADR-003

## Context

Milestone 2C introduces the webhook gateway, signature verification, persistent jobs, delivery deduplication, and a background worker. The architecture blueprint says webhook requests must be handled quickly: receive the event, verify its signature, check relevance, deduplicate the delivery, persist/enqueue a job, and return. It specifically warns against running a long migration inside the webhook request because GitHub may retry deliveries.

The blueprint also distinguishes `Verified` from `PR Created`: a migration can pass verification even when the GitHub push or PR operation later fails. It recommends PostgreSQL for persistence and says a simple database-backed queue is sufficient for the first MVP.

As of v0.2.0, the repository does not yet contain a web API, database, job manager, queue, or worker.

## Decision

For Milestone 2C, use a **FastAPI webhook gateway, PostgreSQL-backed job lifecycle, and separately executable worker**. The webhook handler validates and records an event; it never performs the migration itself.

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
| `verified` | Migration passed the configured checks |
| `pr_created` | GitHub pull request was successfully opened |
| `needs_review` | Safe automatic migration could not be established |
| `failed` | Processing or an integration operation failed |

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

## Implementation scope

This ADR documents the target architecture; it does **not** expand Milestone 2B. Do not add FastAPI, PostgreSQL, persistent jobs, webhook routes, or a queue just to complete the synchronous test-repository PR flow. Implement this ADR in Milestone 2C after the 2B GitHub path is proven.

## Acceptance criteria for Milestone 2C

- Invalid webhook signatures are rejected.
- Repeated delivery IDs create at most one job.
- The webhook handler returns without waiting for migration execution.
- Accepted jobs and event history survive API/worker restarts.
- A worker can claim and process queued jobs with recoverable failure states.
- `verified` and `pr_created` remain distinct, and failed publication does not erase successful verification history.
