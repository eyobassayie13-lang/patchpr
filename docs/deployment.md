# Deploying PatchPR as a hosted service

This guide covers running the API server and worker for multiple tenants. Read
[ADR-002](architecture/ADR-002-worker-execution-and-sandbox-security.md) and
[ADR-003](architecture/ADR-003-github-integration-and-permissions.md) first.

## Topology

```
Internet ──TLS──> reverse proxy ──> API replicas (N) ──┐
GitHub webhooks ─────────┘                              ├──> PostgreSQL
                       Worker host(s), not reachable ──┘
                       from the internet: worker ──> Docker daemon ──> sandbox containers
```

| Component | Holds | Must not hold |
|---|---|---|
| API (`patchpr.api.app:app`) | `PATCHPR_API_KEY`, `GITHUB_WEBHOOK_SECRET`, `PATCHPR_MASTER_KEY`, `DATABASE_URL` | GitHub App key, Docker access |
| Worker (`patchpr-worker`) | GitHub App ID and private key, `PATCHPR_MASTER_KEY`, `DATABASE_URL`, Docker daemon access | Public network exposure |
| Sandbox containers | the repository under test, nothing else | any credential, network access |

`PATCHPR_MASTER_KEY` encrypts tenant provider keys; both processes need it. Losing it makes stored
tenant keys unrecoverable; leaking it with a database dump exposes them. Keep it in a secret
manager, never in the image or the repository.

## Images

- `docker/Dockerfile.service`: API and worker (one image, two commands), non-root UID 10010,
  includes the git and Docker CLIs.
- `docker/Dockerfile.sandbox`: the verification image (`patchpr-sandbox:latest`), UID 10001.

`deploy/compose.yaml` is a reference stack for staging (PostgreSQL, one API, one worker). The
steps are at the top of that file. For production, use the same settings with your orchestrator.

## The worker host is a security boundary

The worker starts sandbox containers through the Docker daemon. **Access to the daemon socket is
root-equivalent on that host.** A compromise of the worker process (for example through a
vulnerability in a dependency it parses customer data with) is a compromise of the host.
Therefore:

- Run workers on dedicated hosts or VMs that hold nothing except the worker, and expose no
  inbound ports (the optional metrics port only on a private network).
- Prefer rootless Docker or a remote `DOCKER_HOST` dedicated to sandboxes, so the daemon does not
  run as root on a machine with other value.
- Tenant jobs run only in Docker mode; a worker started with `--sandbox local` refuses them.
- Sandbox containers run with `--network=none`, a read-only root filesystem, no capabilities,
  `no-new-privileges`, UID 10001 and CPU/memory/PID limits. They are standard containers, not
  VMs: a kernel or runtime escape is out of scope of these controls. For stronger isolation, run
  the daemon with gVisor (`runsc`) or Kata Containers.

### Workspace directory

The daemon resolves `docker run -v <path>` on its own host, not inside the worker container.
Workspaces must therefore live in a directory mounted at the **same absolute path** on the host
and in the worker, named by `TMPDIR`, and **writable by the worker user**:

```sh
sudo install -d -o 10010 -g 10010 -m 0700 /var/lib/patchpr/work
```

If `TMPDIR` is unusable, Python would silently fall back to the container's private `/tmp` and
every verification would fail. The worker checks this at startup and exits with status 2 instead.

## Scaling

- **API:** stateless; run as many replicas as needed. Rate limits are counted in the database
  (`PATCHPR_RATE_LIMIT_BACKEND=database`, the default), so they hold across replicas.
- **Database connections:** each process holds at most `PATCHPR_DB_POOL_MAX` (default 10)
  connections; extra concurrent requests wait up to `PATCHPR_DB_POOL_TIMEOUT` (default 30 s) and then
  get 503 `database_busy`. Keep replicas × pool size below PostgreSQL's `max_connections`; alert on
  `patchpr_db_busy_total`.
- **Workers:** run several; jobs are claimed with leases and `SKIP LOCKED`.
  `PATCHPR_WORKER_CONCURRENCY` sets jobs per process; size it to the host's CPU and memory
  (each sandbox takes `PATCHPR_DOCKER_CPUS` and `PATCHPR_DOCKER_MEMORY_MB`).
- **Migrations** run at startup in every process and are serialized with a PostgreSQL advisory
  lock, so replicas can start together. Back up the database before upgrading.

## Tenant limits

- `daily_job_limit` per tenant (enforced at `POST /jobs`).
- `max_tokens_per_job` per tenant: a job's AI usage is persisted (`migration_jobs.tokens_used`) and
  counts across all its attempts and retries. Before each AI call its worst case (prompt + output
  cap) is reserved atomically in the database and the call's output is capped to what remains;
  afterwards the reservation is settled to actual use (refunded if the provider refused the
  request). A crash between the two leaves the reservation charged. An exhausted budget ends the
  job `needs_review` (stage `token_budget`), or `failed` if it was spent before the job started.
- Retries: every claim (crash recoveries included) counts as an attempt. After
  `PATCHPR_JOB_MAX_ATTEMPTS` (default 3; set the same value for API and worker) a job is failed
  with stage `retry_limit` instead of being claimed again, and `POST /jobs/{id}/retry` returns 409.
- Request rate per tenant: `PATCHPR_RATE_LIMIT_PER_MIN`.
- Repository registrations are `pending` until the worker verifies that the tenant's own GitHub
  App installation can access them; only verified repositories accept jobs and webhooks.

## Observability

- Logs: JSON lines on stderr (`PATCHPR_LOG_FORMAT=json`, the image default), content-redacted, including
  uvicorn's server messages. Requests are logged once on `patchpr.access` (method, route template,
  status, duration, client, path without query string, and query parameter *names* the API declares;
  other names appear as `[other]`; values are never logged). uvicorn's own access log is disabled.
  Query strings are stripped from any URL in any log line, and `httpx` request lines are suppressed.
  Apply the same rule to the reverse proxy's access log.
- API docs: `/docs`, `/redoc` and `/openapi.json` are off by default (404). Set
  `PATCHPR_ENABLE_DOCS=true` only on private or local instances (F-5).
- Metrics: set `PATCHPR_METRICS_TOKEN`, then scrape `GET /metrics` on every API replica and, with
  `--metrics-port` / `PATCHPR_WORKER_METRICS_PORT`, on every worker, with
  `Authorization: Bearer <token>`. Per-tenant counters (`patchpr_jobs_finished_total`,
  `patchpr_ai_tokens_total`) are suitable inputs for usage reporting.
- Health: `/health` (liveness), `/health/ready` (database reachable and schema current).

Suggested alerts: `patchpr_worker_jobs_in_progress` stuck at the concurrency limit; growth of
`patchpr_jobs_finished_total{status="failed"}`; `patchpr_rate_limited_total` spikes; repository
verifications staying `pending` (GitHub App credentials or connectivity); `/health/ready` failing.

## Operations checklist

- TLS at the reverse proxy; the API publishes only on a private interface.
- Secrets from a secret manager; rotate `PATCHPR_API_KEY`, the webhook secret and the GitHub App
  key on a schedule and after any suspected compromise.
- Database backups with tested restores; encrypt them (they contain encrypted tenant keys and the
  job history).
- Rebuild images regularly for base-image security updates; pin by digest in production.
- Tenant data removal: `DELETE /tenants/{id}` purges the tenant's jobs, events, PR records, repositories and
  keys.

## Not provided by this repository

Running a hosted service also needs, outside this codebase: billing and plan enforcement,
customer-facing terms, privacy policy and data-processing agreements (tenant code is sent to the
tenant's chosen AI provider using the tenant's own key), an independent penetration test,
incident response and on-call, and status/uptime reporting.
