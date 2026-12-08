# Dependency installation policy

**Status:** Dependency installation is **disabled for automated worker jobs** (`patchpr-worker`,
webhook- and API-triggered jobs). It is available only as an explicit opt-in on the
`patchpr github-pr --allow-dep-install` CLI path.

## Current behaviour

- The worker always passes `allow_dependency_install=False` to the runner
  (`WORKER_ALLOW_DEPENDENCY_INSTALL` in `patchpr/jobs/worker.py`). It does not rely on a default.
- When a verification check fails because a third-party package is missing, the run ends
  `needs_review` at stage `dependency_preparation`. The job's `error_message` states that
  dependency installation is disabled for worker jobs, and the job event records
  `details.dependency_install = "disabled"`.
- Such a job is never marked `verified`: a check that could not run is not evidence.

## Requirements before enabling it for worker jobs

All of the following must be verified, with tests, before `WORKER_ALLOW_DEPENDENCY_INSTALL`
may change:

1. **Package managers:** a closed list of supported managers and commands (`npm ci`,
   `pip install --only-binary=:all: --require-hashes` or equivalent). Lifecycle scripts must be
   disabled (`--ignore-scripts`), and sdists/builds refused.
2. **Lockfiles:** installation proceeds only from a committed lockfile (`package-lock.json`,
   fully pinned `requirements.txt` with hashes). Missing, unpinned, VCS, URL or local-path
   requirements are refused (`dependency_prep_incomplete`).
3. **Registries:** only public registries; custom indexes, proxies, private, loopback,
   link-local and metadata addresses are refused (already enforced by
   `validate_dependency_manifests()`).
4. **Sandbox:** fetching runs in a separate unprivileged, read-only, capability-dropped
   container with bounded memory/CPU/PIDs (`PATCHPR_DOCKER_*`). Verification afterwards runs
   with `--network=none`. Fetched artifacts are size- and file-count-limited
   (`PATCHPR_MAX_WORKSPACE_BYTES`, `PATCHPR_MAX_FILE_COUNT`).
5. **Tenancy:** fetch caches are never shared between tenants or jobs.
6. **Auditability:** the job records which manager, lockfile and digest were installed.

Until then, repositories that need third-party packages to run their tests are reviewed by a
person.
