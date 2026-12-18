# Dependency installation policy

**Status:** Dependency installation for automated worker jobs (`patchpr-worker`, webhook- and
API-triggered jobs) is **off by default**. An operator can opt in with
`PATCHPR_ALLOW_DEPENDENCY_INSTALL=true`, which takes effect only for a worker running the Docker
sandbox. The `patchpr github-pr --allow-dep-install` CLI path is unchanged.

## Current behaviour

- The worker always passes `allow_dependency_install` explicitly to the runner
  (`worker_allows_dependency_install()` in `patchpr/jobs/worker.py`). It is `True` only when
  `PATCHPR_ALLOW_DEPENDENCY_INSTALL` is `1`/`true`/`yes`/`on` **and** the worker's sandbox mode
  is `docker`. A `--sandbox local` worker never installs dependencies.
- With install off, a verification check that fails on a missing third-party package ends
  `needs_review` at stage `dependency_preparation`. The job's `error_message` states that
  dependency installation is disabled for worker jobs, and the job event records
  `details.dependency_install = "disabled"` (`"enabled"` when the opt-in is active).
- Such a job is never marked `verified`: a check that could not run is not evidence.

## What the opt-in runs

1. **Package managers:** `npm ci --ignore-scripts --no-audit --no-fund` from a committed
   `package-lock.json`; `pip install --only-binary=:all: --target .patchpr_pydeps` from
   `requirements.txt` and PEP 621 `[project].dependencies`. Lifecycle scripts never run, sdists
   and builds are refused, and the project itself is never built. pnpm, yarn, bun, pipenv and
   conda layouts are refused, and so are poetry and uv ones, except that a `uv.lock` or
   `poetry.lock` is ignored when `pyproject.toml` has clean PEP 621 `[project].dependencies` and
   no `tool.uv.sources`, `tool.uv.index` or `tool.poetry.source` (those would redirect packages
   that pip would then fetch from public PyPI). The lockfile is never read or trusted.
2. **Requirements:** plain PyPI requirements only (version ranges, extras and PEP 508 markers are
   allowed); VCS, URL, `name @ url`, editable, include (`-r`/`-c`) and local-path entries are
   refused (`dependency_prep_incomplete`). Transitive dependencies are resolved from PyPI.
   Optional test requirements (`requirements-dev.txt`, `tests/requirements.txt`, read only next to
   a runtime manifest) pass the same check, but an unsafe line or symlinked file there is skipped
   and reported instead of failing; if they fail to install, the runtime requirements are
   installed alone and the job notes it.
3. **Registries:** only public registries; custom indexes, proxies, private, loopback,
   link-local and metadata addresses are refused (`validate_dependency_manifests()`), and
   `PIP_*` / npm proxy environment variables are not passed through. Every `resolved` URL in
   `package-lock.json` must be `https://registry.npmjs.org`; the only other entry allowed is an npm
   workspace link (`"link": true` with a plain repo-relative directory: no scheme, `..`, leading
   `/` or `~`).
4. **Sandbox:** fetching runs in a separate unprivileged (UID 10001), read-only,
   capability-dropped container with bounded memory/CPU/PIDs (`PATCHPR_DOCKER_*`) and a 180 s
   timeout. Verification afterwards runs with `--network=none`. The workspace is size- and
   file-count-limited (`PATCHPR_MAX_WORKSPACE_BYTES`, `PATCHPR_MAX_FILE_COUNT`). Files the
   container leaves behind are removed by an ephemeral UID-10001 cleanup container.
5. **Tenancy:** every job clones into its own temporary directory; no fetch cache is shared.

## Known gaps (accepted with the opt-in)

- **No hash pinning:** Python requirements need not be `==`-pinned or carry `--hash`, so the
  newest matching release on PyPI is installed. Mitigations: wheels only (no install-time
  code), installed into a `--target` directory on `PYTHONPATH` (no `.pth` startup hooks), tests
  run offline.
- **No install audit trail:** the job does not yet record the exact package versions or
  digests that were installed.

Repositories whose layout is refused, or whose packages have no wheels, are still reviewed by a
person.
