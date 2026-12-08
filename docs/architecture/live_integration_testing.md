# Test Tiers & Live Integration Testing

| Tier | Command | Network / services | What it covers |
|---|---|---|---|
| Default (offline) | `pytest` | none (runs fully offline; `PYTHON_DOTENV_DISABLED=1` set by `tests/conftest.py`) | unit, API, worker, security, regression, benchmark (`-m benchmark`), `SYS-01`-`SYS-10` acceptance |
| Docker live | `pytest -o addopts="" -m docker_live` | local Docker daemon, image `patchpr-sandbox:latest` | real container sandbox flags, teardown, offline verification |
| Postgres live | `PATCHPR_TEST_DATABASE_URL=postgresql://.../patchpr_test pytest -o addopts="" -m postgres_live` | disposable PostgreSQL database | schema migrations, leases, fencing, pagination on PostgreSQL |
| Live external (CI only) | `live-external` workflow job | GitHub + LLM provider secrets | real PR creation and cleanup |

Rules:

- The default suite never needs credentials and must not read a developer's `.env`.
  Tests that exercise `.env` loading delete `PYTHON_DOTENV_DISABLED` for their own duration.
- `postgres_live` refuses to run against `DATABASE_URL` or a non-`test` database unless
  `PATCHPR_CONFIRM_DISPOSABLE_TEST_DB=1`. It isolates each run in a disposable schema.
- Regression tests for the pre-SaaS remediation are listed by finding in `CHANGELOG.md`
  (Unreleased). Each reproduces the original defect and fails on `5c4c198`.
