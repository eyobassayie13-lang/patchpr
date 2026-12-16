"""Ordered, transactional, idempotent versioned schema migrations for PatchPR."""

from dataclasses import dataclass
import json
from datetime import datetime, timezone
from typing import Any, Callable

from patchpr.storage.database import Database, Transaction


@dataclass(frozen=True)
class SchemaMigration:
    """Single versioned database schema migration step."""

    version: str
    description: str
    apply: Callable[[Transaction, str], None]


def _ensure_migrations_table(tx: Transaction) -> None:
    tx.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )


def _apply_0001_initial_automation_schema(tx: Transaction, backend: str) -> None:
    ts_type = "TIMESTAMPTZ" if backend == "postgres" else "TEXT"
    statements = (
        f"""
        CREATE TABLE IF NOT EXISTS webhook_deliveries (
            delivery_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            payload_summary TEXT NOT NULL,
            outcome TEXT NOT NULL,
            received_at {ts_type} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS migration_jobs (
            id TEXT PRIMARY KEY,
            delivery_id TEXT UNIQUE,
            repo_slug TEXT NOT NULL,
            base_branch TEXT,
            old_spec_source TEXT NOT NULL,
            new_spec_source TEXT NOT NULL,
            commit_sha TEXT,
            status TEXT NOT NULL,
            error_stage TEXT,
            error_message TEXT,
            claimed_by TEXT,
            lease_expires_at {ts_type},
            created_at {ts_type} NOT NULL,
            updated_at {ts_type} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS job_events (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES migration_jobs(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at {ts_type} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS pull_requests (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL UNIQUE REFERENCES migration_jobs(id) ON DELETE CASCADE,
            branch_name TEXT NOT NULL,
            github_pr_url TEXT NOT NULL,
            pr_number INTEGER,
            status TEXT NOT NULL,
            created_at {ts_type} NOT NULL
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_migration_jobs_status_created_at
        ON migration_jobs (status, created_at)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_job_events_job_id_created_at
        ON job_events (job_id, created_at)
        """,
    )
    for stmt in statements:
        tx.execute(stmt)


def _apply_0002_spec_provenance_and_snapshots(tx: Transaction, backend: str) -> None:
    ts_type = "TIMESTAMPTZ" if backend == "postgres" else "TEXT"
    tx.execute(
        f"""
        CREATE TABLE IF NOT EXISTS spec_snapshots (
            sha256 TEXT PRIMARY KEY,
            source_url TEXT,
            content_text TEXT,
            size_bytes INTEGER NOT NULL,
            retrieved_at {ts_type} NOT NULL
        )
        """
    )

    provenance_columns = (
        ("migration_branch", "TEXT"),
        ("old_spec_sha256", "TEXT"),
        ("new_spec_sha256", "TEXT"),
        ("old_commit_sha", "TEXT"),
        ("spec_retrieved_at", ts_type),
    )
    if backend == "postgres":
        for col_name, col_type in provenance_columns:
            tx.execute(
                f"ALTER TABLE migration_jobs ADD COLUMN IF NOT EXISTS {col_name} {col_type}"
            )
    else:
        existing_cols = {
            str(r["name"])
            for r in tx.fetchall("PRAGMA table_info(migration_jobs)")
        }
        for col_name, col_type in provenance_columns:
            if col_name not in existing_cols:
                tx.execute(
                    f"ALTER TABLE migration_jobs ADD COLUMN {col_name} {col_type}"
                )


def _apply_0003_jobs_cursor_pagination_index(tx: Transaction, backend: str) -> None:
    del backend
    tx.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_migration_jobs_created_at_id_desc
        ON migration_jobs (created_at DESC, id DESC)
        """
    )


def _apply_0004_claim_token_fencing(tx: Transaction, backend: str) -> None:
    if backend == "postgres":
        tx.execute("ALTER TABLE migration_jobs ADD COLUMN IF NOT EXISTS claim_token TEXT")
    else:
        existing_cols = {
            str(r["name"])
            for r in tx.fetchall("PRAGMA table_info(migration_jobs)")
        }
        if "claim_token" not in existing_cols:
            tx.execute("ALTER TABLE migration_jobs ADD COLUMN claim_token TEXT")


def _apply_0005_job_test_cmd(tx: Transaction, backend: str) -> None:
    if backend == "postgres":
        tx.execute("ALTER TABLE migration_jobs ADD COLUMN IF NOT EXISTS test_cmd TEXT")
    else:
        existing_cols = {
            str(r["name"])
            for r in tx.fetchall("PRAGMA table_info(migration_jobs)")
        }
        if "test_cmd" not in existing_cols:
            tx.execute("ALTER TABLE migration_jobs ADD COLUMN test_cmd TEXT")


def _apply_0006_tenants_and_byok_keys(tx: Transaction, backend: str) -> None:
    ts_type = "TIMESTAMPTZ" if backend == "postgres" else "TEXT"
    blob_type = "BYTEA" if backend == "postgres" else "BLOB"
    statements = (
        f"""
        CREATE TABLE IF NOT EXISTS tenants (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            slug TEXT UNIQUE,
            github_installation_id TEXT UNIQUE,
            api_key_hash TEXT UNIQUE,
            daily_job_limit INTEGER DEFAULT 50,
            max_tokens_per_job INTEGER DEFAULT 32000,
            created_at {ts_type} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS tenant_repositories (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            full_name TEXT NOT NULL,
            target_repo TEXT NOT NULL,
            spec_path TEXT DEFAULT 'openapi.json',
            base_branch TEXT DEFAULT 'main',
            created_at {ts_type} NOT NULL,
            UNIQUE (tenant_id, full_name)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS tenant_provider_keys (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            provider TEXT NOT NULL CHECK (provider IN ('groq','gemini')),
            ciphertext {blob_type} NOT NULL,
            nonce {blob_type} NOT NULL,
            wrapped_dek {blob_type} NOT NULL,
            kek_version TEXT NOT NULL,
            last4 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','invalid','revoked')),
            model TEXT,
            created_at {ts_type} NOT NULL,
            last_verified_at {ts_type},
            UNIQUE (tenant_id, provider)
        )
        """,
    )
    for stmt in statements:
        tx.execute(stmt)

    tenant_job_columns = (
        ("tenant_id", "TEXT"),
        ("installation_id", "TEXT"),
    )
    if backend == "postgres":
        for col_name, col_type in tenant_job_columns:
            tx.execute(
                f"ALTER TABLE migration_jobs ADD COLUMN IF NOT EXISTS {col_name} {col_type}"
            )
    else:
        existing_cols = {
            str(r["name"])
            for r in tx.fetchall("PRAGMA table_info(migration_jobs)")
        }
        for col_name, col_type in tenant_job_columns:
            if col_name not in existing_cols:
                tx.execute(
                    f"ALTER TABLE migration_jobs ADD COLUMN {col_name} {col_type}"
                )

    tx.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_jobs_tenant
        ON migration_jobs (tenant_id, created_at)
        """
    )


# Stages that are infrastructure failures (Phase 3): recorded before 0007 as needs_review.
_INFRA_FAILURE_STAGES = ("auth", "clone", "sandbox")


def _apply_0007_no_changes_no_impact_statuses(tx: Transaction, backend: str) -> None:
    """Reclassifies historical jobs into the distinct no_changes / no_impact / failed statuses.

    Before 0007 an unchanged spec was stored as 'verified', a change with no located code as
    'needs_review', and auth/clone/sandbox infrastructure errors as 'needs_review'. The
    original outcome is recovered from each job's latest terminal event; jobs whose history
    does not say otherwise keep their status. Events are append-only and are not modified.

    Provenance (re-checked against 5c4c198 / v0.8.0): the worker copied the pipeline outcome into
    event details (`details["outcome"] = mr.outcome.value`); a NO_IMPACT pipeline result left the
    runner as NEEDS_REVIEW with its migration_result attached, so it was stored as
    `job_needs_review` with `outcome: "no_impact"`. NO_CHANGES set `outcome: "no_changes"` on
    `job_verified`. Both branches therefore match real v0.8.0 rows.
    """
    rows = tx.fetchall(
        """
        SELECT j.id AS id, j.status AS status, j.error_stage AS error_stage,
               e.event_type AS event_type, e.details_json AS details_json
        FROM migration_jobs j
        JOIN job_events e ON e.job_id = j.id
        WHERE j.status IN ('verified', 'needs_review')
          AND e.event_type IN ('job_verified', 'job_needs_review')
        ORDER BY j.id, e.created_at
        """
    )
    latest: dict[str, Any] = {}
    for row in rows:
        latest[str(row["id"])] = row
    for job_id, row in latest.items():
        try:
            outcome = json.loads(row["details_json"] or "{}").get("outcome")
        except (ValueError, AttributeError):
            outcome = None
        status = str(row["status"])
        new_status = None
        if status == "verified" and row["event_type"] == "job_verified" and outcome == "no_changes":
            new_status = "no_changes"
        elif status == "needs_review" and row["event_type"] == "job_needs_review":
            if outcome == "no_impact":
                new_status = "no_impact"
            elif row["error_stage"] in _INFRA_FAILURE_STAGES:
                new_status = "failed"
        if new_status is not None:
            tx.execute(
                "UPDATE migration_jobs SET status = ? WHERE id = ? AND status = ?",
                (new_status, job_id, status),
            )


def _apply_0008_async_repository_verification(tx: Transaction, backend: str) -> None:
    """Adds repository ownership verification state (checked by the worker, not the API).

    Additive only. Rows registered before 0008 were verified synchronously by the API, so the
    column default for them is 'verified'; new registrations are inserted as 'pending'.
    """
    ts_type = "TIMESTAMPTZ" if backend == "postgres" else "TEXT"
    columns = (
        ("verification_status", "TEXT NOT NULL DEFAULT 'verified'"),
        ("verification_error", "TEXT"),
        ("verification_checked_at", ts_type),
    )
    if backend == "postgres":
        for col_name, col_type in columns:
            tx.execute(f"ALTER TABLE tenant_repositories ADD COLUMN IF NOT EXISTS {col_name} {col_type}")
    else:
        existing = {str(r["name"]) for r in tx.fetchall("PRAGMA table_info(tenant_repositories)")}
        for col_name, col_type in columns:
            if col_name not in existing:
                tx.execute(f"ALTER TABLE tenant_repositories ADD COLUMN {col_name} {col_type}")
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_tenant_repositories_verification "
        "ON tenant_repositories (verification_status, verification_checked_at)"
    )


def _apply_0009_rate_limit_counters(tx: Transaction, backend: str) -> None:
    """Shared per-window request counters, so rate limits hold across API replicas."""
    tx.execute(
        """
        CREATE TABLE IF NOT EXISTS rate_limit_counters (
            bucket_key TEXT NOT NULL,
            window_start BIGINT NOT NULL,
            count INTEGER NOT NULL,
            PRIMARY KEY (bucket_key, window_start)
        )
        """
    )
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_rate_limit_counters_window ON rate_limit_counters (window_start)"
    )


def _apply_0010_redact_stored_test_cmd_credentials(tx: Transaction, backend: str) -> None:
    """Redacts credentials from test_cmd values stored before they were refused at job creation (F-3).

    Data-only and idempotent: matched values become "[REDACTED]", which keeps every row loadable
    (the command allowlist still accepts it). Copies already in older database backups are not
    affected; rotate any credential that was ever placed in a test command.
    """
    from patchpr.redaction import redact_command_secrets  # lazy: avoids an import cycle

    rows = tx.fetchall("SELECT id, test_cmd FROM migration_jobs WHERE test_cmd IS NOT NULL")
    for row in rows:
        original = str(row["test_cmd"])
        redacted = redact_command_secrets(original)
        if redacted != original:
            tx.execute("UPDATE migration_jobs SET test_cmd = ? WHERE id = ?", (redacted, row["id"]))


def _apply_0011_job_attempts_and_token_usage(tx: Transaction, backend: str) -> None:
    """Adds per-job claim attempts and persisted AI token usage (F-4). Additive.

    attempts is backfilled from the job's recorded `job_claimed` events, so a job already caught
    in a crash loop is stopped by the retry limit at its next claim.
    """
    if backend == "postgres":
        tx.execute("ALTER TABLE migration_jobs ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0")
        tx.execute("ALTER TABLE migration_jobs ADD COLUMN IF NOT EXISTS tokens_used BIGINT NOT NULL DEFAULT 0")
    else:
        existing = {str(row["name"]) for row in tx.fetchall("PRAGMA table_info(migration_jobs)")}
        if "attempts" not in existing:
            tx.execute("ALTER TABLE migration_jobs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
        if "tokens_used" not in existing:
            tx.execute("ALTER TABLE migration_jobs ADD COLUMN tokens_used INTEGER NOT NULL DEFAULT 0")
    tx.execute(
        """
        UPDATE migration_jobs
        SET attempts = (
            SELECT COUNT(*) FROM job_events
            WHERE job_events.job_id = migration_jobs.id AND job_events.event_type = 'job_claimed'
        )
        """
    )


def _apply_0012_repository_test_cmd(tx: Transaction, backend: str) -> None:
    """Adds an optional saved verification command per tenant repository. Additive and nullable:
    NULL keeps auto-detection. Jobs have no status CHECK constraint, so the 'cancelled' job status
    introduced alongside needs no schema change."""
    if backend == "postgres":
        tx.execute("ALTER TABLE tenant_repositories ADD COLUMN IF NOT EXISTS test_cmd TEXT")
    else:
        existing = {str(row["name"]) for row in tx.fetchall("PRAGMA table_info(tenant_repositories)")}
        if "test_cmd" not in existing:
            tx.execute("ALTER TABLE tenant_repositories ADD COLUMN test_cmd TEXT")


# Frozen copy (never derived from patchpr.models): a migration must mean the same thing forever.
_PROVIDERS_0013 = ("groq", "gemini", "openai", "anthropic", "openrouter")


def _apply_0013_more_byok_providers(tx: Transaction, backend: str) -> None:
    """Allows openai, anthropic and openrouter keys in tenant_provider_keys.

    0006 declared CHECK (provider IN ('groq','gemini')). PostgreSQL replaces that constraint in
    place; SQLite cannot alter a CHECK, so the table is rebuilt with identical columns and rows
    (nothing references tenant_provider_keys, so the rebuild touches no other table). Idempotent.
    """
    allowed = ", ".join(f"'{p}'" for p in _PROVIDERS_0013)
    if backend == "postgres":
        rows = tx.fetchall(
            """
            SELECT conname, pg_get_constraintdef(oid) AS def FROM pg_constraint
            WHERE conrelid = 'tenant_provider_keys'::regclass AND contype = 'c'
            """
        )
        for row in rows:
            definition = str(row["def"])
            if "provider" in definition and "status" not in definition:
                tx.execute(f'ALTER TABLE tenant_provider_keys DROP CONSTRAINT "{row["conname"]}"')
        tx.execute(
            "ALTER TABLE tenant_provider_keys ADD CONSTRAINT tenant_provider_keys_provider_check "
            f"CHECK (provider IN ({allowed}))"
        )
        return

    current = tx.fetchone(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'tenant_provider_keys'"
    )
    if current is None or "'openrouter'" in str(current["sql"]):
        return
    tx.execute(
        f"""
        CREATE TABLE tenant_provider_keys_0013 (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            provider TEXT NOT NULL CHECK (provider IN ({allowed})),
            ciphertext BLOB NOT NULL,
            nonce BLOB NOT NULL,
            wrapped_dek BLOB NOT NULL,
            kek_version TEXT NOT NULL,
            last4 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','invalid','revoked')),
            model TEXT,
            created_at TEXT NOT NULL,
            last_verified_at TEXT,
            UNIQUE (tenant_id, provider)
        )
        """
    )
    columns = (
        "id, tenant_id, provider, ciphertext, nonce, wrapped_dek, kek_version, last4, status, "
        "model, created_at, last_verified_at"
    )
    tx.execute(f"INSERT INTO tenant_provider_keys_0013 ({columns}) SELECT {columns} FROM tenant_provider_keys")
    tx.execute("DROP TABLE tenant_provider_keys")
    tx.execute("ALTER TABLE tenant_provider_keys_0013 RENAME TO tenant_provider_keys")



def _apply_0014_github_oauth_sessions(tx: Transaction, backend: str) -> None:
    """GitHub sign-in: links tenants to the GitHub user who connected them, and stores dashboard
    sessions (`ppr_ses_` tokens, SHA-256 hashed) with the user's GitHub token sealed by the same
    KeyVault envelope encryption as BYOK keys (ciphertext, nonce, wrapped DEK, KEK version).

    tenants.github_user_id is a lookup index, not unique: one GitHub user may own several
    installations (a personal account and organisations), each its own tenant. Idempotent.
    """
    ts_type = "TIMESTAMPTZ" if backend == "postgres" else "TEXT"
    blob_type = "BYTEA" if backend == "postgres" else "BLOB"
    if backend == "postgres":
        tx.execute("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS github_user_id TEXT")
        tx.execute("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS github_login TEXT")
    else:
        existing = {str(row["name"]) for row in tx.fetchall("PRAGMA table_info(tenants)")}
        for column in ("github_user_id", "github_login"):
            if column not in existing:
                tx.execute(f"ALTER TABLE tenants ADD COLUMN {column} TEXT")
    tx.execute("CREATE INDEX IF NOT EXISTS idx_tenants_github_user_id ON tenants (github_user_id)")
    tx.execute(
        f"""
        CREATE TABLE IF NOT EXISTS user_sessions (
            id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL UNIQUE,
            github_user_id TEXT NOT NULL,
            github_login TEXT NOT NULL,
            tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,
            encrypted_github_token {blob_type} NOT NULL,
            token_nonce {blob_type} NOT NULL,
            wrapped_dek {blob_type} NOT NULL,
            kek_version TEXT NOT NULL,
            expires_at {ts_type} NOT NULL,
            created_at {ts_type} NOT NULL
        )
        """
    )
    tx.execute("CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions (expires_at)")
    tx.execute("CREATE INDEX IF NOT EXISTS idx_user_sessions_tenant_id ON user_sessions (tenant_id)")


def _apply_0015_api_sources_and_subscriptions(tx: Transaction, backend: str) -> None:
    """Many-to-many API sources and client-repository subscriptions.

    api_sources: where an OpenAPI spec lives, either a file in a GitHub repository (verified by the
    worker like tenant_repositories) or a hosted HTTPS URL that the worker polls. Each hosted poll
    stores the fetched spec in spec_snapshots; last_spec_sha256 points at the newest one.
    api_source_targets: client repositories subscribed to a source (one source -> many clients, one
    client -> many sources), each verified by the worker before it receives jobs.
    Uniqueness per tenant is enforced by partial unique indexes (supported by SQLite and Postgres).
    tenant_repositories is untouched. Idempotent.
    """
    ts_type = "TIMESTAMPTZ" if backend == "postgres" else "TEXT"
    statuses = "('pending','verified','rejected')"
    tx.execute(
        f"""
        CREATE TABLE IF NOT EXISTS api_sources (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            source_type TEXT NOT NULL CHECK (source_type IN ('github_repo','hosted_url')),
            repo_full_name TEXT,
            spec_path TEXT,
            base_branch TEXT,
            verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN {statuses}),
            verification_error TEXT,
            verification_checked_at {ts_type},
            spec_url TEXT,
            poll_interval_minutes INTEGER NOT NULL DEFAULT 60,
            last_spec_sha256 TEXT,
            last_polled_at {ts_type},
            last_poll_error TEXT,
            poll_requested_at {ts_type},
            created_at {ts_type} NOT NULL,
            updated_at {ts_type} NOT NULL,
            CHECK (
                (source_type = 'github_repo' AND repo_full_name IS NOT NULL AND spec_path IS NOT NULL)
                OR (source_type = 'hosted_url' AND spec_url IS NOT NULL)
            )
        )
        """
    )
    tx.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_api_sources_github_repo "
        "ON api_sources (tenant_id, repo_full_name, spec_path) WHERE source_type = 'github_repo'"
    )
    tx.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_api_sources_hosted_url "
        "ON api_sources (tenant_id, spec_url) WHERE source_type = 'hosted_url'"
    )
    tx.execute("CREATE INDEX IF NOT EXISTS idx_api_sources_tenant ON api_sources (tenant_id)")
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_api_sources_verification ON api_sources (verification_status)"
    )
    tx.execute(
        f"""
        CREATE TABLE IF NOT EXISTS api_source_targets (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            api_source_id TEXT NOT NULL REFERENCES api_sources(id) ON DELETE CASCADE,
            target_repo TEXT NOT NULL,
            base_branch TEXT NOT NULL DEFAULT 'main',
            test_cmd TEXT,
            verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN {statuses}),
            verification_error TEXT,
            verification_checked_at {ts_type},
            created_at {ts_type} NOT NULL,
            UNIQUE (api_source_id, target_repo)
        )
        """
    )
    tx.execute("CREATE INDEX IF NOT EXISTS idx_api_source_targets_tenant ON api_source_targets (tenant_id)")
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_api_source_targets_verification "
        "ON api_source_targets (verification_status)"
    )


def _apply_0016_hosted_source_http_cache(tx: Transaction, backend: str) -> None:
    """HTTP validators from the last 200 response of a hosted spec URL, sent back as If-None-Match /
    If-Modified-Since so an unchanged spec answers 304 without a download. Nullable; idempotent."""
    if backend == "postgres":
        for column in ("etag", "last_modified"):
            tx.execute(f"ALTER TABLE api_sources ADD COLUMN IF NOT EXISTS {column} TEXT")
    else:
        existing = {str(row["name"]) for row in tx.fetchall("PRAGMA table_info(api_sources)")}
        for column in ("etag", "last_modified"):
            if column not in existing:
                tx.execute(f"ALTER TABLE api_sources ADD COLUMN {column} TEXT")

MIGRATIONS: tuple[SchemaMigration, ...] = (
    SchemaMigration(
        version="0001_initial_automation_schema",
        description="Initial webhook_deliveries, migration_jobs, job_events, and pull_requests tables",
        apply=_apply_0001_initial_automation_schema,
    ),
    SchemaMigration(
        version="0002_spec_provenance_and_snapshots",
        description="Add OpenAPI spec provenance columns and content-addressed spec_snapshots table",
        apply=_apply_0002_spec_provenance_and_snapshots,
    ),
    SchemaMigration(
        version="0003_jobs_cursor_pagination_index",
        description="Add composite (created_at DESC, id DESC) index for cursor pagination",
        apply=_apply_0003_jobs_cursor_pagination_index,
    ),
    SchemaMigration(
        version="0004_claim_token_fencing",
        description="Add fencing claim_token column to migration_jobs for per-claim lease ownership",
        apply=_apply_0004_claim_token_fencing,
    ),
    SchemaMigration(
        version="0005_job_test_cmd",
        description="Add optional test_cmd column to migration_jobs for end-to-end verification command propagation",
        apply=_apply_0005_job_test_cmd,
    ),
    SchemaMigration(
        version="0006_tenants_and_byok_keys",
        description="Add multi-tenant tenants, tenant_repositories, tenant_provider_keys, and job tenant scoping",
        apply=_apply_0006_tenants_and_byok_keys,
    ),
    SchemaMigration(
        version="0007_no_changes_no_impact_statuses",
        description="Reclassify jobs into distinct no_changes, no_impact and infrastructure-failed statuses",
        apply=_apply_0007_no_changes_no_impact_statuses,
    ),
    SchemaMigration(
        version="0008_async_repository_verification",
        description="Add worker-side repository ownership verification state to tenant_repositories",
        apply=_apply_0008_async_repository_verification,
    ),
    SchemaMigration(
        version="0009_rate_limit_counters",
        description="Add shared rate_limit_counters table for multi-replica API rate limiting",
        apply=_apply_0009_rate_limit_counters,
    ),
    SchemaMigration(
        version="0010_redact_stored_test_cmd_credentials",
        description="Redact credentials from test_cmd values stored before they were refused (F-3)",
        apply=_apply_0010_redact_stored_test_cmd_credentials,
    ),
    SchemaMigration(
        version="0011_job_attempts_and_token_usage",
        description="Add migration_jobs.attempts and tokens_used for bounded retries and persistent token budgets (F-4)",
        apply=_apply_0011_job_attempts_and_token_usage,
    ),
    SchemaMigration(
        version="0012_repository_test_cmd",
        description="Add optional saved test_cmd to tenant_repositories for webhook-triggered jobs",
        apply=_apply_0012_repository_test_cmd,
    ),
    SchemaMigration(
        version="0013_more_byok_providers",
        description="Allow openai, anthropic and openrouter BYOK keys in tenant_provider_keys",
        apply=_apply_0013_more_byok_providers,
    ),
    SchemaMigration(
        version="0014_github_oauth_sessions",
        description="Add tenants.github_user_id/github_login and user_sessions for GitHub sign-in",
        apply=_apply_0014_github_oauth_sessions,
    ),
    SchemaMigration(
        version="0015_api_sources_and_subscriptions",
        description="Add api_sources (GitHub repo or polled hosted URL) and api_source_targets subscriptions",
        apply=_apply_0015_api_sources_and_subscriptions,
    ),
    SchemaMigration(
        version="0016_hosted_source_http_cache",
        description="Add api_sources.etag/last_modified for conditional (304) hosted spec polling",
        apply=_apply_0016_hosted_source_http_cache,
    ),
)

LATEST_SCHEMA_VERSION = MIGRATIONS[-1].version
EXPECTED_MIGRATION_VERSIONS = tuple(m.version for m in MIGRATIONS)


# Arbitrary constant identifying PatchPR's schema-migration lock (pg_advisory_xact_lock key).
_MIGRATION_LOCK_KEY = 0x50415443_4850


def _serialize_migrations(tx: Transaction, backend: str) -> None:
    """Serializes migration transactions across processes (API replicas and workers starting at
    once). PostgreSQL: transaction-scoped advisory lock, released at commit or rollback. SQLite
    write transactions are already serialized by the database lock."""
    if backend == "postgres":
        tx.fetchone("SELECT pg_advisory_xact_lock(?) AS locked", (_MIGRATION_LOCK_KEY,))


def run_migrations(db: Database) -> list[str]:
    """Applies all pending schema migrations transactionally and returns applied version IDs.

    Safe to call from several processes at once: each migration runs under a cross-process lock
    and re-checks whether another process applied it first.
    """
    with db.transaction() as tx:
        _serialize_migrations(tx, db.backend)
        _ensure_migrations_table(tx)
        applied_rows = tx.fetchall("SELECT version FROM schema_migrations")
        applied = {str(row["version"]) for row in applied_rows}

    newly_applied: list[str] = []
    for migration in MIGRATIONS:
        if migration.version in applied:
            continue
        applied_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        with db.transaction() as tx:
            _serialize_migrations(tx, db.backend)
            _ensure_migrations_table(tx)
            already = tx.fetchone(
                "SELECT version FROM schema_migrations WHERE version = ?",
                (migration.version,),
            )
            if already is not None:
                applied.add(migration.version)
                continue
            migration.apply(tx, db.backend)
            tx.execute(
                """
                INSERT INTO schema_migrations (version, description, applied_at)
                VALUES (?, ?, ?)
                ON CONFLICT (version) DO NOTHING
                """,
                (migration.version, migration.description, applied_at),
            )
        applied.add(migration.version)
        newly_applied.append(migration.version)

    return newly_applied


def check_database_readiness(db: Database) -> dict[str, Any]:
    """Executes live SELECT 1 and checks that all registered schema migrations are applied."""
    with db.transaction() as tx:
        probe = tx.fetchone("SELECT 1 AS ok")
        if not probe or probe.get("ok") != 1:
            raise RuntimeError("Database liveness probe SELECT 1 failed")
        try:
            rows = tx.fetchall("SELECT version FROM schema_migrations ORDER BY version ASC")
        except Exception:
            rows = None

    if rows is None:
        return {
            "ready": False,
            "schema_version": None,
            "applied_versions": [],
            "pending_migrations": list(EXPECTED_MIGRATION_VERSIONS),
        }

    applied_versions = [str(row["version"]) for row in rows]
    applied_set = set(applied_versions)
    pending = [v for v in EXPECTED_MIGRATION_VERSIONS if v not in applied_set]
    schema_version = applied_versions[-1] if applied_versions else None

    return {
        "ready": len(pending) == 0,
        "schema_version": schema_version,
        "applied_versions": applied_versions,
        "pending_migrations": pending,
    }
