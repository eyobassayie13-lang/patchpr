"""Worker-side polling of hosted OpenAPI spec URLs (api_sources of type hosted_url).

Each due source is fetched with the same SSRF protection as every remote spec fetch
(GitHubClient.fetch_spec without a token: HTTPS only, allowed ports, optional
PATCHPR_ALLOWED_SPEC_HOSTS allowlist, DNS answers checked with is_disallowed_ip and the resolved
IP pinned on every redirect hop, at most MAX_SPEC_REDIRECTS redirects, a timeout and a size cap).
The fetched text is parsed, hashed and stored in spec_snapshots.

- Conditional requests: the ETag / Last-Modified of the last 200 are sent back as If-None-Match /
  If-Modified-Since; a 304 Not Modified skips download, hash and diff (counted as unchanged).
- First poll: the spec becomes the baseline. No jobs.
- Same hash as last time: nothing changed. No jobs.
- New hash: the deterministic differ compares the stored baseline with the new spec before
  anything is queued. Without breaking changes the new spec simply becomes the baseline (no
  jobs, no LLM tokens). With breaking changes, one job per verified subscribed client repository
  is queued with `snapshot://<old>` and `snapshot://<new>` sources, so the worker replays exactly
  the diffed bytes and never re-fetches the URL.

A failure records last_poll_error and last_polled_at (so a broken URL waits for its interval)
and never stops the worker.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import yaml

from patchpr.differ import compute_spec_sha256, diff_openapi_specs
from patchpr.integrations.github.client import GitHubClient
from patchpr.jobs.manager import JobManager
from patchpr.models import validate_https_url_syntax
from patchpr.spec_snapshots import snapshot_source
from patchpr.storage.repositories import (
    MAX_SPEC_SNAPSHOT_BYTES,
    JobRepository,
    sanitize_text,
)

logger = logging.getLogger(__name__)

POLL_EVENT_TYPE = "api_source_poll"
SpecFetcher = Callable[[str], str]
# (url, etag, last_modified) -> (text or None on 304, etag, last_modified)
ConditionalSpecFetcher = Callable[[str, str | None, str | None], tuple[str | None, str | None, str | None]]


def fetch_hosted_spec(url: str) -> str:
    """Fetches a hosted spec over SSRF-protected HTTPS. Never sends credentials."""
    # Syntax first, so fetch_spec can never treat the value as raw content or a local path.
    normalized, _, _ = validate_https_url_syntax(url.strip())
    client = GitHubClient(token=None)
    try:
        return client.fetch_spec(normalized, allow_local_files=False)
    finally:
        client.close()


def fetch_hosted_spec_conditional(
    url: str, etag: str | None, last_modified: str | None
) -> tuple[str | None, str | None, str | None]:
    """fetch_hosted_spec with If-None-Match / If-Modified-Since; text is None on 304."""
    normalized, _, _ = validate_https_url_syntax(url.strip())
    client = GitHubClient(token=None)
    try:
        return client.fetch_spec_conditional(normalized, etag=etag, last_modified=last_modified)
    finally:
        client.close()


def _parse_spec(text: str) -> dict[str, Any]:
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    try:
        loaded = yaml.load(text, Loader=loader)  # JSON is a subset of YAML
    except yaml.YAMLError as exc:
        raise ValueError("The fetched document is not valid JSON or YAML") from exc
    if not isinstance(loaded, dict) or not ("openapi" in loaded or "swagger" in loaded):
        raise ValueError("The fetched document is not an OpenAPI specification")
    return loaded


def poll_due_hosted_sources(
    repository: JobRepository,
    *,
    fetcher: SpecFetcher | None = None,
    manager: JobManager | None = None,
    now: datetime | None = None,
    limit: int = 20,
    conditional_fetcher: ConditionalSpecFetcher | None = None,
) -> dict[str, int]:
    """Polls every due hosted_url source once. Returns counts; never raises.

    By default specs are fetched conditionally (ETag / Last-Modified). A plain `fetcher` (url ->
    text) fetches unconditionally instead.
    """
    fetch: SpecFetcher | ConditionalSpecFetcher = (
        fetcher or conditional_fetcher or fetch_hosted_spec_conditional
    )
    conditional = fetcher is None
    mgr = manager or JobManager(repository)
    counts = {"polled": 0, "errors": 0, "baselines": 0, "unchanged": 0, "non_breaking": 0, "breaking": 0, "jobs": 0}
    try:
        sources = repository.list_due_hosted_api_sources(now=now, limit=limit)
    except Exception as exc:  # noqa: BLE001 - a database hiccup must not stop the worker loop
        logger.warning("Hosted spec polling skipped: %s", sanitize_text(str(exc)) or type(exc).__name__)
        return counts
    for source in sources:
        counts["polled"] += 1
        try:
            outcome, queued = _poll_one(repository, mgr, source, fetch, now, conditional=conditional)
            counts[outcome] += 1
            counts["jobs"] += queued
        except Exception as exc:  # noqa: BLE001 - record and move on to the next source
            counts["errors"] += 1
            safe = sanitize_text(str(exc)) or type(exc).__name__
            logger.warning("Polling API source %s failed: %s", source.get("id"), safe)
            try:
                repository.record_api_source_poll(str(source["id"]), now=now, error=safe[:500])
            except Exception:
                logger.exception("Could not record the poll failure for API source %s", source.get("id"))
    return counts


def _poll_one(
    repository: JobRepository,
    manager: JobManager,
    source: dict[str, Any],
    fetch: Any,
    now: datetime | None,
    *,
    conditional: bool = False,
) -> tuple[str, int]:
    source_id = str(source["id"])
    old_sha = source.get("last_spec_sha256")
    http_cache: tuple[str | None, str | None] | None = None
    if conditional:
        # Validators only make sense with a baseline to compare against; without one, re-download.
        fetched, etag, last_modified = fetch(
            str(source["spec_url"]),
            source.get("etag") if old_sha else None,
            source.get("last_modified") if old_sha else None,
        )
        if fetched is None:  # 304 Not Modified: nothing to download, hash or diff
            repository.record_api_source_poll(source_id, now=now)
            return "unchanged", 0
        text, http_cache = fetched, (etag, last_modified)
    else:
        text = fetch(str(source["spec_url"]))
    if len(text.encode("utf-8")) > MAX_SPEC_SNAPSHOT_BYTES:
        # Larger specs cannot be stored in full, so jobs could not replay them exactly.
        raise ValueError(f"The spec is larger than {MAX_SPEC_SNAPSHOT_BYTES // (1024 * 1024)} MiB")
    new_spec = _parse_spec(text)
    new_sha = compute_spec_sha256(text)
    retrieved_at = now or datetime.now(UTC)

    if old_sha == new_sha:
        repository.record_api_source_poll(source_id, now=now, http_cache=http_cache)
        return "unchanged", 0

    old_text = repository.get_spec_snapshot_text(old_sha) if old_sha else None
    if old_text is None or compute_spec_sha256(old_text) != old_sha:
        # First poll (or a lost baseline): remember this spec; nothing to compare against.
        repository.save_spec_snapshot(text, source_url=str(source["spec_url"]), sha256=new_sha, retrieved_at=retrieved_at)
        repository.record_api_source_poll(source_id, now=now, spec_sha256=new_sha, http_cache=http_cache)
        return "baselines", 0

    changes = diff_openapi_specs(_parse_spec(old_text), new_spec)
    repository.save_spec_snapshot(text, source_url=str(source["spec_url"]), sha256=new_sha, retrieved_at=retrieved_at)
    if not changes:
        repository.record_api_source_poll(source_id, now=now, spec_sha256=new_sha, http_cache=http_cache)
        return "non_breaking", 0

    queued = _fan_out(repository, manager, source, old_sha, new_sha, len(changes), retrieved_at)
    # Advance the baseline only after queuing, so a crash in between re-diffs on the next poll
    # (and the per-target delivery ids make that retry idempotent).
    repository.record_api_source_poll(source_id, now=now, spec_sha256=new_sha, http_cache=http_cache)
    return "breaking", queued


def _fan_out(
    repository: JobRepository,
    manager: JobManager,
    source: dict[str, Any],
    old_sha: str,
    new_sha: str,
    breaking_count: int,
    retrieved_at: datetime,
) -> int:
    tenant = repository.get_tenant(str(source["tenant_id"]))
    if tenant is None:
        return 0
    installation_id = str(tenant.get("github_installation_id") or "").strip() or None
    remaining = int(tenant["daily_job_limit"]) - repository.count_tenant_jobs_last_24h(str(tenant["id"]))
    queued = 0
    for target in repository.list_verified_api_source_targets(str(source["id"])):
        delivery_id = f"poll:{source['id']}:{old_sha[:12]}:{new_sha[:12]}:{target['id']}"
        if manager.get_job_by_delivery_id(delivery_id) is not None:
            continue
        if remaining <= 0:
            logger.warning(
                "Tenant %s daily job limit reached; API source %s change not queued for %s",
                tenant["id"], source["id"], target["target_repo"],
            )
            continue
        _, is_duplicate = manager.enqueue_job(
            repo_slug=str(target["target_repo"]),
            old_spec_source=snapshot_source(old_sha),
            new_spec_source=snapshot_source(new_sha),
            base_branch=str(target.get("base_branch") or "main"),
            old_spec_sha256=old_sha,
            new_spec_sha256=new_sha,
            spec_retrieved_at=retrieved_at,
            delivery_id=delivery_id,
            event_type=POLL_EVENT_TYPE,
            payload_summary={
                "event": POLL_EVENT_TYPE,
                "api_source_id": str(source["id"]),
                "api_source_target_id": str(target["id"]),
                "target_repo": str(target["target_repo"]),
                "old_spec_sha256": old_sha,
                "new_spec_sha256": new_sha,
                "breaking_changes": breaking_count,
            },
            outcome="accepted",
            test_cmd=target.get("test_cmd") or None,
            tenant_id=str(tenant["id"]),
            installation_id=installation_id,
        )
        if not is_duplicate:
            queued += 1
            remaining -= 1
    return queued
