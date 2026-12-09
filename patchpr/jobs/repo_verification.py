"""Worker-side repository ownership verification.

When a tenant registers a repository, the API stores it as 'pending' and never contacts GitHub:
the internet-facing API holds no GitHub App private key. The worker, which already holds the key
to clone and push, confirms that the tenant's own installation can access `full_name` and
`target_repo` and records 'verified' or 'rejected'. A transient GitHub failure leaves the row
'pending' with the error noted and is retried later. Only verified repositories accept jobs and
webhooks, so nothing runs against an unverified repository.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

from patchpr.storage.repositories import (
    REPO_VERIFICATION_PENDING,
    REPO_VERIFICATION_REJECTED,
    REPO_VERIFICATION_VERIFIED,
    JobRepository,
    sanitize_text,
)

logger = logging.getLogger(__name__)

AccessCheck = Callable[[str, Iterable[str]], bool]

NO_INSTALLATION_MSG = "Tenant has no GitHub App installation; repository access cannot be verified."
NOT_ACCESSIBLE_MSG = "The tenant's GitHub App installation cannot access this repository."


def _default_access_check(installation_id: str, full_names: Iterable[str]) -> bool:
    from patchpr.integrations.github.client import installation_repository_access

    return installation_repository_access(installation_id, list(full_names))


class RepositoryOwnershipVerifier:
    """Verifies pending tenant repository registrations in small batches."""

    def __init__(
        self,
        repository: JobRepository,
        access_check: AccessCheck | None = None,
        *,
        batch_size: int = 20,
        retry_after_seconds: int = 60,
    ) -> None:
        self.repository = repository
        self.access_check = access_check or _default_access_check
        self.batch_size = batch_size
        self.retry_after_seconds = retry_after_seconds

    def run_once(self, now: datetime | None = None) -> dict[str, int]:
        counts = {REPO_VERIFICATION_VERIFIED: 0, REPO_VERIFICATION_REJECTED: 0, REPO_VERIFICATION_PENDING: 0}
        rows = self.repository.list_repositories_needing_verification(
            limit=self.batch_size, retry_after_seconds=self.retry_after_seconds, now=now
        )
        for row in rows:
            status, error = self._check(row)
            if self.repository.record_repository_verification(str(row["id"]), status, error=error, now=now):
                counts[status] += 1
        return counts

    def _check(self, row: dict[str, Any]) -> tuple[str, str | None]:
        installation_id = str(row.get("installation_id") or "").strip()
        if not installation_id:
            return REPO_VERIFICATION_REJECTED, NO_INSTALLATION_MSG
        names = list(dict.fromkeys([str(row["full_name"]), str(row.get("target_repo") or row["full_name"])]))
        try:
            allowed = bool(self.access_check(installation_id, names))
        except Exception as exc:  # noqa: BLE001 - any GitHub/network error: stay pending, retry later
            safe = sanitize_text(str(exc)) or type(exc).__name__
            logger.warning("Repository verification for %s deferred: %s", row["id"], safe)
            return REPO_VERIFICATION_PENDING, f"GitHub check failed; will retry: {safe}"
        if allowed:
            return REPO_VERIFICATION_VERIFIED, None
        return REPO_VERIFICATION_REJECTED, NOT_ACCESSIBLE_MSG
