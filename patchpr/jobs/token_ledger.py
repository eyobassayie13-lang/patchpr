"""Database-backed token ledger for one claimed job (F-4)."""

from __future__ import annotations

from typing import Any


class JobTokenLedger:
    """Persists a job's AI token usage in migration_jobs.tokens_used.

    reserve() is atomic and fenced by the claim token, so concurrent calls, and a worker that lost
    its lease, can never push the total past the limit. adjust() records actual usage and is not
    fenced, so tokens that were really spent are always counted.
    """

    def __init__(self, repository: Any, job_id: str, claim_token: str) -> None:
        self.repository = repository
        self.job_id = job_id
        self.claim_token = claim_token

    def reserve(self, amount: int, limit: int) -> int | None:
        return self.repository.reserve_job_tokens(self.job_id, self.claim_token, amount, limit)

    def adjust(self, delta: int) -> int | None:
        return self.repository.adjust_job_tokens(self.job_id, delta)
