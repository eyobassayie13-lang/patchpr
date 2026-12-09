"""Per-job AI token budget (tenant `max_tokens_per_job`).

A budget is attached to a job's ProviderCredentials and shared by every provider call the job
makes: initial patch generation, per-file calls and verification retries. Each call is checked
against the remaining budget before it is sent, its output is capped to what remains, and the
provider-reported usage (or a conservative estimate when none is reported) is charged afterwards.
"""

from __future__ import annotations

import math
import threading

# Characters per token used for estimates. Real tokenizers average ~4 characters per token for
# English and code; 3 over-estimates on purpose so estimates err towards stopping early.
_CHARS_PER_TOKEN = 3
MIN_OUTPUT_TOKENS = 256


class TokenBudgetExceededError(RuntimeError):
    """Raised before a provider call that the job's remaining token budget cannot cover."""

    def __init__(self, limit: int, used: int, needed: int) -> None:
        self.limit, self.used, self.needed = limit, used, needed
        super().__init__(
            f"AI token budget exhausted: {used} of {limit} tokens used, next request needs about "
            f"{needed} more (tenant max_tokens_per_job)."
        )


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text or "") / _CHARS_PER_TOKEN)


class TokenBudget:
    """Thread-safe running total of tokens charged to one job."""

    def __init__(self, limit: int) -> None:
        if limit <= 0:
            raise ValueError("token budget limit must be positive")
        self.limit = int(limit)
        self._used = 0
        self._lock = threading.Lock()

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.limit - self._used)

    def output_cap(self, prompt_tokens: int, requested_output: int) -> int:
        """Returns the max output tokens for a request with this prompt, or raises if the prompt
        plus a minimal useful answer no longer fits."""
        with self._lock:
            available = self.limit - self._used - prompt_tokens
            if available < MIN_OUTPUT_TOKENS:
                raise TokenBudgetExceededError(self.limit, self._used, prompt_tokens + MIN_OUTPUT_TOKENS)
            return min(requested_output, available)

    def charge(self, tokens: int) -> None:
        with self._lock:
            self._used += max(0, int(tokens))
