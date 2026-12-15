"""Per-job AI token budget (tenant `max_tokens_per_job`).

A budget is attached to a job's ProviderCredentials and shared by every provider call the job
makes: initial patch generation, per-file calls and verification retries. Each call is checked
against the remaining budget before it is sent, its output is capped to what remains, and the
provider-reported usage (or a conservative estimate when none is reported) is charged afterwards.
"""

from __future__ import annotations

import math
import threading
from typing import Any

# Characters per token used for estimates. Real tokenizers average ~4 characters per token for
# English and code; 3 over-estimates on purpose so estimates err towards stopping early.
_CHARS_PER_TOKEN = 3
MIN_OUTPUT_TOKENS = 256
# Reasoning models spend hidden reasoning tokens out of the same max_tokens as the answer: with a
# small cap they run out mid-reasoning and the provider rejects the request (Groq: HTTP 400
# "max completion tokens reached"). Below this floor such a call is refused before it is sent.
REASONING_MIN_OUTPUT_TOKENS = 2048
# Claude 5.x models think by default and GPT-6 models reason before answering; both bill that
# thinking out of the same output cap, so they get the same floor.
_REASONING_MODEL_PREFIXES = (
    "openai/gpt-oss-", "qwen/qwen3", "gpt-6", "openai/gpt-6", "claude-", "anthropic/claude-",
)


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


def min_output_tokens(model: str | None) -> int:
    """Smallest output cap worth sending to this model (larger for reasoning models)."""
    name = (model or "").strip().lower()
    return REASONING_MIN_OUTPUT_TOKENS if name.startswith(_REASONING_MODEL_PREFIXES) else MIN_OUTPUT_TOKENS


class TokenBudget:
    """Thread-safe token budget for one job, optionally persisted through a ledger (F-4).

    Each provider call first reserves its worst case (prompt + output cap) with output_cap(),
    then charge() settles that reservation to the reported (or estimated) usage, or release()
    refunds it when the provider refused the request (HTTP error response: nothing billed). A
    reservation that is neither settled nor released (timeout, crash) stays charged: usage may be
    over-counted, never under-counted.

    With a ledger (JobTokenLedger) the running total lives in the database: reservations are
    atomic and limit-checked there, so retries, crash recoveries, concurrent calls and a worker
    that lost its lease cannot spend past `limit`. `used` starts from the persisted total.
    """

    def __init__(self, limit: int, *, used: int = 0, ledger: Any = None) -> None:
        if limit <= 0:
            raise ValueError("token budget limit must be positive")
        self.limit = int(limit)
        self._used = max(0, int(used))
        self.initial_used = self._used
        self._ledger = ledger
        self._lock = threading.Lock()
        self._pending = threading.local()

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.limit - self._used)

    def output_cap(self, prompt_tokens: int, requested_output: int, *, min_output: int = MIN_OUTPUT_TOKENS) -> int:
        """Reserves a request with this prompt and returns its max output tokens, or raises if the
        prompt plus a minimal useful answer (`min_output`, see min_output_tokens()) no longer fits."""
        self._pending.amount = None  # an unsettled earlier reservation stays charged
        floor = max(MIN_OUTPUT_TOKENS, int(min_output))
        with self._lock:
            available = self.limit - self._used - prompt_tokens
            if available < floor:
                raise TokenBudgetExceededError(self.limit, self._used, prompt_tokens + floor)
            cap = min(requested_output, available)
            amount = max(0, int(prompt_tokens)) + cap
            if self._ledger is None:
                self._used += amount
        if self._ledger is not None:
            total = self._ledger.reserve(amount, self.limit)
            if total is None:  # spent elsewhere meanwhile, or this worker lost the job's claim
                raise TokenBudgetExceededError(self.limit, self.used, amount)
            with self._lock:
                self._used = total
        self._pending.amount = amount
        return cap

    def charge(self, tokens: int) -> None:
        """Settles the pending reservation to actual usage (or adds usage directly if none)."""
        reserved = getattr(self._pending, "amount", None) or 0
        self._pending.amount = None
        self._apply(max(0, int(tokens)) - reserved)

    def release(self) -> None:
        """Refunds the pending reservation: the provider refused the request."""
        reserved = getattr(self._pending, "amount", None) or 0
        self._pending.amount = None
        if reserved:
            self._apply(-reserved)

    def _apply(self, delta: int) -> None:
        if delta == 0:
            return
        total = self._ledger.adjust(delta) if self._ledger is not None else None
        with self._lock:
            self._used = total if total is not None else max(0, self._used + delta)
