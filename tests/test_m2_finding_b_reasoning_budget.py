"""Staging Milestone 2, Finding B: token budget vs. reasoning models.

On Groq reasoning models (openai/gpt-oss-*, qwen/qwen3*) hidden reasoning is spent out of
max_tokens. PatchPR only refused a call when fewer than 256 output tokens were left, so with 728
or 1,636 tokens left it clamped max_tokens and sent the request; the model ran out while
reasoning, Groq answered HTTP 400 ("max completion tokens reached before generating a valid
document") and the job failed at stage `migration` instead of `token_budget`.

Policy under test:
- Reasoning models need prompt + 2048 output tokens before a call is sent; other models keep 256.
- A budget-clamped request that the provider rejects for completion-token truncation raises
  TokenBudgetExceededError; the reservation is refunded (the provider answered with an error).
"""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from patchpr.budget import (
    MIN_OUTPUT_TOKENS,
    REASONING_MIN_OUTPUT_TOKENS,
    TokenBudget,
    TokenBudgetExceededError,
    min_output_tokens,
)
from patchpr.jobs.manager import JobManager
from patchpr.models import ProviderCredentials
from patchpr.patcher import _invoke_groq, reset_sticky_model
from tests.test_f4_retry_and_token_budget import T0, _budget_for, _enqueue, _row, env  # noqa: F401

REASONING = "openai/gpt-oss-20b"
NON_REASONING = "llama-3.3-70b-versatile"
TRUNCATION_400 = {
    "error": {
        "message": "max completion tokens reached before generating a valid document",
        "type": "invalid_request_error",
        "code": "json_validate_failed",
    }
}


class Provider:
    def __init__(self) -> None:
        self.bodies: list[dict] = []
        self.status = 200
        self.error_body: dict = TRUNCATION_400
        self.total_tokens = 1000

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(json.loads(request.content))
        if self.status != 200:
            return httpx.Response(self.status, json=self.error_body)
        return httpx.Response(200, json={
            "choices": [{"message": {"content": json.dumps({"edits": []})}}],
            "usage": {"total_tokens": self.total_tokens},
        })


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> Provider:
    p = Provider()
    monkeypatch.setattr(httpx, "HTTPTransport", lambda *a, **k: httpx.MockTransport(p.handler))
    monkeypatch.setattr("time.sleep", lambda s: None)
    reset_sticky_model()
    return p


def _creds(model: str, budget: TokenBudget | None) -> ProviderCredentials:
    return ProviderCredentials(groq_key="fake-groq-key-" + "0000", provider="groq", model=model,
                               token_budget=budget)


def test_model_floor_classification():
    for model in ("openai/gpt-oss-20b", "openai/gpt-oss-120b", "qwen/qwen3-32b", "Qwen/Qwen3.8-27B"):
        assert min_output_tokens(model) == REASONING_MIN_OUTPUT_TOKENS == 2048
    for model in (NON_REASONING, "gemini-3.5-flash-lite", "", None):
        assert min_output_tokens(model) == MIN_OUTPUT_TOKENS == 256


def test_reasoning_model_is_refused_before_any_call_when_floor_does_not_fit(provider: Provider):
    budget = TokenBudget(1500)  # the prompt fits with > 256 left, but not with 2048
    with pytest.raises(TokenBudgetExceededError):
        _invoke_groq("migrate this", creds=_creds(REASONING, budget))
    assert provider.bodies == [] and budget.used == 0


def test_non_reasoning_model_keeps_the_256_floor(provider: Provider):
    budget = TokenBudget(1500)  # same budget as above: enough for a non-reasoning answer
    _invoke_groq("migrate this", creds=_creds(NON_REASONING, budget))
    assert len(provider.bodies) == 1
    assert MIN_OUTPUT_TOKENS <= provider.bodies[0]["max_tokens"] < REASONING_MIN_OUTPUT_TOKENS


def test_mid_run_stop_between_calls_keeps_usage_across_retries(env, provider: Provider):  # noqa: F811
    job = _enqueue(env)
    claimed = env["queue"].claim_next_job("w1", lease_seconds=60, now=T0, max_attempts=3)
    budget = _budget_for(env, claimed)  # tenant max_tokens_per_job = 10 000, database ledger
    creds = _creds(REASONING, budget)

    provider.total_tokens = 8500  # Call 1 succeeds and is charged its reported usage
    _invoke_groq("migrate file one", creds=creds)
    assert _row(env, job.id)["tokens_used"] == 8500

    # Call 2: 1500 left. Before Finding B this was clamped and sent (and failed with a 400).
    with pytest.raises(TokenBudgetExceededError):
        _invoke_groq("migrate file two", creds=creds)
    assert len(provider.bodies) == 1
    assert _row(env, job.id)["tokens_used"] == 8500

    # A retry continues from the persisted usage and stops the same way, still before sending.
    JobManager(env["repo"]).mark_failed(job.id, stage="token_budget", error_message="spent")
    JobManager(env["repo"]).requeue_job(job.id)
    again = env["queue"].claim_next_job("w2", lease_seconds=60, now=T0 + timedelta(seconds=5), max_attempts=3)
    budget2 = _budget_for(env, again, "w2")
    assert budget2.used == 8500
    with pytest.raises(TokenBudgetExceededError):
        _invoke_groq("migrate file two", creds=_creds(REASONING, budget2))
    assert len(provider.bodies) == 1
    assert _row(env, job.id)["tokens_used"] == 8500


def test_budget_clamped_truncation_400_is_a_budget_stop_and_is_refunded(provider: Provider):
    provider.status = 400
    budget = TokenBudget(4000)  # clamps max_tokens below 8192 but clears the 2048 floor
    with pytest.raises(TokenBudgetExceededError) as info:
        _invoke_groq("migrate this", creds=_creds(REASONING, budget))
    assert isinstance(info.value.__cause__, httpx.HTTPStatusError)
    assert len(provider.bodies) == 1  # no same-model retry, no fallback
    assert provider.bodies[0]["max_tokens"] < 8192
    assert budget.used == 0  # the provider refused the request: reservation refunded


def test_truncation_400_without_budget_clamp_is_not_a_budget_stop(provider: Provider):
    provider.status = 400
    budget = TokenBudget(1_000_000)  # max_tokens stays at 8192: not caused by the budget
    with pytest.raises(httpx.HTTPStatusError):
        _invoke_groq("migrate this", creds=_creds(REASONING, budget))
    assert all(body["max_tokens"] == 8192 for body in provider.bodies)
    assert budget.used == 0


def test_other_400_on_a_clamped_request_is_not_a_budget_stop(provider: Provider):
    provider.status = 400
    provider.error_body = {"error": {"message": "messages: invalid role", "type": "invalid_request_error"}}
    budget = TokenBudget(4000)
    with pytest.raises(httpx.HTTPStatusError):
        _invoke_groq("migrate this", creds=_creds(REASONING, budget))
    assert budget.used == 0
