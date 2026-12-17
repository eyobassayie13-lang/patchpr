"""Constrained AI patcher (Groq, Gemini, OpenAI, Anthropic, OpenRouter) with safe search/replace."""

from collections import defaultdict
from datetime import UTC, datetime
import difflib
from email.utils import parsedate_to_datetime
import json
import os
from pathlib import Path
import re
import shutil
import time
from typing import Any, Optional

import httpx

from patchpr.locator import _PY_PARSER, _TS_PARSER, _TSX_PARSER, _is_test_file
from patchpr.budget import TokenBudgetExceededError, estimate_tokens, min_output_tokens
from patchpr.models import (
    DEFAULT_PROVIDER_MODELS,
    BreakingChange,
    CodeTarget,
    PatchBatch,
    PatchEdit,
    ProviderAuthError,
    ProviderCredentials,
)
from patchpr.redaction import describe_redactions, redact_for_llm, redact_text


def _import_gemini():
    """Lazily imports google-genai SDK or raises an actionable install message."""
    try:
        from google import genai
        from google.genai import types
    except ImportError as exc:
        raise ImportError(
            "google-genai is required for Gemini patching. "
            "Install with: pip install 'patchpr[gemini]'"
        ) from exc
    return genai, types

DEFAULT_MODEL = "gemini-3.8-flash"
FALLBACK_MODELS = ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite"]
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
FALLBACK_GROQ_MODELS = ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]
DEFAULT_GROQ_ENDPOINT = "https://api.groq.com/openai/v1/chat/completions"
OPENAI_ENDPOINT = "https://api.openai.com/v1/chat/completions"
OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
ANTHROPIC_MESSAGES_ENDPOINT = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"
# OpenRouter's optional app attribution headers (public values, no secrets).
OPENROUTER_ATTRIBUTION_HEADERS = {"HTTP-Referer": "https://patchpr.netlify.app", "X-Title": "PatchPR"}

# Providers called through _invoke_hosted: one tenant-selected model per job, no cross-provider fallback.
HOSTED_PROVIDERS = ("openai", "anthropic", "openrouter")
_HOSTED_LABELS = {"openai": "OpenAI", "anthropic": "Anthropic", "openrouter": "OpenRouter"}
# Statuses that mean the key (or, for OpenRouter 402, the account balance) cannot be used.
_HOSTED_AUTH_STATUSES = {"openai": (401, 403), "anthropic": (401, 403), "openrouter": (401, 402, 403)}
# Retried once on the same model (529: Anthropic overloaded).
_HOSTED_RETRY_STATUSES = (408, 429, 500, 502, 503, 504, 529)
_HOSTED_MAX_RETRY_WAIT_SECONDS = 20.0
# Groq 429 (e.g. free-tier 8k TPM): retries of the same model, and the longest Retry-After honoured
# when no fallback model is left.
_RATE_LIMIT_MAX_RETRIES = 2
_RATE_LIMIT_MAX_WAIT_SECONDS = 35.0
# Failure context sent with a retry (~3k tokens): test logs and echoed search blocks can be huge,
# and an oversized prompt is rejected outright (Groq HTTP 413) instead of being retried.
_MAX_ERROR_CONTEXT_CHARS = 9000


def clip_middle(text: str, limit: int) -> str:
    """Keeps the head and tail of text within limit chars, marking what was cut."""
    if len(text) <= limit:
        return text
    head = limit * 2 // 3
    tail = limit - head
    return f"{text[:head]}\n[... {len(text) - limit} chars truncated ...]\n{text[-tail:]}"

_PATCH_SYSTEM_PROMPT = (
    "You are an expert automated code migration assistant. "
    "Respond with a valid JSON object containing an 'edits' array conforming to schema: "
    '{"edits": [{"file_path": str, "search_block": str, "replace_block": str, "rationale": str}]}. '
    "Do not include any explanation or Markdown outside the JSON."
)

# The same shape as a JSON Schema, for providers that enforce one (Anthropic structured outputs).
_PATCH_BATCH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "edits": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "search_block": {"type": "string"},
                    "replace_block": {"type": "string"},
                    "rationale": {"type": "string"},
                },
                "required": ["file_path", "search_block", "replace_block", "rationale"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["edits"],
    "additionalProperties": False,
}


class PatcherSession:
    """Per-job thread-safe patching session holding credentials and sticky fallback model."""

    def __init__(self, creds: ProviderCredentials) -> None:
        self.creds = creds
        self.sticky_model: Optional[str] = None
        self.sticky_groq_model: Optional[str] = None

    def generate_patches(
        self,
        changes: list[BreakingChange],
        targets: list[CodeTarget],
        client: Any = None,
        error_context: Optional[str] = None,
    ) -> list[PatchEdit]:
        """Generates patches scoped strictly to this session's credentials and sticky state."""
        return generate_patches(
            changes=changes,
            targets=targets,
            client=client,
            error_context=error_context,
            creds=self.creds,
            session=self,
        )


def reset_sticky_model() -> None:
    """Legacy no-op; sticky model state is now scoped per PatcherSession."""
    return None


def _redact_secrets(text: str, secrets: Optional[list[str]]) -> str:
    """Replaces known provider secrets in error/log strings with [REDACTED]."""
    if not text:
        return ""
    redacted = text
    for secret in secrets or ():
        if secret and len(secret) >= 3:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _build_prompt_for_file(
    file_path: str,
    targets: list[CodeTarget],
    changes: list[BreakingChange],
    error_context: Optional[str] = None,
    client_diff: Optional[str] = None,
    upstream_targets: Optional[list[CodeTarget]] = None,
) -> str:
    """Builds a constrained prompt for patching a specific file."""
    header = next((t.imports_header for t in targets if t.imports_header), "")

    prompt_lines = [
        "You are an expert automated code migration assistant.",
        f"You must generate minimal search/replace edits to update '{file_path}' for OpenAPI breaking changes.",
        "",
        "RULES:",
        "1. Preserve the existing code style, formatting, comments, and conventions.",
        "2. Do NOT rewrite entire files or touch unrelated logic.",
        "3. Every search_block MUST match an exact, verbatim block in the file (including whitespace).",
        "4. Every search_block MUST be unique (exactly 1 occurrence) in the file.",
        "5. PRESERVE PUBLIC FUNCTION SIGNATURES: When an API renames fields, changes units or types, or adds new required fields:",
        "   - Patch the API client code AND adapt values inside its immediate callers, preserving public function signatures so upstream callers and tests do not break unnecessarily.",
        "   - Derive every new field name, nesting, type and unit ONLY from the BREAKING CHANGES and TARGET ENDPOINT SCHEMAS below; never invent fields or values that are not listed there.",
        "   - For numeric unit conversions use exact, rounding-safe arithmetic in the target language rather than truncating floating-point results.",
        "   - When fields move into nested objects, construct the nested payload exactly as the target request fields describe, in both the caller and the client.",
        "   - In typed languages, update the request/response type definitions to the new shapes and update response property access to the new field names.",
        "   - Keep client method and function names consistent between callers and implementation.",
        "   - When upstream service functions adapt or cast response types, downstream caller and test assertions MUST be preserved as-is.",
        "6. TEST PRESERVATION: Never rewrite test assertions just to weaken a test. Only edit a test file if it directly mocks or calls the deprecated raw API schema itself.",
        "",
        "BREAKING CHANGES TO ADDRESS:",
    ]

    endpoint_schemas: dict[tuple[str, str], list[str]] = defaultdict(list)
    schema_pattern = re.compile(r"\s*(\[(?:target|available)\b[^\]]*fields:[^\]]+\])")

    for change in changes:
        endpoint = (change.method.upper(), change.path)
        found_schemas = schema_pattern.findall(change.summary)
        cleaned_summary = schema_pattern.sub("", change.summary).strip()
        for s in found_schemas:
            s_clean = s.strip()
            if s_clean not in endpoint_schemas[endpoint]:
                endpoint_schemas[endpoint].append(s_clean)

        field_info = f" [field: {change.field_path}]" if change.field_path else ""
        vals = f" ({change.old_value} -> {change.new_value})" if change.old_value or change.new_value else ""
        prompt_lines.append(
            f"- {change.change_type.value}: {change.method} {change.path}{field_info}{vals} - {cleaned_summary}"
        )

    if endpoint_schemas:
        prompt_lines.extend(["", "TARGET ENDPOINT SCHEMAS:"])
        for (m, p), schemas in endpoint_schemas.items():
            prompt_lines.append(f"- {m} {p}: {' '.join(schemas)}")

    if header:
        prompt_lines.extend(["", "FILE HEADER / IMPORTS:", header])

    if client_diff:
        prompt_lines.extend([
            "",
            "ALREADY-PATCHED CLIENT IMPLEMENTATION DIFF (for function/method signature reference):",
            client_diff,
        ])

    if upstream_targets:
        seen_targets: set[tuple[str, Optional[str]]] = set()
        unique_upstream: list[CodeTarget] = []
        for ut in upstream_targets:
            key = (ut.file_path, ut.symbol_name)
            if key not in seen_targets:
                seen_targets.add(key)
                unique_upstream.append(ut)

        if unique_upstream:
            prompt_lines.extend([
                "",
                "UPSTREAM FUNCTIONS UPDATED IN PREVIOUS TIERS (POST-PATCH CURRENT CODE):",
                "Refer to these updated implementations to see how intermediate services adapt types, signatures, or return values:",
            ])
            for ut in unique_upstream:
                sym = f" (symbol: {ut.symbol_name})" if ut.symbol_name else ""
                prompt_lines.append(f"\n--- Upstream Function: {ut.file_path}{sym} ---")
                prompt_lines.append(ut.snippet)

    prompt_lines.extend(["", "TARGET SNIPPETS TO UPDATE:"])
    for i, t in enumerate(targets, 1):
        sym = f" (symbol: {t.symbol_name})" if t.symbol_name else ""
        caller = " [caller reference]" if t.is_caller_reference else ""
        prompt_lines.append(f"\n--- Snippet {i} (lines {t.start_line}-{t.end_line}){sym}{caller} ---")
        prompt_lines.append(t.snippet)

    if error_context:
        prompt_lines.extend([
            "",
            "CRITICAL: A PREVIOUS PATCH ATTEMPT FAILED THE TEST/COMPILATION SUITE:",
            clip_middle(error_context, _MAX_ERROR_CONTEXT_CHARS),
            "Carefully analyze this failure and output corrected search/replace blocks that resolve the error.",
        ])

    # Last line of defence: snippets, headers, diffs and failure output all come from the customer
    # repository, so the whole prompt is redacted by content before it can reach a provider.
    prompt, found = redact_text("\n".join(prompt_lines))
    if found:
        print(
            f"   🔒 Redacted potential secret(s) from the AI prompt for '{file_path}': {describe_redactions(found)}",
            flush=True,
        )
    return prompt


_MAX_OUTPUT_TOKENS = 8192
# Claude 5.x thinks by default and bills that thinking out of max_tokens, so it gets more room.
_ANTHROPIC_MAX_OUTPUT_TOKENS = 16000


def _reported_gemini_tokens(response: Any) -> int | None:
    usage = getattr(response, "usage_metadata", None)
    total = getattr(usage, "total_token_count", None) if usage is not None else None
    return total if isinstance(total, int) and total > 0 else None


def _provider_refused(exc: BaseException) -> bool:
    """True when the provider answered the request with an error status (so it was not billed),
    as opposed to a timeout or dropped connection, where the request may have been processed."""
    if isinstance(exc, ProviderAuthError):
        return True
    status_code = (
        getattr(exc, "code", None)
        or getattr(exc, "status_code", None)
        or getattr(getattr(exc, "response", None), "status_code", None)
    )
    return isinstance(status_code, int) and 400 <= status_code < 600


_COMPLETION_TRUNCATION_RE = re.compile(r"max(?:imum)?[ _]completion[ _]tokens", re.IGNORECASE)


def _is_completion_truncation(exc: BaseException) -> bool:
    """True for a provider 400 saying the model ran out of completion tokens (Groq reasoning
    models: "max completion tokens reached before generating a valid document")."""
    response = getattr(exc, "response", None)
    if getattr(response, "status_code", None) != 400:
        return False
    try:
        text = f"{getattr(response, 'text', '') or ''} {exc}"
    except Exception:  # noqa: BLE001 - an unreadable body is simply not a match
        text = str(exc)
    return bool(_COMPLETION_TRUNCATION_RE.search(text))


def _estimate_response_tokens(response: Any) -> int:
    if isinstance(response, str):
        return estimate_tokens(response)
    text = getattr(response, "text", None)
    if isinstance(text, str):
        return estimate_tokens(text)
    return estimate_tokens(str(response)[:200_000])


def _invoke_gemini(
    client: Any,
    model: str,
    prompt: str,
    allow_groq_fallback: bool = True,
    *,
    creds: Optional[ProviderCredentials] = None,
    session: Optional[PatcherSession] = None,
) -> PatchBatch:
    """Calls Gemini or the injected client/callable and extracts PatchBatch with backoff retry."""
    # Provider boundary: whatever the caller built, only redacted text may leave this process.
    prompt = redact_for_llm(prompt)
    active_creds = creds or (session.creds if session is not None else None)
    if active_creds is None:
        active_creds = ProviderCredentials()
    secrets = active_creds.secrets()

    creds_gemini_model = (
        active_creds.model
        if (
            active_creds.model
            and (active_creds.provider == "gemini" or active_creds.model.startswith("gemini-"))
        )
        else None
    )
    sticky = session.sticky_model if session is not None else None
    initial_model = creds_gemini_model or sticky or model or DEFAULT_MODEL
    if initial_model == "gemini-3.5-flash-lite":
        models_to_try = ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.6-flash"]
    else:
        models_to_try = [initial_model] + [m for m in FALLBACK_MODELS if m != initial_model]

    budget = active_creds.token_budget
    prompt_tokens = estimate_tokens(prompt)

    response = None
    for model_idx, current_model in enumerate(models_to_try):
        model_succeeded = False
        for model_attempt in range(2):
            # Checked before every attempt, retries and fallbacks included (raises when spent).
            output_cap = (
                budget.output_cap(prompt_tokens, _MAX_OUTPUT_TOKENS, min_output=min_output_tokens(current_model))
                if budget is not None else None
            )
            try:
                # 1. GenAI Client instance or mock object with .models.generate_content
                if hasattr(client, "models") and hasattr(client.models, "generate_content"):
                    _, types = _import_gemini()
                    kwargs: dict[str, Any] = {
                        "response_mime_type": "application/json",
                        "response_schema": PatchBatch,
                    }
                    if output_cap is not None:
                        kwargs["max_output_tokens"] = output_cap
                    thinking_cfg = active_creds.thinking
                    if thinking_cfg is not None and thinking_cfg.lower() in ("0", "false", "no", "off"):
                        pass  # Explicitly disabled
                    elif thinking_cfg is not None and thinking_cfg.isdigit():
                        if int(thinking_cfg) > 0:
                            kwargs["thinking_config"] = types.ThinkingConfig(thinking_budget=int(thinking_cfg))
                    elif thinking_cfg is not None and thinking_cfg.upper() in ("HIGH", "LOW", "MEDIUM"):
                        kwargs["thinking_config"] = types.ThinkingConfig(thinking_level=thinking_cfg.upper())
                    elif thinking_cfg is not None and thinking_cfg:
                        kwargs["thinking_config"] = types.ThinkingConfig(thinking_level="HIGH")
                    else:
                        # Default thinking_level to LOW for fast 2-4s structured JSON patching
                        kwargs["thinking_config"] = types.ThinkingConfig(thinking_level="LOW")

                    config = types.GenerateContentConfig(**kwargs)
                    print(f"   🤖 Calling Gemini ({current_model}) for patch generation...", flush=True)
                    response = client.models.generate_content(
                        model=current_model,
                        contents=prompt,
                        config=config,
                    )
                    print(f"   ✨ Received response from Gemini ({current_model}).", flush=True)
                elif hasattr(client, "generate_content"):
                    response = client.generate_content(prompt)
                elif callable(client):
                    try:
                        response = client(prompt)
                    except TypeError:
                        response = client()
                else:
                    raise ValueError(f"Unsupported client object: {type(client)}")
                if budget is not None:
                    budget.charge(_reported_gemini_tokens(response) or prompt_tokens + _estimate_response_tokens(response))
                if session is not None:
                    session.sticky_model = current_model
                model_succeeded = True
                break
            except Exception as e:
                if budget is not None and not isinstance(e, TokenBudgetExceededError) and _provider_refused(e):
                    budget.release()  # the provider answered with an error: nothing was billed (F-4)
                if isinstance(e, (ProviderAuthError, TokenBudgetExceededError)):
                    raise
                err_str = str(e)
                status_code = (
                    getattr(e, "code", None)
                    or getattr(e, "status_code", None)
                    or getattr(getattr(e, "response", None), "status_code", None)
                )
                is_auth_error = status_code in (401, 403) or bool(
                    re.search(
                        r"\b(?:401|403)\b|UNAUTHENTICATED|PERMISSION_DENIED|API_KEY_INVALID|API key not valid",
                        err_str,
                        re.IGNORECASE,
                    )
                )
                if is_auth_error:
                    safe_auth_msg = _redact_secrets(err_str, secrets)
                    raise ProviderAuthError(
                        provider="gemini",
                        message=f"Gemini API authentication failed: {safe_auth_msg}",
                    ) from e

                is_transient = any(
                    code in err_str
                    for code in ("503", "504", "429", "UNAVAILABLE", "RESOURCE_EXHAUSTED", "DEADLINE_EXCEEDED", "TIMEOUT")
                )
                if not is_transient:
                    raise

                # Retry current working model once after 2s on 503/504 transient error
                if model_attempt == 0 and any(code in err_str for code in ("503", "504", "UNAVAILABLE", "DEADLINE_EXCEEDED", "TIMEOUT")):
                    safe_preview = _redact_secrets(err_str[:60], secrets)
                    print(
                        f"   ⚠️  {current_model} transient error ({safe_preview}...), retrying once after 2s...",
                        flush=True,
                    )
                    time.sleep(2.0)
                    continue

                if model_idx < len(models_to_try) - 1:
                    next_model = models_to_try[model_idx + 1]
                    print(
                        f"   ⚠️  {current_model} transient error (503/504/429), falling back to {next_model}...",
                        flush=True,
                    )
                    time.sleep(1.5)
                    break
                elif (
                    allow_groq_fallback
                    and active_creds.allow_fallback is True
                    and bool(active_creds.gemini_key)
                    and bool(active_creds.groq_key)
                ):
                    print(
                        f"   ⚠️  All Gemini models exhausted on transient errors, falling back to Groq ({DEFAULT_GROQ_MODEL})...",
                        flush=True,
                    )
                    return _invoke_groq(
                        prompt,
                        allow_gemini_fallback=False,
                        creds=active_creds,
                        session=session,
                    )
                raise

        if model_succeeded:
            break

    if isinstance(response, PatchBatch):
        return response
    if isinstance(response, list):
        return PatchBatch(edits=[e if isinstance(e, PatchEdit) else PatchEdit.model_validate(e) for e in response])
    if isinstance(response, dict):
        return PatchBatch.model_validate(response)
    if isinstance(response, str):
        return PatchBatch.model_validate_json(response)
    if hasattr(response, "parsed") and response.parsed is not None:
        if isinstance(response.parsed, PatchBatch):
            return response.parsed
        if isinstance(response.parsed, dict):
            return PatchBatch.model_validate(response.parsed)
    if hasattr(response, "text") and response.text:
        return PatchBatch.model_validate_json(response.text)

    raise ValueError(f"Could not extract PatchBatch from Gemini response: {response!r}")


def _parse_groq_retry_after(text: str) -> Optional[float]:
    """Parse retry wait seconds from Groq 429 rate limit message.

    Supports:
    - milliseconds: 'try again in 329.999999ms' -> 0.329999999
    - seconds: 'try again in 2.5425s' -> 2.5425
    - minute + second: 'try again in 1m23.4s' or '1m 23.4s' -> 83.4
    - minute only: 'try again in 2m' -> 120.0
    """
    if not text:
        return None

    # 1. Minute + second format: e.g. "try again in 1m23.4s" or "try again in 1m 23.5s"
    m_min_sec = re.search(
        r"(?:try again in|retry in|retry after|in)?\s*(\d+(?:\.\d+)?)\s*m(?:in(?:ute)?s?)?\s*(\d+(?:\.\d+)?)\s*s",
        text,
        re.IGNORECASE,
    )
    if m_min_sec:
        try:
            return float(m_min_sec.group(1)) * 60.0 + float(m_min_sec.group(2))
        except ValueError:
            pass

    # 2. Minute only format: e.g. "try again in 2m" or "try again in 2 mins"
    m_min = re.search(
        r"(?:try again in|retry in|retry after|in)\s*(\d+(?:\.\d+)?)\s*m(?:in(?:ute)?s?)?(?!\w)",
        text,
        re.IGNORECASE,
    )
    if m_min:
        try:
            return float(m_min.group(1)) * 60.0
        except ValueError:
            pass

    # 3. Millisecond format: e.g. "try again in 329.999999ms" or "in 500ms"
    m_ms = re.search(r"(?:try again in|retry in|retry after|in)?\s*(\d+(?:\.\d+)?)\s*ms", text, re.IGNORECASE)
    if not m_ms and ("429" in text or "rate limit" in text.lower()):
        m_ms = re.search(r"(\d+(?:\.\d+)?)\s*ms", text, re.IGNORECASE)
    if m_ms:
        try:
            return float(m_ms.group(1)) / 1000.0
        except ValueError:
            pass

    # 4. Second format: e.g. "try again in 2.5425s" or "try again in 15s"
    m_sec = re.search(
        r"(?:try again in|retry in|retry after|in)?\s*(\d+(?:\.\d+)?)\s*s(?:ec(?:ond)?s?)?(?!\w)",
        text,
        re.IGNORECASE,
    )
    if m_sec:
        try:
            return float(m_sec.group(1))
        except ValueError:
            pass

    return None


def _invoke_groq(
    prompt: str,
    model: Optional[str] = None,
    allow_gemini_fallback: bool = True,
    *,
    creds: Optional[ProviderCredentials] = None,
    session: Optional[PatcherSession] = None,
) -> PatchBatch:
    """Calls Groq/OpenAI-compatible chat completion endpoint with JSON mode via httpx."""
    # Provider boundary: whatever the caller built, only redacted text may leave this process.
    prompt = redact_for_llm(prompt)
    active_creds = creds or (session.creds if session is not None else None)
    if active_creds is None:
        raise ValueError("ProviderCredentials must be provided to _invoke_groq.")
    secrets = active_creds.secrets()

    api_key = active_creds.groq_key
    if not api_key:
        if active_creds.allow_env_overrides:
            raise ValueError("GROQ_API_KEY (or OPENAI_API_KEY) environment variable is not set.")
        raise ProviderAuthError(
            provider="groq",
            message="No Groq API key configured in ProviderCredentials.",
        )

    if active_creds.allow_env_overrides and active_creds.groq_endpoint:
        endpoint = active_creds.groq_endpoint
    else:
        endpoint = DEFAULT_GROQ_ENDPOINT
    if not endpoint.endswith("/chat/completions"):
        endpoint = endpoint.rstrip("/") + "/chat/completions"

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    configured_model = active_creds.model
    if configured_model and configured_model.startswith("gemini-"):
        configured_model = None

    is_primary_groq_chain = (configured_model is None)
    sticky_groq = session.sticky_groq_model if session is not None else None

    if configured_model:
        models_to_try = [configured_model]
    elif model and not model.startswith("gemini-") and model not in FALLBACK_GROQ_MODELS:
        models_to_try = [model]
        is_primary_groq_chain = False
    else:
        models_to_try = list(FALLBACK_GROQ_MODELS)
        preferred = model if (model and not model.startswith("gemini-")) else sticky_groq
        if preferred and preferred in models_to_try:
            models_to_try.remove(preferred)
            models_to_try.insert(0, preferred)

    budget = active_creds.token_budget
    raw_text: Optional[str] = None
    for idx, groq_model in enumerate(models_to_try):
        model_done = False
        rate_limit_retries = 0
        # first try + one json_validate_failed retry + _RATE_LIMIT_MAX_RETRIES 429 retries
        for attempt_in_model in range(2 + _RATE_LIMIT_MAX_RETRIES):
            body = {
                "model": groq_model,
                "messages": [
                    {"role": "system", "content": _PATCH_SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "response_format": {"type": "json_object"},
                "temperature": 0.1,
                "max_tokens": _MAX_OUTPUT_TOKENS,
            }
            prompt_tokens = estimate_tokens(body["messages"][0]["content"] + prompt)
            if budget is not None:
                # Checked before every attempt, retries and fallbacks included (raises when spent).
                body["max_tokens"] = budget.output_cap(
                    prompt_tokens, _MAX_OUTPUT_TOKENS, min_output=min_output_tokens(groq_model)
                )

            print(f"   🤖 Calling Groq ({groq_model}) for patch generation...", flush=True)
            try:
                with httpx.Client(timeout=90.0, transport=httpx.HTTPTransport(local_address="0.0.0.0")) as http_client:
                    resp = http_client.post(endpoint, headers=headers, json=body)
                    if getattr(resp, "status_code", 200) != 200:
                        resp_text = getattr(resp, "text", "")
                        safe_resp_text = _redact_secrets(resp_text, secrets)
                        print(f"   ❌ Groq API error ({resp.status_code}): {safe_resp_text}", flush=True)
                        if resp.status_code in (401, 403):
                            raise ProviderAuthError(
                                provider="groq",
                                message=f"Groq API authentication failed ({resp.status_code}): {safe_resp_text}",
                            )
                        resp.raise_for_status()
                        raise httpx.HTTPStatusError(
                            f"Unexpected status code {resp.status_code}: {safe_resp_text}",
                            request=getattr(resp, "request", None),
                            response=resp,
                        )
                    data = resp.json()
                    raw_text = data["choices"][0]["message"]["content"]
                    if budget is not None:
                        usage = data.get("usage") if isinstance(data, dict) else None
                        reported = usage.get("total_tokens") if isinstance(usage, dict) else None
                        budget.charge(
                            reported if isinstance(reported, int) and reported > 0
                            else prompt_tokens + estimate_tokens(raw_text or "")
                        )
                    print(f"   ✨ Received response from Groq ({groq_model}).", flush=True)
                    if session is not None:
                        session.sticky_groq_model = groq_model
                    model_done = True
                    break
            except Exception as e:
                if budget is not None and not isinstance(e, TokenBudgetExceededError) and _provider_refused(e):
                    budget.release()  # the provider answered with an error: nothing was billed (F-4)
                if (
                    budget is not None
                    and body["max_tokens"] < _MAX_OUTPUT_TOKENS
                    and _is_completion_truncation(e)
                ):
                    # The budget clamped max_tokens and the model ran out of them: retrying or
                    # falling back cannot fit a full answer either. Stop as a budget stop.
                    raise TokenBudgetExceededError(
                        budget.limit, budget.used, prompt_tokens + _MAX_OUTPUT_TOKENS
                    ) from e
                if isinstance(e, (ProviderAuthError, TokenBudgetExceededError)):
                    raise
                resp_obj = getattr(e, "response", None)
                status_code = getattr(resp_obj, "status_code", None)
                resp_text = getattr(resp_obj, "text", "") if resp_obj is not None else ""
                err_str = str(e)
                combined_msg = _redact_secrets(f"{resp_text} {err_str}".strip(), secrets)

                if status_code in (401, 403):
                    raise ProviderAuthError(
                        provider="groq",
                        message=f"Groq API authentication failed ({status_code}): {combined_msg}",
                    ) from e

                if status_code == 413:
                    # Prompt larger than the model accepts (Groq: request > TPM limit): retrying it
                    # cannot succeed, so try the next model or stop with a clean error.
                    if idx < len(models_to_try) - 1:
                        print(
                            f"   ⚠️  Groq {groq_model} rejected the prompt as too large (HTTP 413), "
                            f"falling back to {models_to_try[idx + 1]}...",
                            flush=True,
                        )
                        break
                    raise RuntimeError(
                        f"Groq rejected the request as too large (HTTP 413) on {groq_model}: the prompt is "
                        f"about {prompt_tokens} tokens. Narrow the migration scope or use a plan or model "
                        "with a higher tokens-per-minute limit."
                    ) from e

                is_429 = (status_code == 429 or "429" in combined_msg)
                wait_sec = None
                if is_429:
                    wait_sec = _retry_after_header(resp_obj)
                    if wait_sec is None:
                        wait_sec = _parse_groq_retry_after(combined_msg)
                has_fallback_model = idx < len(models_to_try) - 1

                # Groq 429 TPM pacing: short waits retry the same model; a longer wait (up to the
                # cap) is honoured only when no fallback model is left to try instead.
                if (
                    is_429
                    and wait_sec is not None
                    and rate_limit_retries < _RATE_LIMIT_MAX_RETRIES
                    and (wait_sec <= 20.0 or (not has_fallback_model and wait_sec <= _RATE_LIMIT_MAX_WAIT_SECONDS))
                ):
                    needed = prompt_tokens + min_output_tokens(groq_model)
                    if budget is not None and budget.remaining < needed:
                        raise TokenBudgetExceededError(budget.limit, budget.used, needed) from e
                    rate_limit_retries += 1
                    sleep_time = wait_sec + 0.5
                    print(
                        f"   ⏳ Groq 429 rate limit hit ({groq_model}): waiting {sleep_time:.2f}s before retry "
                        f"{rate_limit_retries}/{_RATE_LIMIT_MAX_RETRIES}...",
                        flush=True,
                    )
                    time.sleep(sleep_time)
                    continue

                is_json_validate_failed = (
                    (status_code == 400 or "400" in combined_msg)
                    and "json_validate_failed" in combined_msg.lower()
                ) or ("json_validate_failed" in combined_msg.lower())
                if is_json_validate_failed and attempt_in_model == 0:
                    print(
                        f"   ⚠️  Groq {groq_model} 400 json_validate_failed error, retrying once...",
                        flush=True,
                    )
                    time.sleep(1.0)
                    continue

                is_transient = (
                    status_code in (503, 504, 429, 404)
                    or is_json_validate_failed
                    or any(code in combined_msg for code in ("503", "504", "429", "404", "UNAVAILABLE", "RESOURCE_EXHAUSTED", "NOT_FOUND"))
                )
                if is_transient and idx < len(models_to_try) - 1:
                    next_model = models_to_try[idx + 1]
                    print(
                        f"   ⚠️  Groq {groq_model} transient error ({status_code or combined_msg[:40]}), falling back to {next_model}...",
                        flush=True,
                    )
                    time.sleep(1.0)
                    break
                elif (
                    is_transient
                    and allow_gemini_fallback
                    and is_primary_groq_chain
                    and active_creds.allow_fallback is True
                    and bool(active_creds.groq_key)
                    and bool(active_creds.gemini_key)
                ):
                    gemini_fallback_model = "gemini-3.5-flash-lite"
                    print(
                        f"   ⚠️  All Groq models exhausted on transient errors, falling back to Gemini ({gemini_fallback_model})...",
                        flush=True,
                    )
                    genai, types = _import_gemini()
                    http_retry_opts = (
                        types.HttpRetryOptions(attempts=1)
                        if hasattr(types, "HttpRetryOptions")
                        else None
                    )
                    gemini_client = genai.Client(
                        api_key=active_creds.gemini_key,
                        http_options=types.HttpOptions(
                            timeout=35000,
                            retry_options=http_retry_opts,
                            httpx_client=httpx.Client(
                                timeout=35.0,
                                transport=httpx.HTTPTransport(local_address="0.0.0.0"),
                            ),
                        ),
                    )
                    return _invoke_gemini(
                        gemini_client,
                        gemini_fallback_model,
                        prompt,
                        allow_groq_fallback=False,
                        creds=active_creds,
                        session=session,
                    )
                if is_429:
                    wait_note = f"; provider asked to wait {wait_sec:.0f}s" if wait_sec is not None else ""
                    raise RuntimeError(
                        f"Groq rate limit (HTTP 429) on {groq_model} persisted after {rate_limit_retries} "
                        f"retr{'y' if rate_limit_retries == 1 else 'ies'}{wait_note}. Try again later or use a "
                        "plan or model with a higher tokens-per-minute limit."
                    ) from e
                raise
        if model_done:
            break

    if raw_text is None:
        raise ValueError("No response received from Groq.")
    return _parse_patch_batch(raw_text)


def _parse_patch_batch(raw_text: str) -> PatchBatch:
    """Parses a provider's JSON answer (optionally fenced in Markdown) into a PatchBatch."""
    text = raw_text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else text
        if text.endswith("```"):
            text = text.rsplit("```", 1)[0]
        text = text.strip()

    try:
        return PatchBatch.model_validate_json(text)
    except Exception:
        parsed_data = json.loads(text)
        if isinstance(parsed_data, list):
            return PatchBatch(edits=[e if isinstance(e, PatchEdit) else PatchEdit.model_validate(e) for e in parsed_data])
        if isinstance(parsed_data, dict):
            return PatchBatch.model_validate(parsed_data)
        raise


def _hosted_request(
    provider: str, api_key: str, model: str, prompt: str, max_output: int
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Endpoint, headers and JSON body of one patch-generation request."""
    if provider == "anthropic":
        headers = {
            "x-api-key": api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }
        # No sampling parameters (Claude 5.x rejects non-default values) and no prefill; the
        # schema makes the reply a parseable PatchBatch.
        body = {
            "model": model,
            "max_tokens": max_output,
            "system": _PATCH_SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": prompt}],
            "output_config": {"format": {"type": "json_schema", "schema": _PATCH_BATCH_SCHEMA}},
        }
        return ANTHROPIC_MESSAGES_ENDPOINT, headers, body

    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": _PATCH_SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "response_format": {"type": "json_object"},
    }
    if provider == "openai":
        # OpenAI reasoning models take max_completion_tokens (max_tokens is rejected) and only the
        # default temperature, so neither max_tokens nor temperature is sent.
        body["max_completion_tokens"] = max_output
        return OPENAI_ENDPOINT, headers, body
    body["max_tokens"] = max_output
    headers.update(OPENROUTER_ATTRIBUTION_HEADERS)
    return OPENROUTER_ENDPOINT, headers, body


def _positive_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _hosted_answer(provider: str, data: Any) -> tuple[str, int | None, str | None]:
    """(answer text, provider-reported total tokens, stop reason) from a successful response."""
    if not isinstance(data, dict):
        return "", None, None
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    if provider == "anthropic":
        content = data.get("content") if isinstance(data.get("content"), list) else []
        # Claude 5.x may return thinking blocks before the answer: read only text blocks.
        text = "".join(
            str(block.get("text") or "")
            for block in content
            if isinstance(block, dict) and block.get("type") == "text"
        )
        parts = [
            _positive_int(usage.get(field))
            for field in ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        ]
        total = sum(part for part in parts if part) or None
        stop = data.get("stop_reason")
        return text, total, stop if isinstance(stop, str) else None

    choices = data.get("choices") if isinstance(data.get("choices"), list) else []
    choice = choices[0] if choices and isinstance(choices[0], dict) else {}
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    text = message.get("content") if isinstance(message.get("content"), str) else ""
    total = _positive_int(usage.get("total_tokens"))
    if total is None:
        parts = [_positive_int(usage.get("prompt_tokens")), _positive_int(usage.get("completion_tokens"))]
        total = sum(part for part in parts if part) or None
    stop = "refusal" if message.get("refusal") and not text else choice.get("finish_reason")
    return text, total, stop if isinstance(stop, str) else None


def _retry_after_header(resp: Any) -> float | None:
    """Seconds from a `Retry-After` header (delta-seconds or HTTP date), or None."""
    headers = getattr(resp, "headers", None) or {}
    raw = str(headers.get("retry-after", "") or "").strip()
    if not raw:
        return None
    try:
        return max(float(raw), 0.0)
    except ValueError:
        pass
    try:
        return max((parsedate_to_datetime(raw) - datetime.now(UTC)).total_seconds(), 0.0)
    except (TypeError, ValueError):
        return None


def _retry_after_seconds(resp: Any) -> float:
    value = _retry_after_header(resp)
    return min(max(2.0 if value is None else value, 0.5), _HOSTED_MAX_RETRY_WAIT_SECONDS)


def _invoke_hosted(
    provider: str,
    prompt: str,
    *,
    creds: ProviderCredentials,
    session: PatcherSession | None = None,
) -> PatchBatch:
    """Calls OpenAI, Anthropic or OpenRouter with the job's own key and selected model.

    Uses only creds (never os.environ), so a tenant job runs on the tenant's key or not at all.
    Every attempt is reserved against the token budget first; a provider error response refunds
    the reservation, a successful one settles it to the reported usage.
    """
    del session  # one fixed model per job: no sticky fallback state
    if provider not in HOSTED_PROVIDERS:
        raise ValueError(f"Unsupported hosted provider '{provider}'")
    label = _HOSTED_LABELS[provider]
    # Provider boundary: whatever the caller built, only redacted text may leave this process.
    prompt = redact_for_llm(prompt)
    secrets = creds.secrets()
    api_key = creds.key_for(provider)
    if not api_key:
        raise ProviderAuthError(provider=provider, message=f"No {label} API key configured in ProviderCredentials.")
    model = creds.model or DEFAULT_PROVIDER_MODELS[provider]
    requested_output = _ANTHROPIC_MAX_OUTPUT_TOKENS if provider == "anthropic" else _MAX_OUTPUT_TOKENS
    prompt_tokens = estimate_tokens(_PATCH_SYSTEM_PROMPT + prompt)
    budget = creds.token_budget

    for attempt in range(2):
        max_output = (
            budget.output_cap(prompt_tokens, requested_output, min_output=min_output_tokens(model))
            if budget is not None
            else requested_output
        )
        endpoint, headers, body = _hosted_request(provider, api_key, model, prompt, max_output)
        print(f"   🤖 Calling {label} ({model}) for patch generation...", flush=True)
        with httpx.Client(timeout=120.0, transport=httpx.HTTPTransport(local_address="0.0.0.0")) as http_client:
            resp = http_client.post(endpoint, headers=headers, json=body)

        status_code = getattr(resp, "status_code", 0)
        if status_code != 200:
            if budget is not None:
                budget.release()  # the provider answered with an error: nothing was billed
            safe_text = _redact_secrets(str(getattr(resp, "text", "") or "")[:2000], secrets)
            print(f"   ❌ {label} API error ({status_code}): {safe_text}", flush=True)
            if status_code in _HOSTED_AUTH_STATUSES[provider]:
                if status_code == 402:
                    raise ProviderAuthError(
                        provider=provider,
                        message=f"{label} account has insufficient credits (402): {safe_text}",
                        key_invalid=False,
                    )
                raise ProviderAuthError(
                    provider=provider,
                    message=f"{label} API authentication failed ({status_code}): {safe_text}",
                )
            if status_code in _HOSTED_RETRY_STATUSES and attempt == 0:
                wait = _retry_after_seconds(resp)
                print(f"   ⏳ {label} {status_code}: retrying once in {wait:.1f}s...", flush=True)
                time.sleep(wait)
                continue
            raise RuntimeError(f"{label} API error ({status_code}): {safe_text}")

        try:
            data = resp.json()
        except ValueError:
            data = None
        text, reported, stop = _hosted_answer(provider, data)
        if budget is not None:
            budget.charge(reported or prompt_tokens + estimate_tokens(text))
        if stop == "refusal":
            raise RuntimeError(f"{label} ({model}) declined to generate a patch (refusal).")
        if stop in ("max_tokens", "length"):
            if budget is not None and max_output < requested_output:
                # The budget clamped the output and the model ran out of it: a full answer cannot fit.
                raise TokenBudgetExceededError(budget.limit, budget.used, prompt_tokens + requested_output)
            raise RuntimeError(f"{label} ({model}) stopped at its output limit before finishing the patch.")
        if not text.strip():
            raise RuntimeError(f"{label} ({model}) returned no patch content.")
        print(f"   ✨ Received response from {label} ({model}).", flush=True)
        return _parse_patch_batch(text)

    raise RuntimeError(f"No response received from {label}.")  # pragma: no cover - loop always returns or raises


def filter_changes(
    changes: list[BreakingChange],
    targets: list[CodeTarget],
) -> list[BreakingChange]:
    """Filters breaking changes to only those referenced by the provided targets."""
    target_changes = list(dict.fromkeys(c for t in targets for c in t.matched_changes))
    return target_changes if target_changes else changes


def _apply_edits_to_snippet(snippet: str, edits: list[PatchEdit]) -> str:
    """Applies search/replace edits to a code snippet string for upstream reference."""
    updated = snippet
    for edit in edits:
        if not edit.search_block:
            continue
        if edit.search_block in updated:
            updated = updated.replace(edit.search_block, edit.replace_block, 1)
            continue
        sb_strip = edit.search_block.strip()
        rb_strip = edit.replace_block.strip()
        if sb_strip and sb_strip in updated:
            updated = updated.replace(sb_strip, rb_strip, 1)
            continue
        sb_lines = [line.strip() for line in edit.search_block.splitlines() if line.strip()]
        up_lines = [line.strip() for line in updated.splitlines() if line.strip()]
        if sb_lines and all(line in up_lines for line in sb_lines):
            if len(sb_lines) >= len(up_lines) * 0.5:
                updated = edit.replace_block
    return updated


def _file_patching_tier(file_path: str, targets: list[CodeTarget]) -> int:
    """Classifies file into 3 bottom-up tiers:
    0: Type/model definition files (types.ts, models.py, or targets whose symbols are interfaces/classes)
    1: Direct API client files (is_caller_reference=False)
    2: Callers & test files (is_caller_reference=True)
    """
    if all(t.is_caller_reference for t in targets):
        return 2

    p = Path(file_path)
    file_name = p.name.lower()
    file_stem = p.stem.lower()
    is_model_filename = (
        file_name in ("types.ts", "types.tsx", "types.py", "models.py", "schema.py", "schemas.py")
        or file_stem in ("types", "models", "schema", "schemas")
    )
    has_type_targets = any(getattr(t, "is_type_definition", False) for t in targets) or any(
        t.snippet.lstrip().startswith(("interface ", "export interface ", "type ", "export type ", "class ", "export class "))
        for t in targets
    )
    if is_model_filename or has_type_targets:
        return 0

    return 1


def _clean_edits(edits: list[PatchEdit]) -> list[PatchEdit]:
    """Filters out no-op edits and deduplicates exact repeated edits while preserving order."""
    cleaned: list[PatchEdit] = []
    seen: set[tuple[str, str, str]] = set()
    for edit in edits:
        sb = edit.search_block.strip()
        rb = edit.replace_block.strip()
        if not sb or sb == rb:
            continue
        key = (edit.file_path, edit.search_block, edit.replace_block)
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(edit)
    return cleaned


def generate_patches(
    changes: list[BreakingChange],
    targets: list[CodeTarget],
    client: Any = None,
    error_context: Optional[str] = None,
    creds: Optional[ProviderCredentials] = None,
    session: Optional[PatcherSession] = None,
) -> list[PatchEdit]:
    """Generates structured search/replace patches for affected code targets."""
    if not targets:
        return []

    if session is not None:
        active_session = session
        effective_creds = session.creds
    else:
        if creds is None:
            effective_creds = ProviderCredentials.from_env()
        else:
            effective_creds = creds
        active_session = PatcherSession(effective_creds)

    provider = (effective_creds.provider or "groq").lower().strip()
    use_groq = provider in ("groq", "openai_compatible")
    use_hosted = client is None and provider in HOSTED_PROVIDERS
    model_name = effective_creds.model or DEFAULT_MODEL

    if client is None and not use_groq and not use_hosted:
        if not effective_creds.gemini_key:
            if effective_creds.allow_env_overrides:
                raise ValueError("GEMINI_API_KEY environment variable is not set.")
            raise ProviderAuthError(
                provider="gemini",
                message="No Gemini API key configured in ProviderCredentials.",
            )
        genai, types = _import_gemini()
        http_retry_opts = (
            types.HttpRetryOptions(attempts=1)
            if hasattr(types, "HttpRetryOptions")
            else None
        )
        client = genai.Client(
            api_key=effective_creds.gemini_key,
            http_options=types.HttpOptions(
                timeout=35000,
                retry_options=http_retry_opts,
                httpx_client=httpx.Client(
                    timeout=35.0,
                    transport=httpx.HTTPTransport(local_address="0.0.0.0"),
                ),
            ),
        )

    targets_by_file: dict[str, list[CodeTarget]] = defaultdict(list)
    for target in targets:
        targets_by_file[target.file_path].append(target)

    # Order files bottom-up:
    # 0) Type/model definition files (types.ts, models.py, or targets whose symbols are interfaces/classes)
    # 1) Direct API client files (is_caller_reference=False)
    # 2) Callers & test files (is_caller_reference=True) - sorted so non-test service callers precede test files
    sorted_files = sorted(
        targets_by_file.keys(),
        key=lambda fp: (
            _file_patching_tier(fp, targets_by_file[fp]),
            1 if _is_test_file(fp) else 0,
            fp,
        ),
    )

    all_edits: list[PatchEdit] = []
    accumulated_diffs_by_lang: dict[str, list[str]] = defaultdict(list)
    upstream_targets: list[CodeTarget] = []
    seen_edit_keys: set[tuple[str, str]] = set()

    for file_path in sorted_files:
        file_targets = targets_by_file[file_path]
        file_lang = file_targets[0].language if file_targets else (
            "python"
            if file_path.endswith(".py")
            else ("javascript" if file_path.endswith((".js", ".jsx", ".mjs", ".cjs")) else "typescript")
        )

        # Get relevant changes for this file's targets (or fallback to all changes)
        relevant = filter_changes(changes, file_targets)

        # Pass unified diff of earlier files of the SAME language only
        lang_diffs = accumulated_diffs_by_lang[file_lang]
        client_diff_context = "\n".join(lang_diffs) if lang_diffs else None

        # Filter upstream targets to same language only
        same_lang_upstream = [ut for ut in upstream_targets if ut.language == file_lang]

        prompt = _build_prompt_for_file(
            file_path=file_path,
            targets=file_targets,
            changes=relevant,
            error_context=error_context,
            client_diff=client_diff_context,
            upstream_targets=same_lang_upstream if same_lang_upstream else None,
        )

        active_model = (
            (active_session.sticky_groq_model if (use_groq and client is None) else active_session.sticky_model)
            or model_name
        )
        if client is not None:
            batch = _invoke_gemini(
                client,
                active_model,
                prompt,
                creds=effective_creds,
                session=active_session,
            )
        elif use_hosted:
            batch = _invoke_hosted(
                provider,
                prompt,
                creds=effective_creds,
                session=active_session,
            )
        elif use_groq:
            batch = _invoke_groq(
                prompt,
                model=active_model,
                creds=effective_creds,
                session=active_session,
            )
        else:
            batch = _invoke_gemini(
                client,
                active_model,
                prompt,
                creds=effective_creds,
                session=active_session,
            )

        file_edits: list[PatchEdit] = []
        for edit in _clean_edits(batch.edits):
            # Only keep edits for this file's dedicated call
            if edit.file_path and edit.file_path != file_path:
                continue
            edit = PatchEdit(
                file_path=file_path,
                search_block=edit.search_block,
                replace_block=edit.replace_block,
                rationale=edit.rationale,
            )
            key = (edit.file_path, edit.search_block, edit.replace_block)
            if key in seen_edit_keys:
                continue
            seen_edit_keys.add(key)
            file_edits.append(edit)
            all_edits.append(edit)

        # Update upstream targets with post-patch code snippets for downstream tiers
        for t in file_targets:
            post_snippet = _apply_edits_to_snippet(t.snippet, file_edits)
            upstream_targets.append(
                t.model_copy(update={"snippet": post_snippet})
            )

        # Compute unified diff of this file for downstream files of the same language
        for edit in file_edits:
            s_lines = [l if l.endswith("\n") else l + "\n" for l in edit.search_block.splitlines()]
            r_lines = [l if l.endswith("\n") else l + "\n" for l in edit.replace_block.splitlines()]
            diff_lines = list(difflib.unified_diff(
                s_lines,
                r_lines,
                fromfile=f"a/{edit.file_path}",
                tofile=f"b/{edit.file_path}",
            ))
            if diff_lines:
                accumulated_diffs_by_lang[file_lang].append("".join(diff_lines))

    return _clean_edits(all_edits)


def resolve_contained_path(workspace_root: Path, relative_path: str) -> Path:
    """Resolves relative_path within workspace_root, rejecting path traversal,
    absolute paths, empty paths, and symlink escapes outside workspace_root.
    """
    if not relative_path or not relative_path.strip():
        raise ValueError(f"Empty path is not allowed: '{relative_path}'")

    raw = relative_path.strip()
    p = Path(raw)
    if p.is_absolute() or raw.startswith(("/", "\\")):
        raise ValueError(f"Absolute paths are not allowed: '{relative_path}'")

    if ".." in p.parts:
        raise ValueError(f"Path traversal ('..') is not allowed: '{relative_path}'")

    root_resolved = Path(workspace_root).resolve()
    candidate = root_resolved / p
    resolved = candidate.resolve()

    if not resolved.is_relative_to(root_resolved) or resolved == root_resolved:
        raise ValueError(f"Path escapes workspace root: '{relative_path}'")

    return resolved


DEFAULT_MAX_MODIFIED_FILES = 10
DEFAULT_MAX_REPLACEMENT_LINES = 150
DEFAULT_MAX_TOTAL_CHANGED_LINES = 400

_FORBIDDEN_LOCKFILES = frozenset(
    {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock"}
)
_ASSERT_TOKEN_RE = re.compile(r"\bassert(?=\s|\(|\.)|\bexpect\s*\(|\bpytest\.raises\b")
_TRIVIAL_ASSERT_LINE_RE = re.compile(
    r"^\s*assert\s+(?:\(\s*True\s*\)|True)\s*(?:,[^;\n]*)?(?:#.*)?$"
)


def _env_policy_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(1, int(raw.strip()))
    except ValueError:
        return default


def _is_forbidden_or_sensitive_path(rel_posix: str) -> Optional[str]:
    """Return a rejection reason if rel_posix targets CI, container, lockfile, env, or key material."""
    p = Path(rel_posix)
    parts_lower = [part.lower() for part in p.parts]
    if ".github" in parts_lower:
        return "'.github/' workflow/config directory is forbidden"
    if ".git" in parts_lower:
        return "'.git/' directory is forbidden"

    name = p.name
    name_lower = name.lower()
    if name_lower.startswith("dockerfile"):
        return f"container definition '{name}' is forbidden"
    if name_lower.startswith("docker-compose"):
        return f"compose configuration '{name}' is forbidden"
    if name in _FORBIDDEN_LOCKFILES:
        return f"dependency lockfile '{name}' is forbidden"
    if name_lower.startswith(".env"):
        return f"environment secret file '{name}' is forbidden"
    if name_lower.endswith((".pem", ".key")):
        return f"private key/certificate file '{name}' is forbidden"
    return None


def _count_meaningful_assertions(block: str) -> int:
    """Count non-comment, non-trivial assertions (`assert `, `assert.`, `expect(`, `pytest.raises`)."""
    count = 0
    for line in block.splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        if _TRIVIAL_ASSERT_LINE_RE.match(line):
            continue
        count += len(_ASSERT_TOKEN_RE.findall(line))
    return count


def _find_normalized_line_matches(
    content_lines: list[str],
    search_lines: list[str],
) -> list[int]:
    """Find starting line indices matching search_lines after stripping per-line whitespace."""
    m_len = len(search_lines)
    if m_len == 0 or len(content_lines) < m_len:
        return []
    search_stripped = [s.strip() for s in search_lines]
    return [
        idx
        for idx in range(len(content_lines) - m_len + 1)
        if [content_lines[idx + j].strip() for j in range(m_len)] == search_stripped
    ]


def _node_end_line(node: Any) -> int:
    """Convert Tree-sitter node end point into a 1-indexed inclusive line number."""
    return (
        node.end_point.row
        if node.end_point.column == 0 and node.end_point.row > node.start_point.row
        else node.end_point.row + 1
    )


def _locate_edit_line_span(content: str, search_block: str) -> Optional[tuple[int, int]]:
    """Locate 1-indexed inclusive [start_line, end_line] for a unique exact or normalized search block."""
    if not search_block:
        return None
    count = content.count(search_block)
    if count == 1:
        idx = content.index(search_block)
        start_line = content[:idx].count("\n") + 1
        trimmed = search_block.rstrip("\r\n")
        end_line = start_line + (trimmed.count("\n") if trimmed else 0)
        return start_line, end_line
    if count > 1:
        return None

    content_lines = content.splitlines(keepends=True)
    search_lines = search_block.splitlines(keepends=True)
    fallback_matches = _find_normalized_line_matches(content_lines, search_lines)
    if len(fallback_matches) == 1:
        start_line = fallback_matches[0] + 1
        return start_line, start_line + len(search_lines) - 1
    return None


def _get_top_import_bounds(rel_posix: str, content: str) -> tuple[int, Optional[int]]:
    """Return (max_top_import_line, first_definition_line) for 1-indexed import-header checking."""
    ext = Path(rel_posix).suffix.lower()
    source_bytes = content.encode("utf-8", errors="replace")
    if ext == ".py":
        tree = _PY_PARSER.parse(source_bytes)
        max_line = 0
        first_def_line: Optional[int] = None
        for child in tree.root_node.children:
            if child.type in ("import_statement", "import_from_statement", "future_import_statement"):
                max_line = max(max_line, _node_end_line(child))
            elif child.type in ("function_definition", "class_definition", "decorated_definition"):
                first_def_line = child.start_point.row + 1
                break
        return max_line, first_def_line

    if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        # Plain .js may contain JSX; the TSX grammar parses JavaScript and JSX.
        parser = _TS_PARSER if ext == ".ts" else _TSX_PARSER
        tree = parser.parse(source_bytes)
        max_line = 0
        first_def_line = None
        for child in tree.root_node.children:
            if child.type == "import_statement":
                max_line = max(max_line, _node_end_line(child))
            elif child.type in ("lexical_declaration", "variable_declaration"):
                decl_text = source_bytes[child.start_byte:child.end_byte].decode("utf-8", errors="replace")
                if "require(" in decl_text:
                    max_line = max(max_line, _node_end_line(child))
                else:
                    first_def_line = child.start_point.row + 1
                    break
            elif child.type in (
                "function_declaration",
                "class_declaration",
                "interface_declaration",
                "type_alias_declaration",
                "export_statement",
            ):
                first_def_line = child.start_point.row + 1
                break
        return max_line, first_def_line

    return 0, None


def _is_pure_import_addition(edit: PatchEdit) -> bool:
    """True when replace_block preserves search_block verbatim and only adds import/blank/comment lines."""
    if not edit.search_block or edit.search_block not in edit.replace_block:
        return False
    prefix, suffix = edit.replace_block.split(edit.search_block, 1)
    added_lines = [l.strip() for l in (prefix + "\n" + suffix).splitlines() if l.strip()]
    return all(
        l.startswith(("import ", "from ", "#", "//", "const ", "let ", "var "))
        for l in added_lines
    )


def validate_patch_policy(
    edits: list[PatchEdit],
    targets: Optional[list[CodeTarget]],
    work_dir: Path,
    *,
    max_modified_files: Optional[int] = None,
    max_replacement_lines: Optional[int] = None,
    max_total_changed_lines: Optional[int] = None,
) -> tuple[list[PatchEdit], list[str]]:
    """Validate candidate PatchEdits deterministically against scope, budget, path, and test-safety policies.

    Returns (accepted_edits, policy_violation_errors).
    """
    file_limit = (
        max_modified_files
        if max_modified_files is not None
        else _env_policy_int("PATCHPR_MAX_MODIFIED_FILES", DEFAULT_MAX_MODIFIED_FILES)
    )
    rep_line_limit = (
        max_replacement_lines
        if max_replacement_lines is not None
        else _env_policy_int("PATCHPR_MAX_REPLACEMENT_LINES", DEFAULT_MAX_REPLACEMENT_LINES)
    )
    total_line_limit = (
        max_total_changed_lines
        if max_total_changed_lines is not None
        else _env_policy_int("PATCHPR_MAX_TOTAL_CHANGED_LINES", DEFAULT_MAX_TOTAL_CHANGED_LINES)
    )

    work_path = Path(work_dir).resolve()
    target_map: Optional[dict[str, list[CodeTarget]]] = None
    if targets is not None:
        target_map = defaultdict(list)
        for t in targets:
            norm_t = Path(t.file_path.strip()).as_posix()
            target_map[norm_t].append(t)

    accepted: list[PatchEdit] = []
    violations: list[str] = []
    seen_files: set[str] = set()
    total_changed_lines = 0
    file_content_cache: dict[Path, str] = {}
    import_bounds_cache: dict[str, tuple[int, Optional[int]]] = {}

    for edit in edits:
        try:
            target_file = resolve_contained_path(work_path, edit.file_path)
        except (ValueError, OSError) as err:
            violations.append(f"[POLICY VIOLATION] Unsafe file path: {edit.file_path} ({err})")
            continue

        rel_posix = target_file.relative_to(work_path).as_posix()

        # 1. Forbidden / sensitive path guard
        forbidden_reason = _is_forbidden_or_sensitive_path(rel_posix)
        if forbidden_reason:
            violations.append(
                f"[POLICY VIOLATION] Forbidden file path '{rel_posix}': {forbidden_reason}"
            )
            continue

        # 2. Target allowlist check (when targets list is provided)
        if target_map is not None and rel_posix not in target_map:
            violations.append(
                f"[POLICY VIOLATION] File '{rel_posix}' is not present in AST-discovered target files."
            )
            continue

        # 3. Single-edit replacement line budget
        search_lines = len(edit.search_block.splitlines()) if edit.search_block else 0
        rep_lines = len(edit.replace_block.splitlines()) if edit.replace_block else 0
        if rep_lines > rep_line_limit:
            violations.append(
                f"[POLICY VIOLATION] Edit in '{rel_posix}' replaces {rep_lines} lines, exceeding max_replacement_lines={rep_line_limit}."
            )
            continue

        # 4. Test-assertion weakening guard
        if _is_test_file(rel_posix):
            old_asserts = _count_meaningful_assertions(edit.search_block)
            new_asserts = _count_meaningful_assertions(edit.replace_block)
            if old_asserts > new_asserts:
                violations.append(
                    f"[POLICY VIOLATION] Edit in test file '{rel_posix}' deletes or weakens assertions ({old_asserts} -> {new_asserts})."
                )
                continue

        # 5. AST target region overlap (+/- 5 lines) or top import section check
        if target_map is not None and target_file.is_file() and edit.search_block:
            if target_file not in file_content_cache:
                file_content_cache[target_file] = target_file.read_text(encoding="utf-8")
            content = file_content_cache[target_file]
            span = _locate_edit_line_span(content, edit.search_block)
            if span is not None:
                edit_start, edit_end = span
                file_targets = target_map[rel_posix]
                overlaps_target = any(
                    edit_end >= t.start_line - 5 and edit_start <= t.end_line + 5
                    for t in file_targets
                )
                if not overlaps_target:
                    if rel_posix not in import_bounds_cache:
                        import_bounds_cache[rel_posix] = _get_top_import_bounds(rel_posix, content)
                    max_import_line, first_def_line = import_bounds_cache[rel_posix]
                    import_window_end = max_import_line + 3
                    in_top_imports = (
                        (1 <= edit_start)
                        and (edit_end <= import_window_end)
                        and (
                            first_def_line is None
                            or edit_end < first_def_line
                            or _is_pure_import_addition(edit)
                        )
                    )
                    if not in_top_imports:
                        violations.append(
                            f"[POLICY VIOLATION] Edit in '{rel_posix}' (lines {edit_start}-{edit_end}) is outside AST target regions and top import section (1-{import_window_end})."
                        )
                        continue

        # 6. Aggregate file & changed-line budgets
        candidate_files = seen_files | {rel_posix}
        if len(candidate_files) > file_limit:
            violations.append(
                f"[POLICY VIOLATION] Modified file count ({len(candidate_files)}) exceeds max_modified_files={file_limit} at '{rel_posix}'."
            )
            continue

        changed_lines = max(search_lines, rep_lines)
        if total_changed_lines + changed_lines > total_line_limit:
            violations.append(
                f"[POLICY VIOLATION] Total changed lines ({total_changed_lines + changed_lines}) exceeds max_total_changed_lines={total_line_limit} at '{rel_posix}'."
            )
            continue

        seen_files = candidate_files
        total_changed_lines += changed_lines
        accepted.append(edit)

    return accepted, violations


def _commit_staged_files(staged: dict[Path, str], originals: dict[Path, str]) -> None:
    """Writes staged contents via temp file + os.replace; restores earlier files if any write fails."""
    written: list[Path] = []
    try:
        for path, content in staged.items():
            if content == originals.get(path):
                continue
            tmp = path.with_name(f".{path.name}.patchpr-{os.getpid()}.tmp")
            try:
                tmp.write_text(content, encoding="utf-8")
                shutil.copymode(path, tmp)
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
            written.append(path)
    except Exception:
        for path in written:
            try:
                path.write_text(originals[path], encoding="utf-8")
            except OSError:
                pass
        raise


def apply_edits_safely(
    work_dir: Path,
    edits: list[PatchEdit],
    strict: bool = False,
    errors: Optional[list[str]] = None,
    targets: Optional[list[CodeTarget]] = None,
    max_modified_files: Optional[int] = None,
    max_replacement_lines: Optional[int] = None,
    max_total_changed_lines: Optional[int] = None,
    atomic: bool = False,
) -> list[PatchEdit]:
    """Applies search/replace blocks after deterministic patch policy validation and unique match checks.

    Skips or raises on policy violations, ambiguous (>1), or missing (0) search blocks.
    Falls back to a single indentation/whitespace-normalized match if exact match fails.
    Optionally records unapplied edit and policy violation errors into the errors list.

    Edits are staged in memory and written only after every edit has been processed, so a
    strict failure leaves the tree untouched. With atomic=True, any policy violation or
    unapplied edit means nothing is written and [] is returned. Files are replaced via a
    temp file + rename, and earlier files are restored if a later write fails.
    """
    applied: list[PatchEdit] = []
    staged: dict[Path, str] = {}
    originals: dict[Path, str] = {}
    failed = False
    work_path = Path(work_dir).resolve()

    valid_edits, policy_errors = validate_patch_policy(
        edits,
        targets,
        work_path,
        max_modified_files=max_modified_files,
        max_replacement_lines=max_replacement_lines,
        max_total_changed_lines=max_total_changed_lines,
    )
    if policy_errors:
        failed = True
        if errors is not None:
            errors.extend(policy_errors)
        if strict:
            raise ValueError(policy_errors[0])

    for edit in valid_edits:
        target_file = resolve_contained_path(work_path, edit.file_path)

        if not target_file.is_file():
            err = f"File not found: {edit.file_path}"
            failed = True
            if errors is not None:
                errors.append(err)
            if strict:
                raise FileNotFoundError(err)
            continue

        if not edit.search_block:
            err = f"Empty search block for {edit.file_path}"
            failed = True
            if errors is not None:
                errors.append(err)
            if strict:
                raise ValueError(err)
            continue

        if target_file not in staged:
            originals[target_file] = target_file.read_text(encoding="utf-8")
            staged[target_file] = originals[target_file]
        content = staged[target_file]
        count = content.count(edit.search_block)

        if count == 1:
            new_content = content.replace(edit.search_block, edit.replace_block, 1)
            staged[target_file] = new_content
            applied.append(edit)
            continue

        # Exact match failed. If count == 0, try whitespace/indentation-normalized fallback
        if count == 0:
            content_lines = content.splitlines(keepends=True)
            search_lines = edit.search_block.splitlines(keepends=True)
            m_len = len(search_lines)
            fallback_matches = _find_normalized_line_matches(content_lines, search_lines)

            if len(fallback_matches) == 1:
                match_idx = fallback_matches[0]
                matched_text = "".join(content_lines[match_idx : match_idx + m_len])

                base_search_indent = len(search_lines[0]) - len(search_lines[0].lstrip())
                base_content_indent = len(content_lines[match_idx]) - len(content_lines[match_idx].lstrip())
                indent_diff = base_content_indent - base_search_indent

                adapted_lines: list[str] = []
                for line in edit.replace_block.splitlines(keepends=True):
                    if line.strip():
                        if base_content_indent > 0 and line.startswith(" " * base_content_indent):
                            adapted_lines.append(line)
                        elif indent_diff > 0:
                            adapted_lines.append((" " * indent_diff) + line)
                        elif indent_diff < 0:
                            drop = -indent_diff
                            adapted_lines.append(line[drop:] if line.startswith(" " * drop) else line.lstrip())
                        else:
                            adapted_lines.append(line)
                    else:
                        adapted_lines.append(line)

                adapted_text = "".join(adapted_lines)
                if matched_text.endswith("\n") and not adapted_text.endswith("\n"):
                    adapted_text += "\n"

                new_content = content.replace(matched_text, adapted_text, 1)
                staged[target_file] = new_content
                applied.append(edit)
                continue
            elif len(fallback_matches) > 1:
                err = f"Ambiguous search block ({len(fallback_matches)} normalized matches) in {edit.file_path}:\n{edit.search_block}"
                failed = True
                if errors is not None:
                    errors.append(err)
                if strict:
                    raise ValueError(err)
                continue

            err = f"Search block not found in {edit.file_path}:\n{edit.search_block}"
            failed = True
            if errors is not None:
                errors.append(err)
            if strict:
                raise ValueError(err)
            continue

        # count > 1
        err = f"Ambiguous search block ({count} matches) in {edit.file_path}:\n{edit.search_block}"
        failed = True
        if errors is not None:
            errors.append(err)
        if strict:
            raise ValueError(err)
        continue

    if atomic and failed:
        return []
    _commit_staged_files(staged, originals)
    return applied
