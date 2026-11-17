"""Constrained AI patcher using Gemini structured output and safe search/replace."""

from collections import defaultdict
import difflib
import json
import os
from pathlib import Path
import time
from typing import Any, Optional

from google import genai
from google.genai import types
import httpx

from patchpr.models import BreakingChange, CodeTarget, PatchBatch, PatchEdit

DEFAULT_MODEL = "gemini-3.8-flash"
FALLBACK_MODELS = ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite"]
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
FALLBACK_GROQ_MODELS = ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]
DEFAULT_GROQ_ENDPOINT = "https://api.groq.com/openai/v1/chat/completions"

_sticky_model: Optional[str] = None
_sticky_groq_model: Optional[str] = None


def reset_sticky_model() -> None:
    """Resets cached sticky fallback model between test runs or sessions."""
    global _sticky_model, _sticky_groq_model
    _sticky_model = None
    _sticky_groq_model = None


def _build_prompt_for_file(
    file_path: str,
    targets: list[CodeTarget],
    changes: list[BreakingChange],
    error_context: Optional[str] = None,
    client_diff: Optional[str] = None,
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
        "5. PRESERVE PUBLIC FUNCTION SIGNATURES: When an API renames fields, converts units (e.g. float dollars -> int cents), or adds new required metadata fields (e.g. idempotency_key):",
        "   - Patch the API client (e.g. client.py) AND adapt parameters inside the immediate caller (e.g. checkout.py -> calculate round(dollar_amount * 100) or str(uuid.uuid4())), preserving public function signatures so upstream callers and test files do not break unnecessarily.",
        "   - Always use round(amount * 100) when converting float currency to integer cents (avoiding float precision bugs like 19.99 * 100 = 1998).",
        "   - Keep client method and function names consistent between callers and implementation.",
        "6. TEST PRESERVATION: Never rewrite test assertions just to weaken a test. Only edit a test file if it directly mocks or calls the deprecated raw API schema itself.",
        "",
        "BREAKING CHANGES TO ADDRESS:",
    ]

    for change in changes:
        field_info = f" [field: {change.field_path}]" if change.field_path else ""
        vals = f" ({change.old_value} -> {change.new_value})" if change.old_value or change.new_value else ""
        prompt_lines.append(
            f"- {change.change_type.value}: {change.method} {change.path}{field_info}{vals} - {change.summary}"
        )

    if header:
        prompt_lines.extend(["", "FILE HEADER / IMPORTS:", header])

    if client_diff:
        prompt_lines.extend([
            "",
            "ALREADY-PATCHED CLIENT IMPLEMENTATION DIFF (for function/method signature reference):",
            client_diff,
        ])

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
            error_context,
            "Carefully analyze this failure and output corrected search/replace blocks that resolve the error.",
        ])

    return "\n".join(prompt_lines)


def _invoke_gemini(
    client: Any,
    model: str,
    prompt: str,
    allow_groq_fallback: bool = True,
) -> PatchBatch:
    """Calls Gemini or the injected client/callable and extracts PatchBatch with backoff retry."""
    global _sticky_model
    override = os.environ.get("PATCHPR_MODEL")
    initial_model = override or _sticky_model or model or DEFAULT_MODEL
    models_to_try = [initial_model] + [m for m in FALLBACK_MODELS if m != initial_model]

    response = None
    for model_idx, current_model in enumerate(models_to_try):
        model_succeeded = False
        for model_attempt in range(2):
            try:
                # 1. GenAI Client instance or mock object with .models.generate_content
                if hasattr(client, "models") and hasattr(client.models, "generate_content"):
                    kwargs: dict[str, Any] = {
                        "response_mime_type": "application/json",
                        "response_schema": PatchBatch,
                    }
                    thinking_env = os.environ.get("PATCHPR_THINKING")
                    if thinking_env is not None and thinking_env.lower() in ("0", "false", "no", "off"):
                        pass  # Explicitly disabled
                    elif thinking_env is not None and thinking_env.isdigit():
                        if int(thinking_env) > 0:
                            kwargs["thinking_config"] = types.ThinkingConfig(thinking_budget=int(thinking_env))
                    elif thinking_env is not None and thinking_env.upper() in ("HIGH", "LOW", "MEDIUM"):
                        kwargs["thinking_config"] = types.ThinkingConfig(thinking_level=thinking_env.upper())
                    elif thinking_env is not None and thinking_env:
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
                _sticky_model = current_model
                model_succeeded = True
                break
            except Exception as e:
                err_str = str(e)
                is_transient = any(
                    code in err_str
                    for code in ("503", "504", "429", "UNAVAILABLE", "RESOURCE_EXHAUSTED", "DEADLINE_EXCEEDED", "TIMEOUT")
                )
                if not is_transient:
                    raise

                # Retry current working model once after 2s on 503/504 transient error
                if model_attempt == 0 and any(code in err_str for code in ("503", "504", "UNAVAILABLE", "DEADLINE_EXCEEDED", "TIMEOUT")):
                    print(
                        f"   ⚠️  {current_model} transient error ({err_str[:60]}...), retrying once after 2s...",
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
                elif allow_groq_fallback and (os.environ.get("GROQ_API_KEY") or os.environ.get("OPENAI_API_KEY")):
                    print(
                        f"   ⚠️  All Gemini models exhausted on transient errors, falling back to Groq ({DEFAULT_GROQ_MODEL})...",
                        flush=True,
                    )
                    return _invoke_groq(prompt, allow_gemini_fallback=False)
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


def _invoke_groq(
    prompt: str,
    model: Optional[str] = None,
    allow_gemini_fallback: bool = True,
) -> PatchBatch:
    """Calls Groq/OpenAI-compatible chat completion endpoint with JSON mode via httpx."""
    global _sticky_groq_model
    _load_env_if_present()
    api_key = os.environ.get("GROQ_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise ValueError("GROQ_API_KEY (or OPENAI_API_KEY) environment variable is not set.")

    endpoint = os.environ.get("PATCHPR_BASE_URL") or os.environ.get("OPENAI_BASE_URL") or DEFAULT_GROQ_ENDPOINT
    if not endpoint.endswith("/chat/completions"):
        endpoint = endpoint.rstrip("/") + "/chat/completions"

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    env_model = os.environ.get("PATCHPR_MODEL")
    if env_model and env_model.startswith("gemini-"):
        env_model = None

    is_primary_groq_chain = (env_model is None)

    if env_model:
        models_to_try = [env_model]
    elif model and not model.startswith("gemini-") and model not in FALLBACK_GROQ_MODELS:
        models_to_try = [model]
        is_primary_groq_chain = False
    else:
        models_to_try = list(FALLBACK_GROQ_MODELS)
        preferred = model if (model and not model.startswith("gemini-")) else _sticky_groq_model
        if preferred and preferred in models_to_try:
            models_to_try.remove(preferred)
            models_to_try.insert(0, preferred)

    raw_text: Optional[str] = None
    for idx, groq_model in enumerate(models_to_try):
        body = {
            "model": groq_model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are an expert automated code migration assistant. "
                        "Respond with a valid JSON object containing an 'edits' array conforming to schema: "
                        '{"edits": [{"file_path": str, "search_block": str, "replace_block": str, "rationale": str}]}. '
                        "Do not include any explanation or Markdown outside the JSON."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.1,
        }

        print(f"   🤖 Calling Groq ({groq_model}) for patch generation...", flush=True)
        try:
            with httpx.Client(timeout=90.0, transport=httpx.HTTPTransport(local_address="0.0.0.0")) as http_client:
                resp = http_client.post(endpoint, headers=headers, json=body)
                if getattr(resp, "status_code", 200) != 200:
                    resp_text = getattr(resp, "text", "")
                    print(f"   ❌ Groq API error ({resp.status_code}): {resp_text}", flush=True)
                    resp.raise_for_status()
                    raise httpx.HTTPStatusError(
                        f"Unexpected status code {resp.status_code}: {resp_text}",
                        request=getattr(resp, "request", None),
                        response=resp,
                    )
                data = resp.json()
                raw_text = data["choices"][0]["message"]["content"]
                print(f"   ✨ Received response from Groq ({groq_model}).", flush=True)
                _sticky_groq_model = groq_model
                break
        except Exception as e:
            status_code = getattr(getattr(e, "response", None), "status_code", None)
            err_str = str(e)
            is_transient = (
                status_code in (503, 504, 429, 404)
                or any(code in err_str for code in ("503", "504", "429", "404", "UNAVAILABLE", "RESOURCE_EXHAUSTED", "NOT_FOUND"))
            )
            if is_transient and idx < len(models_to_try) - 1:
                next_model = models_to_try[idx + 1]
                print(
                    f"   ⚠️  Groq {groq_model} transient error ({status_code or err_str[:40]}), falling back to {next_model}...",
                    flush=True,
                )
                time.sleep(1.0)
                continue
            elif is_transient and allow_gemini_fallback and is_primary_groq_chain and os.environ.get("GEMINI_API_KEY"):
                print(
                    f"   ⚠️  All Groq models exhausted on transient errors, falling back to Gemini ({DEFAULT_MODEL})...",
                    flush=True,
                )
                gemini_key = os.environ["GEMINI_API_KEY"]
                gemini_client = genai.Client(
                    api_key=gemini_key,
                    http_options=types.HttpOptions(
                        timeout=90000,
                        httpx_client=httpx.Client(
                            timeout=90.0,
                            transport=httpx.HTTPTransport(local_address="0.0.0.0"),
                        ),
                    ),
                )
                return _invoke_gemini(gemini_client, DEFAULT_MODEL, prompt, allow_groq_fallback=False)
            raise

    if raw_text is None:
        raise ValueError("No response received from Groq.")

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


def _load_env_if_present() -> None:
    """Loads key-value pairs from local .env file into os.environ if present."""
    for path in (Path(".env"), Path(__file__).resolve().parent.parent / ".env"):
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    k, v = k.strip(), v.strip().strip("'\"")
                    if k not in os.environ:
                        os.environ[k] = v


def generate_patches(
    changes: list[BreakingChange],
    targets: list[CodeTarget],
    client: Any = None,
    error_context: Optional[str] = None,
) -> list[PatchEdit]:
    """Generates structured search/replace patches for affected code targets."""
    if not targets:
        return []

    _load_env_if_present()
    groq_key = os.environ.get("GROQ_API_KEY") or os.environ.get("OPENAI_API_KEY")
    gemini_key = os.environ.get("GEMINI_API_KEY")

    raw_provider = os.environ.get("PATCHPR_PROVIDER")
    if raw_provider:
        provider = raw_provider.lower().strip()
    else:
        provider = "groq" if bool(os.environ.get("GROQ_API_KEY")) else "gemini"

    use_groq = provider in ("groq", "openai_compatible")

    model_name = os.environ.get("PATCHPR_MODEL", DEFAULT_MODEL)

    if client is None and not use_groq:
        if not gemini_key:
            raise ValueError("GEMINI_API_KEY environment variable is not set.")
        client = genai.Client(
            api_key=gemini_key,
            http_options=types.HttpOptions(
                timeout=90000,
                httpx_client=httpx.Client(
                    timeout=90.0,
                    transport=httpx.HTTPTransport(local_address="0.0.0.0"),
                ),
            ),
        )

    targets_by_file: dict[str, list[CodeTarget]] = defaultdict(list)
    for target in targets:
        targets_by_file[target.file_path].append(target)

    # Order files: direct API clients (is_caller_reference=False) BEFORE callers/tests (is_caller_reference=True)
    sorted_files = sorted(
        targets_by_file.keys(),
        key=lambda fp: 1 if all(t.is_caller_reference for t in targets_by_file[fp]) else 0,
    )

    all_edits: list[PatchEdit] = []
    client_diffs: list[str] = []
    seen_edit_keys: set[tuple[str, str]] = set()

    for file_path in sorted_files:
        file_targets = targets_by_file[file_path]
        is_caller_file = all(t.is_caller_reference for t in file_targets)

        # Get relevant changes for this file's targets (or fallback to all changes)
        relevant = list(dict.fromkeys(c for t in file_targets for c in t.matched_changes))
        if not relevant:
            relevant = changes

        client_diff_context = "\n".join(client_diffs) if (is_caller_file and client_diffs) else None

        prompt = _build_prompt_for_file(
            file_path=file_path,
            targets=file_targets,
            changes=relevant,
            error_context=error_context,
            client_diff=client_diff_context,
        )

        active_model = (_sticky_groq_model if (use_groq and client is None) else _sticky_model) or model_name
        if client is not None:
            batch = _invoke_gemini(client, active_model, prompt)
        elif use_groq:
            batch = _invoke_groq(prompt, model=active_model)
        else:
            batch = _invoke_gemini(client, active_model, prompt)

        file_edits: list[PatchEdit] = []
        for edit in batch.edits:
            # Only keep edits for this file's dedicated call
            if edit.file_path and edit.file_path != file_path:
                continue
            edit = PatchEdit(
                file_path=file_path,
                search_block=edit.search_block,
                replace_block=edit.replace_block,
                rationale=edit.rationale,
            )
            key = (edit.file_path, edit.search_block)
            if key in seen_edit_keys:
                continue
            seen_edit_keys.add(key)
            file_edits.append(edit)
            all_edits.append(edit)

        # If this was a client file, compute its unified diff for downstream callers/tests
        if not is_caller_file:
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
                    client_diffs.append("".join(diff_lines))

    return all_edits


def apply_edits_safely(
    work_dir: Path,
    edits: list[PatchEdit],
    strict: bool = False,
    errors: Optional[list[str]] = None,
) -> list[PatchEdit]:
    """Applies search/replace blocks only if search_block matches uniquely in the file.

    Skips or raises on ambiguous (>1) or missing (0) search blocks.
    Falls back to a single indentation/whitespace-normalized match if exact match fails.
    Optionally records unapplied edit errors into the errors list.
    """
    applied: list[PatchEdit] = []
    work_path = Path(work_dir).resolve()

    for edit in edits:
        target_file = (work_path / edit.file_path).resolve()
        if not target_file.is_file():
            err = f"File not found: {edit.file_path}"
            if errors is not None:
                errors.append(err)
            if strict:
                raise FileNotFoundError(err)
            continue

        if not edit.search_block:
            err = f"Empty search block for {edit.file_path}"
            if errors is not None:
                errors.append(err)
            if strict:
                raise ValueError(err)
            continue

        content = target_file.read_text(encoding="utf-8")
        count = content.count(edit.search_block)

        if count == 1:
            new_content = content.replace(edit.search_block, edit.replace_block, 1)
            target_file.write_text(new_content, encoding="utf-8")
            applied.append(edit)
            continue

        # Exact match failed. If count == 0, try whitespace/indentation-normalized fallback
        if count == 0:
            content_lines = content.splitlines(keepends=True)
            search_lines = edit.search_block.splitlines(keepends=True)
            search_stripped = [s.strip() for s in search_lines]
            m_len = len(search_lines)

            fallback_matches: list[int] = []
            if m_len > 0 and len(content_lines) >= m_len:
                for idx in range(len(content_lines) - m_len + 1):
                    if [content_lines[idx + j].strip() for j in range(m_len)] == search_stripped:
                        fallback_matches.append(idx)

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
                target_file.write_text(new_content, encoding="utf-8")
                applied.append(edit)
                continue
            elif len(fallback_matches) > 1:
                err = f"Ambiguous search block ({len(fallback_matches)} normalized matches) in {edit.file_path}:\n{edit.search_block}"
                if errors is not None:
                    errors.append(err)
                if strict:
                    raise ValueError(err)
                continue

            err = f"Search block not found in {edit.file_path}:\n{edit.search_block}"
            if errors is not None:
                errors.append(err)
            if strict:
                raise ValueError(err)
            continue

        # count > 1
        err = f"Ambiguous search block ({count} matches) in {edit.file_path}:\n{edit.search_block}"
        if errors is not None:
            errors.append(err)
        if strict:
            raise ValueError(err)
        continue

    return applied
