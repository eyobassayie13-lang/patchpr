"""Tests for the Constrained AI Patcher, Verification Sandbox, and CLI."""

import os
from pathlib import Path
from unittest.mock import MagicMock
import pytest
import yaml

from patchpr.cli import main, run_pipeline
from patchpr.differ import diff_openapi_specs
from patchpr.locator import locate_affected_targets
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CheckResult,
    CodeTarget,
    MigrationOutcome,
    PatchBatch,
    PatchEdit,
    ProviderCredentials,
)
from patchpr.patcher import PatcherSession, apply_edits_safely, generate_patches, reset_sticky_model
from patchpr.verifier import detect_test_command, verify_in_sandbox


@pytest.fixture(autouse=True)
def clean_sticky_model():
    reset_sticky_model()
    yield
    reset_sticky_model()


def _stub_gemini_if_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provides a minimal google.genai stub only when optional patchpr[gemini] is absent."""
    try:
        from google import genai  # noqa: F401
        from google.genai import types  # noqa: F401
    except ImportError:
        class _FakeTypes:
            class ThinkingConfig:
                def __init__(self, thinking_level=None, thinking_budget=None):
                    self.thinking_level = thinking_level
                    self.thinking_budget = thinking_budget

            class GenerateContentConfig:
                def __init__(self, **kwargs):
                    self.thinking_config = kwargs.get("thinking_config")
                    for k, v in kwargs.items():
                        setattr(self, k, v)

            class HttpOptions:
                def __init__(self, **kwargs):
                    for k, v in kwargs.items():
                        setattr(self, k, v)

            class HttpRetryOptions:
                def __init__(self, **kwargs):
                    for k, v in kwargs.items():
                        setattr(self, k, v)

        class _FakeGenAI:
            Client = MagicMock()

        monkeypatch.setattr("patchpr.patcher._import_gemini", lambda: (_FakeGenAI, _FakeTypes))


def test_apply_edits_safely_unique_missing_and_ambiguous(tmp_path: Path):
    """Test safe edit application: unique matches pass, 0 or >1 matches are rejected."""
    sample_file = tmp_path / "sample.py"
    sample_file.write_text(
        "def hello():\n"
        "    print('hello')\n"
        "    dup = 1\n"
        "    dup = 1\n",
        encoding="utf-8",
    )

    # 1. Missing search block (0 occurrences)
    missing_edit = PatchEdit(
        file_path="sample.py",
        search_block="non_existent_code()",
        replace_block="replaced()",
    )
    # strict=False skips safely
    applied = apply_edits_safely(tmp_path, [missing_edit], strict=False)
    assert len(applied) == 0
    assert "non_existent_code" not in sample_file.read_text(encoding="utf-8")

    # strict=True raises ValueError
    with pytest.raises(ValueError, match="Search block not found"):
        apply_edits_safely(tmp_path, [missing_edit], strict=True)

    # 2. Ambiguous search block (>1 occurrences)
    ambiguous_edit = PatchEdit(
        file_path="sample.py",
        search_block="    dup = 1\n",
        replace_block="    dup = 2\n",
    )
    # strict=False skips safely
    applied = apply_edits_safely(tmp_path, [ambiguous_edit], strict=False)
    assert len(applied) == 0

    # strict=True raises ValueError
    with pytest.raises(ValueError, match="Ambiguous search block"):
        apply_edits_safely(tmp_path, [ambiguous_edit], strict=True)

    # 3. Unique match (exactly 1 occurrence)
    valid_edit = PatchEdit(
        file_path="sample.py",
        search_block="    print('hello')",
        replace_block="    print('world')",
        rationale="Update greeting",
    )
    applied = apply_edits_safely(tmp_path, [valid_edit], strict=True)
    assert len(applied) == 1
    assert "print('world')" in sample_file.read_text(encoding="utf-8")
    assert "print('hello')" not in sample_file.read_text(encoding="utf-8")


def test_generate_patches_mock_client(monkeypatch):
    """Test generate_patches invokes client with schema and prompt, returning PatchBatch."""
    _stub_gemini_if_missing(monkeypatch)
    monkeypatch.delenv("PATCHPR_THINKING", raising=False)
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)

    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.parsed = PatchBatch(
        edits=[
            PatchEdit(
                file_path="client.py",
                search_block="payer = voucher['payer']",
                replace_block="payer = voucher['payer_pubkey']",
                rationale="Rename payer field to payer_pubkey",
            )
        ]
    )
    mock_client.models.generate_content.return_value = mock_response

    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/api/v1/payments",
        field_path="payer",
        old_value="payer",
        new_value="payer_pubkey",
        summary="Field renamed",
    )
    target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="pay",
        start_line=1,
        end_line=5,
        imports_header="import requests\n",
        snippet="def pay(voucher):\n    payer = voucher['payer']\n",
        matched_changes=[change],
    )

    edits = generate_patches([change], [target], client=mock_client)
    assert len(edits) == 1
    assert edits[0].file_path == "client.py"
    assert edits[0].search_block == "payer = voucher['payer']"
    assert edits[0].replace_block == "payer = voucher['payer_pubkey']"

    # Verify Gemini was called with default GA model and thinking config LOW by default
    mock_client.models.generate_content.assert_called_once()
    call_kwargs = mock_client.models.generate_content.call_args.kwargs
    assert call_kwargs["model"] == "gemini-3.8-flash"
    assert call_kwargs["config"].thinking_config is not None
    assert str(call_kwargs["config"].thinking_config.thinking_level) in ("LOW", "ThinkingLevel.LOW")
    assert "contents" in call_kwargs
    assert "REQUEST_FIELD_RENAMED" in call_kwargs["contents"]
    assert "client.py" in call_kwargs["contents"]

    # When PATCHPR_THINKING is set to "off", verify thinking_config is disabled (None)
    mock_client.models.generate_content.reset_mock()
    monkeypatch.setenv("PATCHPR_THINKING", "off")
    generate_patches([change], [target], client=mock_client)
    mock_client.models.generate_content.assert_called_once()
    assert mock_client.models.generate_content.call_args.kwargs["config"].thinking_config is None

    # When PATCHPR_THINKING is set to "HIGH", verify thinking_config is attached
    mock_client.models.generate_content.reset_mock()
    monkeypatch.setenv("PATCHPR_THINKING", "HIGH")
    generate_patches([change], [target], client=mock_client)
    mock_client.models.generate_content.assert_called_once()
    call_kwargs_thinking = mock_client.models.generate_content.call_args.kwargs
    assert call_kwargs_thinking["config"].thinking_config is not None
    assert str(call_kwargs_thinking["config"].thinking_config.thinking_level) in ("HIGH", "ThinkingLevel.HIGH")


def test_invoke_gemini_fallback_on_transient_errors(monkeypatch):
    """Test _invoke_gemini falls back across Gemini 3.x models on 503/429 errors with 1.5s backoff."""
    from patchpr.patcher import _invoke_gemini, reset_sticky_model, DEFAULT_MODEL, FALLBACK_MODELS

    _stub_gemini_if_missing(monkeypatch)

    reset_sticky_model()
    assert DEFAULT_MODEL == "gemini-3.8-flash"
    assert FALLBACK_MODELS == ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite"]

    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.setenv("PATCHPR_PROVIDER", "gemini")
    sleep_calls = []
    monkeypatch.setattr("time.sleep", lambda s: sleep_calls.append(s))

    called_models = []
    mock_client = MagicMock()

    def mock_generate_content(model, contents, config):
        called_models.append(model)
        if model == "gemini-3.8-flash":
            raise RuntimeError("503 Service Unavailable")
        if model == "gemini-3.6-flash":
            raise RuntimeError("429 Resource Exhausted")
        res = MagicMock()
        res.parsed = PatchBatch(edits=[])
        return res

    mock_client.models.generate_content.side_effect = mock_generate_content

    batch = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt", creds=ProviderCredentials.from_env())
    assert batch.edits == []
    assert called_models == [
        "gemini-3.8-flash",
        "gemini-3.8-flash",
        "gemini-3.6-flash",
        "gemini-3.5-flash-lite",
    ]
    assert sleep_calls == [2.0, 1.5, 1.5]

    # Test PATCHPR_MODEL override keeps overridden model first
    sleep_calls.clear()
    called_models.clear()
    monkeypatch.setenv("PATCHPR_MODEL", "custom-model")

    def mock_generate_override(model, contents, config):
        called_models.append(model)
        if model == "custom-model":
            raise RuntimeError("503 Service Unavailable")
        res = MagicMock()
        res.parsed = PatchBatch(edits=[])
        return res

    mock_client.models.generate_content.side_effect = mock_generate_override
    batch2 = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt", creds=ProviderCredentials.from_env())
    assert batch2.edits == []
    assert called_models == ["custom-model", "custom-model", "gemini-3.8-flash"]
    assert sleep_calls == [2.0, 1.5]


def test_generate_patches_per_file_bottom_up_ordering_and_diff_injection(monkeypatch):
    """Test targets are ordered bottom-up (direct client before caller) with unified diff injected."""
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.delenv("PATCHPR_PROVIDER", raising=False)

    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/pay",
        field_path="payer",
        old_value="payer",
        new_value="payer_pubkey",
        summary="payer renamed",
    )

    caller_target = CodeTarget(
        file_path="tests/test_pay.py",
        language="python",
        start_line=10,
        end_line=15,
        imports_header="",
        snippet="pay({'payer': 'alice'})",
        matched_changes=[change],
        is_caller_reference=True,
    )

    client_target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="pay",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="def pay(data):\n    return data['payer']",
        matched_changes=[change],
        is_caller_reference=False,
    )

    calls = []

    def mock_generator(prompt: str) -> PatchBatch:
        calls.append(prompt)
        if "update 'client.py'" in prompt:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="client.py",
                        search_block="return data['payer']",
                        replace_block="return data['payer_pubkey']",
                        rationale="Update field key",
                    )
                ]
            )
        else:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="tests/test_pay.py",
                        search_block="pay({'payer': 'alice'})",
                        replace_block="pay({'payer_pubkey': 'alice'})",
                        rationale="Update test call",
                    )
                ]
            )

    # Pass in REVERSE order: caller first, then client
    edits = generate_patches([change], [caller_target, client_target], client=mock_generator)

    assert len(calls) == 2
    # 1. First call MUST be the direct client (client.py), NOT the caller
    assert "update 'client.py'" in calls[0]
    assert "ALREADY-PATCHED CLIENT IMPLEMENTATION DIFF" not in calls[0]

    # 2. Second call MUST be the caller (tests/test_pay.py), with client's unified diff injected!
    assert "update 'tests/test_pay.py'" in calls[1]
    assert "ALREADY-PATCHED CLIENT IMPLEMENTATION DIFF" in calls[1]
    assert "+return data['payer_pubkey']" in calls[1]

    assert len(edits) == 2
    assert edits[0].file_path == "client.py"
    assert edits[1].file_path == "tests/test_pay.py"


def test_generate_patches_groq_provider_direct(monkeypatch):
    """Test multi-provider support calling Groq endpoint with JSON mode via httpx."""
    monkeypatch.setenv("PATCHPR_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_123")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/v1/charge",
        field_path="token",
        old_value="token",
        new_value="payment_token",
        summary="token renamed",
    )
    target = CodeTarget(
        file_path="charge.py",
        language="python",
        start_line=1,
        end_line=3,
        imports_header="",
        snippet="token = payload['token']",
        matched_changes=[change],
    )

    posted_urls = []
    posted_headers = []
    posted_jsons = []

    class MockResponse:
        status_code = 200
        text = '{"choices": [{"message": {"content": "..."}}]}'

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": (
                                '{"edits": [{"file_path": "charge.py", '
                                '"search_block": "token = payload[\'token\']", '
                                '"replace_block": "token = payload[\'payment_token\']", '
                                '"rationale": "Renamed token"}]}'
                            )
                        }
                    }
                ]
            }

    import httpx

    def mock_post(self, url, headers=None, json=None, **kwargs):
        posted_urls.append(str(url))
        posted_headers.append(headers)
        posted_jsons.append(json)
        return MockResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post)

    edits = generate_patches([change], [target], client=None)
    assert len(edits) == 1
    assert edits[0].file_path == "charge.py"
    assert edits[0].replace_block == "token = payload['payment_token']"

    assert len(posted_urls) == 1
    assert "https://api.groq.com/openai/v1/chat/completions" in posted_urls[0]
    assert posted_headers[0]["Authorization"] == "Bearer gsk_test_123"
    assert posted_jsons[0]["model"] == "openai/gpt-oss-120b"
    assert posted_jsons[0]["response_format"] == {"type": "json_object"}


def test_groq_fallback_on_transient_errors_and_ipv4(monkeypatch, capsys):
    """Test Groq falls back to gpt-oss-20b on 404/503/429, logs error response.text, and forces IPv4."""
    from patchpr.patcher import _invoke_groq, DEFAULT_GROQ_MODEL, FALLBACK_GROQ_MODELS, reset_sticky_model
    import httpx

    reset_sticky_model()
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_fallback")
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.setattr("time.sleep", lambda s: None)

    assert DEFAULT_GROQ_MODEL == "openai/gpt-oss-120b"
    assert FALLBACK_GROQ_MODELS == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]

    transports_used = []
    models_called = []

    orig_init = httpx.Client.__init__

    def mock_client_init(self, *args, **kwargs):
        if "transport" in kwargs:
            transports_used.append(kwargs["transport"])
        orig_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "__init__", mock_client_init)

    class Mock404Response:
        status_code = 404
        text = '{"error": {"message": "The model openai/gpt-oss-120b does not exist"}}'
        request = MagicMock()

        def raise_for_status(self):
            req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
            resp = httpx.Response(404, request=req, text=self.text)
            raise httpx.HTTPStatusError("404 Not Found", request=req, response=resp)

    class MockSuccessResponse:
        status_code = 200
        text = '{"choices": [{"message": {"content": "..."}}]}'

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": (
                                '{"edits": [{"file_path": "api.py", '
                                '"search_block": "old()", '
                                '"replace_block": "new()", '
                                '"rationale": "Fallback patch"}]}'
                            )
                        }
                    }
                ]
            }

    def mock_post(self, url, headers=None, json=None, **kwargs):
        model = json.get("model")
        models_called.append(model)
        if model == "openai/gpt-oss-120b":
            return Mock404Response()
        return MockSuccessResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post)

    session = PatcherSession(ProviderCredentials.from_env())
    batch = _invoke_groq("test prompt", creds=session.creds, session=session)
    assert len(batch.edits) == 1
    assert batch.edits[0].rationale == "Fallback patch"
    assert models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]

    # Verify IPv4 forced on httpx transport
    assert len(transports_used) >= 1
    for tr in transports_used:
        assert getattr(tr._pool, "_local_address", None) == "0.0.0.0"

    # Verify response.text was logged before raising
    captured = capsys.readouterr().out
    assert "The model openai/gpt-oss-120b does not exist" in captured
    assert "Groq API error (404)" in captured
    assert "falling back to openai/gpt-oss-20b" in captured

    # Test sticky model caching: subsequent invocation uses sticky model (gpt-oss-20b) directly
    models_called.clear()
    batch2 = _invoke_groq("second prompt", creds=session.creds, session=session)
    assert len(batch2.edits) == 1
    assert models_called == ["openai/gpt-oss-20b"]

    # Test PATCHPR_MODEL override prevents fallback
    monkeypatch.setenv("PATCHPR_MODEL", "custom-groq-model")
    models_called.clear()

    def mock_post_override(self, url, headers=None, json=None, **kwargs):
        models_called.append(json.get("model"))
        return Mock404Response()

    monkeypatch.setattr(httpx.Client, "post", mock_post_override)
    with pytest.raises(httpx.HTTPStatusError):
        _invoke_groq("third prompt", creds=ProviderCredentials.from_env())
    # Only custom-groq-model was called, no fallback
    assert models_called == ["custom-groq-model"]


def test_default_provider_selection_logic(monkeypatch):
    """Test PATCHPR_PROVIDER defaults to groq if GROQ_API_KEY present, else gemini."""
    _stub_gemini_if_missing(monkeypatch)
    monkeypatch.delenv("PATCHPR_PROVIDER", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_live_key")
    monkeypatch.setenv("GEMINI_API_KEY", "gemini_key")

    target = CodeTarget(
        file_path="app.py",
        language="python",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="x = 1",
    )

    provider_called = []

    def mock_invoke_groq(prompt, model=None, **kwargs):
        provider_called.append("groq")
        return PatchBatch(edits=[])

    def mock_invoke_gemini(client, model, prompt, **kwargs):
        provider_called.append("gemini")
        return PatchBatch(edits=[])

    monkeypatch.setattr("patchpr.patcher._invoke_groq", mock_invoke_groq)
    monkeypatch.setattr("patchpr.patcher._invoke_gemini", mock_invoke_gemini)

    # 1. Unset provider with GROQ_API_KEY -> defaults to groq
    generate_patches([], [target], client=None)
    assert provider_called == ["groq"]

    # 2. Unset provider without GROQ_API_KEY -> defaults to gemini
    provider_called.clear()
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    generate_patches([], [target], client=None)
    assert provider_called == ["gemini"]

    # 3. Explicit PATCHPR_PROVIDER=gemini overrides present GROQ_API_KEY
    provider_called.clear()
    monkeypatch.setenv("GROQ_API_KEY", "gsk_live_key")
    monkeypatch.setenv("PATCHPR_PROVIDER", "gemini")
    generate_patches([], [target], client=None)
    assert provider_called == ["gemini"]


def test_groq_chain_fallback_to_gemini_on_transient_errors(monkeypatch):
    """Test primary Groq chain exhausting transient errors automatically falls back to Gemini when key present."""
    from patchpr.patcher import _invoke_groq
    import httpx

    _stub_gemini_if_missing(monkeypatch)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")
    monkeypatch.setenv("GEMINI_API_KEY", "gemini_test_key")
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.setattr("time.sleep", lambda s: None)

    class Mock503Response:
        status_code = 503
        text = '{"error": {"message": "Service unavailable"}}'
        request = MagicMock()

        def raise_for_status(self):
            req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
            resp = httpx.Response(503, request=req, text=self.text)
            raise httpx.HTTPStatusError("503 Service Unavailable", request=req, response=resp)

    groq_models_called = []

    def mock_post(self, url, headers=None, json=None, **kwargs):
        groq_models_called.append(json.get("model"))
        return Mock503Response()

    monkeypatch.setattr(httpx.Client, "post", mock_post)

    gemini_calls = []

    def mock_invoke_gemini(client, model, prompt, allow_groq_fallback=True, **kwargs):
        gemini_calls.append((model, prompt, allow_groq_fallback))
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="f.py",
                    search_block="a",
                    replace_block="b",
                    rationale="From Gemini fallback",
                )
            ]
        )

    monkeypatch.setattr("patchpr.patcher._invoke_gemini", mock_invoke_gemini)

    batch = _invoke_groq("test migration prompt", creds=ProviderCredentials.from_env())
    assert len(batch.edits) == 1
    assert batch.edits[0].rationale == "From Gemini fallback"
    # Both primary Groq models were tried
    assert groq_models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]
    # Fallback to Gemini occurred with allow_groq_fallback=False and fast gemini-3.5-flash-lite first
    assert len(gemini_calls) == 1
    assert gemini_calls[0][0] == "gemini-3.5-flash-lite"
    assert gemini_calls[0][2] is False


def test_invoke_gemini_fallback_to_groq_on_all_models_transient_failure(monkeypatch):
    """Test Gemini fallback sequence exhausting 503/504 errors falls back automatically to Groq."""
    from patchpr.patcher import _invoke_gemini, DEFAULT_MODEL

    _stub_gemini_if_missing(monkeypatch)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_fallback_key")
    monkeypatch.setenv("GEMINI_API_KEY", "AIza_primary_key")
    monkeypatch.setenv("PATCHPR_PROVIDER", "gemini")
    monkeypatch.setattr("time.sleep", lambda s: None)

    mock_client = MagicMock()
    # Simulate 504 DEADLINE_EXCEEDED on all Gemini models
    mock_client.models.generate_content.side_effect = RuntimeError("504 DEADLINE_EXCEEDED Gateway Timeout")

    groq_called = []

    def mock_invoke_groq(prompt, model=None, **kwargs):
        groq_called.append((prompt, model))
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="api.py",
                    search_block="old()",
                    replace_block="new()",
                    rationale="From Groq fallback",
                )
            ]
        )

    monkeypatch.setattr("patchpr.patcher._invoke_groq", mock_invoke_groq)

    batch = _invoke_gemini(mock_client, DEFAULT_MODEL, "test prompt", creds=ProviderCredentials.from_env())
    assert len(batch.edits) == 1
    assert batch.edits[0].rationale == "From Groq fallback"
    assert len(groq_called) == 1
    # Gemini should have tried all 3 fallback models with 1-shot retry before falling back to Groq
    assert mock_client.models.generate_content.call_count == 6


def test_gemini_low_latency_http_options_configuration(monkeypatch):
    """Test genai.Client is configured with 35s timeout, tenacity retries disabled (attempts=1), and 0.0.0.0 local address."""
    monkeypatch.setenv("GEMINI_API_KEY", "test_gemini_key")
    monkeypatch.setenv("PATCHPR_PROVIDER", "gemini")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    captured_kwargs = {}

    def mock_client_init(*args, **kwargs):
        captured_kwargs.update(kwargs)
        mock_c = MagicMock()
        mock_c.models.generate_content.return_value.parsed = PatchBatch(edits=[])
        return mock_c

    genai = pytest.importorskip("google.genai")
    monkeypatch.setattr(genai, "Client", mock_client_init)

    target = CodeTarget(
        file_path="sample.py",
        language="python",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="pass",
    )

    generate_patches([], [target], client=None)
    assert "http_options" in captured_kwargs
    http_opts = captured_kwargs["http_options"]
    assert http_opts.timeout == 35000
    assert http_opts.retry_options.attempts == 1
    assert http_opts.httpx_client.timeout.read == 35.0
    assert http_opts.httpx_client._transport._pool._local_address == "0.0.0.0"


def test_verify_in_sandbox_offline_pass_and_dry_run(tmp_path: Path):
    """Test verify_in_sandbox applies patch in temporary sandbox, passes pytest, and keeps repo untouched."""
    repo_dir = tmp_path / "mock_client_repo"
    repo_dir.mkdir()

    client_code = (
        "def process_voucher(voucher: dict) -> bool:\n"
        "    payer = voucher['payer']\n"
        "    amount = float(voucher['amount'])\n"
        "    return bool(payer and amount > 0)\n"
    )
    (repo_dir / "client.py").write_text(client_code, encoding="utf-8")

    tests_dir = repo_dir / "tests"
    tests_dir.mkdir()
    # Test written for the new schema: voucher has payer_pubkey and integer cents
    test_code = (
        "from client import process_voucher\n\n"
        "def test_process_voucher():\n"
        "    # New schema payload\n"
        "    voucher = {'payer_pubkey': '0xABC', 'amount': 500}\n"
        "    assert process_voucher(voucher) is True\n"
    )
    (tests_dir / "test_client.py").write_text(test_code, encoding="utf-8")

    # Initial state: running pytest on repo_dir directly would fail with KeyError: 'payer'
    edits = [
        PatchEdit(
            file_path="client.py",
            search_block=(
                "    payer = voucher['payer']\n"
                "    amount = float(voucher['amount'])"
            ),
            replace_block=(
                "    payer = voucher['payer_pubkey']\n"
                "    amount = int(voucher['amount'])"
            ),
            rationale="Update voucher field access to new OpenAPI schema",
        )
    ]

    # Run verification with apply_to_repo=False (dry run)
    result = verify_in_sandbox(
        repo_path=repo_dir,
        edits=edits,
        apply_to_repo=False,
    )

    assert result.verification_passed is True
    assert len(result.edits_applied) == 1
    assert "payer_pubkey" in result.unified_diff
    assert "--- a/client.py" in result.unified_diff
    assert "+++ b/client.py" in result.unified_diff

    # Ensure original repo is 100% UNTOUCHED (still has old code)
    assert (repo_dir / "client.py").read_text(encoding="utf-8") == client_code

    # Now verify with apply_to_repo=True
    result_applied = verify_in_sandbox(
        repo_path=repo_dir,
        edits=edits,
        apply_to_repo=True,
    )
    assert result_applied.verification_passed is True
    # Real repo is now patched
    updated_client = (repo_dir / "client.py").read_text(encoding="utf-8")
    assert "payer_pubkey" in updated_client


def test_verify_in_sandbox_retry_loop_self_correction(tmp_path: Path):
    """Test that if the first patch attempt fails tests, verifier feeds traceback back and succeeds on retry."""
    repo_dir = tmp_path / "mock_retry_repo"
    repo_dir.mkdir()

    client_code = (
        "def calculate_fee(tx: dict) -> int:\n"
        "    return int(tx['old_fee'])\n"
    )
    (repo_dir / "client.py").write_text(client_code, encoding="utf-8")

    tests_dir = repo_dir / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_fee.py").write_text(
        "from client import calculate_fee\n\n"
        "def test_calculate_fee():\n"
        "    assert calculate_fee({'base_fee': 42}) == 42\n",
        encoding="utf-8",
    )

    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/tx",
        field_path="old_fee",
        old_value="old_fee",
        new_value="base_fee",
        summary="old_fee renamed to base_fee",
    )

    target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="calculate_fee",
        start_line=1,
        end_line=3,
        imports_header="",
        snippet=client_code,
        matched_changes=[change],
    )

    call_count = 0

    def mock_patch_generator(prompt: str) -> PatchBatch:
        nonlocal call_count
        call_count += 1
        if "CRITICAL: A PREVIOUS PATCH ATTEMPT FAILED" not in prompt:
            # First attempt: introduce a bug (syntax or wrong field) that fails pytest
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="client.py",
                        search_block="return int(tx['old_fee'])",
                        replace_block="return int(tx['wrong_field'])",
                        rationale="Buggy first attempt",
                    )
                ]
            )
        else:
            # Second attempt (after receiving compiler/test failure context): fix the bug!
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="client.py",
                        search_block="return int(tx['old_fee'])",
                        replace_block="return int(tx['base_fee'])",
                        rationale="Corrected replacement using base_fee",
                    )
                ]
            )

    # Initial broken edit
    first_edits = [
        PatchEdit(
            file_path="client.py",
            search_block="return int(tx['old_fee'])",
            replace_block="return int(tx['wrong_field'])",
        )
    ]

    result = verify_in_sandbox(
        repo_path=repo_dir,
        edits=first_edits,
        client=mock_patch_generator,
        changes=[change],
        targets=[target],
        max_retries=1,
        apply_to_repo=True,
    )

    # Verification should succeed on the second attempt
    assert call_count >= 1
    assert result.verification_passed is True
    assert "base_fee" in result.unified_diff
    assert "base_fee" in (repo_dir / "client.py").read_text(encoding="utf-8")


def test_detect_test_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Test auto-detection of test commands for Python and TypeScript/Node."""
    import json

    # 1. Python repo with tests/
    py_repo = tmp_path / "py_repo"
    py_repo.mkdir()
    (py_repo / "tests").mkdir()
    assert "pytest" in detect_test_command(py_repo)

    # 2. Python repo with pyproject.toml
    py_proj = tmp_path / "py_proj"
    py_proj.mkdir()
    (py_proj / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    assert "pytest" in detect_test_command(py_proj)

    # 3. TypeScript repo without node_modules and without global tsc:
    # even when npx is on PATH, detect_test_command must NEVER emit bare `npx tsc`
    ts_repo = tmp_path / "ts_repo"
    ts_repo.mkdir()
    (ts_repo / "tsconfig.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        "patchpr.verifier.shutil.which",
        lambda name: "/usr/bin/npx" if name == "npx" else None,
    )
    assert detect_test_command(ts_repo) is None

    # Even if tests/ exists alongside tsconfig.json without tsc/npm test, never fall through to pytest
    (ts_repo / "tests").mkdir()
    assert detect_test_command(ts_repo) is None

    # With a real package.json test script and no tsc, runs npm test cleanly without npx tsc
    (ts_repo / "package.json").write_text(
        json.dumps({"name": "ts-app", "scripts": {"test": "node --experimental-strip-types --test"}}),
        encoding="utf-8",
    )
    assert detect_test_command(ts_repo) == "npm test"

    # With global tsc on PATH (no node_modules), chains global tsc with npm test
    monkeypatch.setattr(
        "patchpr.verifier.shutil.which",
        lambda name: "/usr/bin/tsc" if name == "tsc" else None,
    )
    assert detect_test_command(ts_repo) == "tsc --noEmit && npm test"

    (ts_repo / "package.json").unlink()
    assert detect_test_command(ts_repo) == "tsc --noEmit"


def test_cli_run_pipeline_end_to_end(tmp_path: Path):
    """Test the full CLI pipeline: diff -> locate -> patch -> verify sandbox -> apply."""
    repo_dir = tmp_path / "cli_repo"
    repo_dir.mkdir()

    client_code = (
        "import requests\n\n"
        "def sync_batch(payer: str, amount: float):\n"
        "    url = '/api/v1/settlement/batch-sync'\n"
        "    payload = {'payer': payer, 'amount': amount}\n"
        "    return payload\n"
    )
    (repo_dir / "client.py").write_text(client_code, encoding="utf-8")

    tests_dir = repo_dir / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_client.py").write_text(
        "from client import sync_batch\n\n"
        "def test_sync():\n"
        "    res = sync_batch('alice', 10.0)\n"
        "    assert 'payer_pubkey' in res\n"
        "    assert isinstance(res['amount'], int)\n",
        encoding="utf-8",
    )

    old_spec_yaml = yaml.dump({
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": {
            "/api/v1/settlement/batch-sync": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "payer": {"type": "string"},
                                        "amount": {"type": "number"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    })

    new_spec_yaml = yaml.dump({
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.1.0"},
        "paths": {
            "/api/v1/settlement/batch-sync": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "payer_pubkey": {"type": "string"},
                                        "amount": {"type": "integer"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    })

    def mock_patcher(prompt: str) -> PatchBatch:
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="client.py",
                    search_block="    payload = {'payer': payer, 'amount': amount}",
                    replace_block="    payload = {'payer_pubkey': payer, 'amount': int(amount)}",
                    rationale="Update payload keys to new spec",
                )
            ]
        )

    # Run with apply=True
    result = run_pipeline(
        old_spec_source=old_spec_yaml,
        new_spec_source=new_spec_yaml,
        repo_path=repo_dir,
        apply=True,
        client=mock_patcher,
    )

    # Phase 4 (strict differ): 'payer' -> 'payer_pubkey' is an inferred rename, so even though the
    # sandbox checks pass, the run needs human review and nothing is written to the repo.
    assert result.verification_passed is False
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert any(c.requires_review and c.change_type.value == "REQUEST_FIELD_RENAMED" for c in result.changes)
    assert len(result.checks) == 1
    assert result.checks[0].status == "passed"
    assert result.checks[0].command is not None
    assert result.checks[0].duration_seconds is not None and result.checks[0].duration_seconds >= 0.0
    assert result.checks[0].output_summary is not None
    assert len(result.changes) >= 1
    assert result.targets_found >= 1
    assert len(result.edits_applied) == 1
    assert result.old_spec_sha256 is not None and len(result.old_spec_sha256) == 64
    assert result.new_spec_sha256 is not None and len(result.new_spec_sha256) == 64
    assert result.old_spec_sha256 != result.new_spec_sha256
    assert (repo_dir / "client.py").read_text(encoding="utf-8") == client_code


def test_cli_main_argument_parsing(tmp_path: Path):
    """Test CLI main() handles missing arguments and help flags gracefully."""
    # Missing required arguments returns code 2
    exit_code = main([])
    assert exit_code == 2

    empty_spec = yaml.dump({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {}})
    repo = tmp_path / "empty_repo"
    repo.mkdir()

    # Identical specs -> no breaking changes -> code 0
    code = main(["run", "--old", empty_spec, "--new", empty_spec, "--repo", str(repo)])
    assert code == 0


def test_cli_no_targets_found(tmp_path: Path):
    """Test CLI pipeline when breaking change occurs but repo contains no matching call sites."""
    repo = tmp_path / "unrelated_repo"
    repo.mkdir()
    (repo / "util.py").write_text("def math_add(a, b): return a + b\n", encoding="utf-8")

    old_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "API", "version": "1.0"},
        "paths": {"/api/v1/deleted": {"delete": {"responses": {"200": {"description": "OK"}}}}},
    })
    new_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "API", "version": "1.1"},
        "paths": {},
    })

    result = run_pipeline(old_spec_source=old_spec, new_spec_source=new_spec, repo_path=repo)
    assert result.outcome == MigrationOutcome.NO_IMPACT
    assert result.verification_passed is False
    assert len(result.changes) == 1
    assert result.targets_found == 0
    assert result.old_spec_sha256 is not None and len(result.old_spec_sha256) == 64
    assert result.new_spec_sha256 is not None and len(result.new_spec_sha256) == 64

    # Breaking changes with zero targets also exits 0 via CLI
    # Phase 3: NO_IMPACT (API changed, no affected code located) exits 4, not 0, so CI notices.
    assert main(["run", "--old", old_spec, "--new", new_spec, "--repo", str(repo)]) == 4


def test_no_harness_detected_marks_needs_review_and_skips_apply(tmp_path: Path):
    """Strict verification rule: missing test/typecheck harness marks NEEDS_REVIEW with skipped check and never applies."""
    repo = tmp_path / "no_tests_repo"
    repo.mkdir()
    orig_code = "import requests\n\ndef fetch():\n    return requests.get('/api/v1/old')\n"
    (repo / "client.py").write_text(orig_code, encoding="utf-8")

    old_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "API", "version": "1.0"},
        # Phase 4: matching operationId keeps this move deterministic so the test still reaches
        # harness detection (an inferred move would stop earlier with needs_review).
        "paths": {"/api/v1/old": {"get": {"operationId": "fetchItems", "responses": {"200": {"description": "OK"}}}}},
    })
    new_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "API", "version": "1.1"},
        "paths": {"/api/v2/new": {"get": {"operationId": "fetchItems", "responses": {"200": {"description": "OK"}}}}},
    })

    def mock_patcher(prompt: str) -> PatchBatch:
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="client.py",
                    search_block="    return requests.get('/api/v1/old')",
                    replace_block="    return requests.get('/api/v2/new')",
                )
            ]
        )

    assert detect_test_command(repo) is None

    res = run_pipeline(
        old_spec_source=old_spec,
        new_spec_source=new_spec,
        repo_path=repo,
        apply=True,
        client=mock_patcher,
    )
    assert res.outcome == MigrationOutcome.NEEDS_REVIEW
    assert res.verification_passed is False
    assert len(res.checks) == 1
    assert res.checks[0].status == "skipped"
    assert res.checks[0].command is None
    assert "no test or typecheck harness" in (res.checks[0].output_summary or "").lower()
    # Strict gate: unverified repo must remain untouched even with apply=True
    assert (repo / "client.py").read_text(encoding="utf-8") == orig_code

    # Phase 3: CLI exits 3 on NEEDS_REVIEW (1 is reserved for failures)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("patchpr.pipeline.generate_patches", lambda *a, **kw: mock_patcher("").edits)
        code = main(["run", "--old", old_spec, "--new", new_spec, "--repo", str(repo)])
        assert code == 3


def test_verify_in_sandbox_records_check_results_and_apply_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify CheckResult details for failure and APPLY_FAILED when real repo apply fails."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "client.py").write_text("VALUE = 'old'\n", encoding="utf-8")
    (repo / "test_client.py").write_text(
        "from client import VALUE\ndef test_val(): assert VALUE == 'new'\n",
        encoding="utf-8",
    )

    # 1. Failing check records failed CheckResult + VERIFICATION_FAILED
    bad_edit = PatchEdit(file_path="client.py", search_block="VALUE = 'old'", replace_block="VALUE = 'wrong'")
    fail_res = verify_in_sandbox(repo_path=repo, edits=[bad_edit], max_retries=0)
    assert fail_res.verification_passed is False
    assert fail_res.outcome == MigrationOutcome.VERIFICATION_FAILED
    assert len(fail_res.checks) == 1
    assert fail_res.checks[0].status == "failed"
    assert fail_res.checks[0].duration_seconds is not None and fail_res.checks[0].duration_seconds >= 0.0
    assert fail_res.checks[0].command is not None

    # 2. Passing sandbox check followed by real-repo apply failure -> APPLY_FAILED
    good_edit = PatchEdit(file_path="client.py", search_block="VALUE = 'old'", replace_block="VALUE = 'new'")
    import patchpr.verifier as verifier_mod
    real_apply = verifier_mod.apply_edits_safely

    def fail_on_real_repo(work_dir: Path, edits, strict: bool = False, errors=None):
        if Path(work_dir).resolve() == repo.resolve():
            if errors is not None:
                errors.append("Simulated read-only target failure")
            return []
        return real_apply(work_dir, edits, strict=strict, errors=errors)

    monkeypatch.setattr(verifier_mod, "apply_edits_safely", fail_on_real_repo)
    apply_fail_res = verify_in_sandbox(repo_path=repo, edits=[good_edit], apply_to_repo=True, max_retries=0)
    assert apply_fail_res.outcome == MigrationOutcome.APPLY_FAILED
    assert apply_fail_res.checks[0].status == "passed"
    assert "Apply to repository failed" in apply_fail_res.verification_output


def test_generate_patches_empty_and_missing_api_key(monkeypatch):
    """Test generate_patches handles empty targets and missing GEMINI_API_KEY cleanly."""
    # Empty targets returns empty list immediately
    assert generate_patches([], []) == []

    # Missing API key raises ValueError when client is None
    monkeypatch.setenv("PATCHPR_PROVIDER", "gemini")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    target = CodeTarget(
        file_path="f.py",
        language="python",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="x = 1",
    )
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        generate_patches([], [target], client=None)


def test_verify_in_sandbox_subprocess_timeout(tmp_path: Path, monkeypatch):
    """Test verify_in_sandbox handles subprocess.TimeoutExpired cleanly into a failed MigrationResult."""
    repo = tmp_path / "timeout_repo"
    repo.mkdir()
    (repo / "test_dummy.py").write_text("def test_one(): pass\n", encoding="utf-8")

    import io
    import subprocess

    class TimeoutPopen:
        def __init__(self, *args, **kwargs):
            self.pid = 999999
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd="pytest", timeout=60)

        def terminate(self):
            pass

        def kill(self):
            pass

    monkeypatch.setattr("subprocess.Popen", TimeoutPopen)

    result = verify_in_sandbox(
        repo_path=repo,
        edits=[],
        test_cmd="pytest",
        max_retries=0,
    )
    assert result.verification_passed is False
    assert result.outcome == MigrationOutcome.VERIFICATION_FAILED
    assert len(result.checks) == 1
    assert result.checks[0].status == "timed_out"
    assert "timed out after 60s" in result.verification_output


def test_apply_edits_safely_whitespace_tolerance(tmp_path: Path):
    """Test indentation and whitespace normalized fallback matching when exact search fails."""
    sample = tmp_path / "app.py"
    sample.write_text(
        "class Service:\n"
        "    def execute(self):\n"
        "        token = self.auth.get_token()\n"
        "        return token\n",
        encoding="utf-8",
    )

    # Edit without 8-space indentation
    loose_edit = PatchEdit(
        file_path="app.py",
        search_block="token = self.auth.get_token()",
        replace_block="token = self.auth.get_bearer_token()",
    )

    applied = apply_edits_safely(tmp_path, [loose_edit], strict=True)
    assert len(applied) == 1
    content = sample.read_text(encoding="utf-8")
    assert "        token = self.auth.get_bearer_token()\n" in content


def test_apply_edits_safely_error_reporting(tmp_path: Path):
    """Test apply_edits_safely populates errors list for missing and ambiguous edits."""
    sample = tmp_path / "app.py"
    sample.write_text("x = 1\nx = 1\n", encoding="utf-8")

    missing = PatchEdit(file_path="app.py", search_block="y = 2", replace_block="y = 3")
    ambiguous = PatchEdit(file_path="app.py", search_block="x = 1", replace_block="x = 2")

    errs: list[str] = []
    applied = apply_edits_safely(tmp_path, [missing, ambiguous], strict=False, errors=errs)
    assert len(applied) == 0
    assert len(errs) == 2
    assert "Search block not found" in errs[0]
    assert "Ambiguous search block" in errs[1]


def test_sticky_fallback_model_caching(monkeypatch):
    """Test once a fallback model succeeds, it is cached sticky for subsequent files."""
    from patchpr.patcher import _invoke_gemini, reset_sticky_model, DEFAULT_MODEL

    _stub_gemini_if_missing(monkeypatch)
    reset_sticky_model()
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.setattr("time.sleep", lambda s: None)

    called_models = []
    mock_client = MagicMock()

    def mock_generate_content(model, contents, config):
        called_models.append(model)
        # Fail 3.8-flash, succeed on 3.6-flash
        if model == "gemini-3.8-flash":
            raise RuntimeError("503 Service Unavailable")
        res = MagicMock()
        res.parsed = PatchBatch(edits=[])
        return res

    mock_client.models.generate_content.side_effect = mock_generate_content

    # Call 1: triggers retry on 3.8-flash, then fallback to 3.6-flash
    session = PatcherSession(ProviderCredentials(gemini_key="test-key", provider="gemini"))
    batch1 = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt 1", creds=session.creds, session=session)
    assert batch1.edits == []
    assert called_models == ["gemini-3.8-flash", "gemini-3.8-flash", "gemini-3.6-flash"]

    # Call 2: should directly start with sticky model (3.6-flash) on attempt 0!
    called_models.clear()
    batch2 = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt 2", creds=session.creds, session=session)
    assert batch2.edits == []
    assert called_models == ["gemini-3.6-flash"]

    reset_sticky_model()


def test_verify_in_sandbox_unapplied_edit_retry_flow(tmp_path: Path):
    """Test unapplied edit errors are passed to the retry loop so LLM can correct search blocks."""
    repo_dir = tmp_path / "unapplied_repo"
    repo_dir.mkdir()
    (repo_dir / "service.py").write_text("def run():\n    return 10\n", encoding="utf-8")
    tests_dir = repo_dir / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_service.py").write_text(
        "from service import run\ndef test_run(): assert run() == 20\n",
        encoding="utf-8",
    )

    change = BreakingChange(
        change_type=ChangeType.RESPONSE_FIELD_REMOVED,
        method="GET",
        path="/run",
        summary="run updated",
    )
    target = CodeTarget(
        file_path="service.py",
        language="python",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="def run():\n    return 10\n",
    )

    received_contexts = []

    def mock_patcher(prompt: str) -> PatchBatch:
        received_contexts.append(prompt)
        if "Unapplied Edit Errors" in prompt:
            # Correct search block on retry!
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="service.py",
                        search_block="    return 10",
                        replace_block="    return 20",
                        rationale="Fixed search block",
                    )
                ]
            )
        # First attempt returns a non-existent search block
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="service.py",
                    search_block="totally_non_existent_code_block()",
                    replace_block="return 20",
                )
            ]
        )

    # Initial edit with bad search block
    first_edits = [
        PatchEdit(
            file_path="service.py",
            search_block="totally_non_existent_code_block()",
            replace_block="return 20",
        )
    ]

    result = verify_in_sandbox(
        repo_path=repo_dir,
        edits=first_edits,
        client=mock_patcher,
        changes=[change],
        targets=[target],
        max_retries=1,
        apply_to_repo=True,
    )

    assert result.verification_passed is True
    assert len(received_contexts) >= 1
    assert "Unapplied Edit Errors" in received_contexts[-1]
    assert "return 20" in (repo_dir / "service.py").read_text(encoding="utf-8")


def test_filter_changes_relevance():
    """Verify filter_changes filters out unrelated breaking changes from giant OpenAPI specs."""
    from patchpr.patcher import filter_changes

    target_change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/v1/charge",
        field_path="token",
        old_value="token",
        new_value="payment_token",
        summary="token renamed",
    )
    unrelated_change_1 = BreakingChange(
        change_type=ChangeType.ENDPOINT_REMOVED,
        method="GET",
        path="/v1/legacy_reports",
        summary="legacy reports removed",
    )
    unrelated_change_2 = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_REMOVED,
        method="DELETE",
        path="/v1/users/{id}",
        field_path="cascade",
        summary="cascade removed",
    )

    all_changes = [target_change, unrelated_change_1, unrelated_change_2]

    target = CodeTarget(
        file_path="charge.py",
        language="python",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="pay(token)",
        matched_changes=[target_change],
    )

    # 1. Target with matched_changes only receives relevant changes
    relevant = filter_changes(all_changes, [target])
    assert relevant == [target_change]

    # 2. Target without matched_changes safely falls back to all changes
    empty_target = CodeTarget(
        file_path="unknown.py",
        language="python",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="pass",
        matched_changes=[],
    )
    assert filter_changes(all_changes, [empty_target]) == all_changes

    # 3. generate_patches prompt only contains relevant changes
    received_prompts = []

    def mock_generator(prompt: str) -> PatchBatch:
        received_prompts.append(prompt)
        return PatchBatch(edits=[])

    generate_patches(all_changes, [target], client=mock_generator)
    assert len(received_prompts) == 1
    assert "token renamed" in received_prompts[0]
    assert "legacy reports removed" not in received_prompts[0]
    assert "cascade removed" not in received_prompts[0]


def test_typescript_sandbox_symlink_and_command_detection(tmp_path: Path):
    """Verify _copy_repo_to_sandbox symlinks node_modules and detect_test_command prefers local tsc chained with npm test."""
    import json
    from patchpr.verifier import _copy_repo_to_sandbox, detect_test_command

    repo = tmp_path / "ts_project"
    repo.mkdir()

    # Create dummy node_modules with local tsc binary
    bin_dir = repo / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True)
    tsc_bin = bin_dir / "tsc"
    tsc_bin.write_text("#!/usr/bin/env node\nconsole.log('tsc');\n", encoding="utf-8")
    tsc_bin.chmod(0o755)

    (repo / "tsconfig.json").write_text('{"compilerOptions": {"strict": true}}\n', encoding="utf-8")
    (repo / "package.json").write_text(
        json.dumps({
            "name": "test-ts",
            "scripts": {"test": "node --test tests/client.test.mjs"}
        }),
        encoding="utf-8",
    )

    sandbox = tmp_path / "sandbox_dest"
    _copy_repo_to_sandbox(repo, sandbox)

    # Ensure node_modules was symlinked, not deep-copied
    assert (sandbox / "node_modules").is_symlink()
    assert (sandbox / "node_modules").resolve() == (repo / "node_modules").resolve()
    assert (sandbox / "node_modules" / ".bin" / "tsc").exists()

    # Detect test command should chain local tsc with npm test
    cmd = detect_test_command(sandbox)
    assert cmd == "./node_modules/.bin/tsc --noEmit && npm test"

    # Placeholder test script should only return local tsc
    (sandbox / "package.json").write_text(
        json.dumps({
            "name": "test-ts",
            "scripts": {"test": 'echo "Error: no test specified" && exit 1'}
        }),
        encoding="utf-8",
    )
    cmd_placeholder = detect_test_command(sandbox)
    assert cmd_placeholder == "./node_modules/.bin/tsc --noEmit"


def test_typescript_without_tsc_never_emits_npx_and_handles_npm_test_or_needs_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Ensure TS repos without node_modules or global tsc never invoke bare `npx tsc`."""
    import json

    monkeypatch.setattr(
        "patchpr.verifier.shutil.which",
        lambda name: "/usr/bin/npx" if name == "npx" else None,
    )

    # 1. tsconfig.json + placeholder package.json, no node_modules, no global tsc -> skipped + NEEDS_REVIEW
    ts_only = tmp_path / "ts_only"
    ts_only.mkdir()
    (ts_only / "tsconfig.json").write_text("{}", encoding="utf-8")
    (ts_only / "package.json").write_text(
        json.dumps({"name": "ts-only", "scripts": {"test": 'echo "Error: no test specified" && exit 1'}}),
        encoding="utf-8",
    )
    assert detect_test_command(ts_only) is None

    res_skip = verify_in_sandbox(repo_path=ts_only, edits=[], max_retries=0, sandbox_mode="local")
    assert res_skip.outcome == MigrationOutcome.NEEDS_REVIEW
    assert res_skip.verification_passed is False
    assert len(res_skip.checks) == 1
    assert res_skip.checks[0].status == "skipped"
    assert res_skip.checks[0].command is None
    assert "npx tsc" not in res_skip.verification_output
    summary_lower = (res_skip.checks[0].output_summary or "").lower()
    assert "typescript" in summary_lower and "tsc" in summary_lower and "not installed" in summary_lower

    # 2. tsconfig.json + real test script, no node_modules, no global tsc -> runs `npm test` cleanly
    ts_with_test = tmp_path / "ts_with_test"
    ts_with_test.mkdir()
    (ts_with_test / "tsconfig.json").write_text("{}", encoding="utf-8")
    (ts_with_test / "package.json").write_text(
        json.dumps({"name": "ts-with-test", "scripts": {"test": 'node -e "process.exit(0)"'}}),
        encoding="utf-8",
    )
    assert detect_test_command(ts_with_test) == "npm test"

    res_npm = verify_in_sandbox(repo_path=ts_with_test, edits=[], max_retries=0, sandbox_mode="local")
    assert res_npm.outcome == MigrationOutcome.VERIFIED
    assert res_npm.verification_passed is True
    assert len(res_npm.checks) == 1
    assert res_npm.checks[0].status == "passed"
    assert res_npm.checks[0].command == "npm test"
    assert "npx tsc" not in res_npm.verification_output

    # 3. Monorepo: passing backend/ + unverified frontend/ (missing tsc & no test script) -> NEEDS_REVIEW
    mono = tmp_path / "mono_missing_tsc"
    mono.mkdir()
    backend = mono / "backend"
    backend.mkdir()
    (backend / "pyproject.toml").write_text("[project]\nname='b'\n", encoding="utf-8")
    (backend / "test_ok.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
    frontend = mono / "frontend"
    frontend.mkdir()
    (frontend / "tsconfig.json").write_text("{}", encoding="utf-8")

    res_mono = verify_in_sandbox(repo_path=mono, edits=[], max_retries=0, sandbox_mode="local")
    assert res_mono.outcome == MigrationOutcome.NEEDS_REVIEW
    assert res_mono.verification_passed is False
    checks_by_name = {c.name: c for c in res_mono.checks}
    assert checks_by_name["backend"].status == "passed"
    assert checks_by_name["frontend"].status == "skipped"
    assert checks_by_name["frontend"].command is None
    assert "tsc" in (checks_by_name["frontend"].output_summary or "").lower()


def test_dependency_ordering_three_tiers_and_unified_diff_injection(monkeypatch):
    """Test bottom-up 3-tier ordering: types/models -> direct clients -> callers/tests, with progressive diff injection."""
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.delenv("PATCHPR_PROVIDER", raising=False)

    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/v1/items",
        field_path="item_id",
        old_value="id",
        new_value="item_id",
        summary="id renamed to item_id",
    )

    caller_target = CodeTarget(
        file_path="tests/test_service.py",
        language="python",
        symbol_name="test_get_item",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="def test_get_item():\n    get_item(id='123')\n",
        matched_changes=[change],
        is_caller_reference=True,
    )

    client_target = CodeTarget(
        file_path="src/client.py",
        language="python",
        symbol_name="get_item",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="def get_item(id: str):\n    return http.get(f'/v1/items/{id}')\n",
        matched_changes=[change],
        is_caller_reference=False,
        is_type_definition=False,
    )

    type_target = CodeTarget(
        file_path="src/models.py",
        language="python",
        symbol_name="ItemRequest",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="class ItemRequest:\n    id: str\n",
        matched_changes=[change],
        is_caller_reference=False,
        is_type_definition=True,
    )

    calls = []

    def mock_generator(prompt: str) -> PatchBatch:
        calls.append(prompt)
        if "update 'src/models.py'" in prompt:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="src/models.py",
                        search_block="id: str",
                        replace_block="item_id: str",
                        rationale="Update model property",
                    )
                ]
            )
        elif "update 'src/client.py'" in prompt:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="src/client.py",
                        search_block="def get_item(id: str):",
                        replace_block="def get_item(item_id: str):",
                        rationale="Update client parameter",
                    )
                ]
            )
        else:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="tests/test_service.py",
                        search_block="get_item(id='123')",
                        replace_block="get_item(item_id='123')",
                        rationale="Update test argument",
                    )
                ]
            )

    # Pass in scrambled/reverse order: caller first, then client, then types
    edits = generate_patches([change], [caller_target, client_target, type_target], client=mock_generator)

    assert len(calls) == 3
    # 1. Tier 1: src/models.py
    assert "update 'src/models.py'" in calls[0]
    assert "ALREADY-PATCHED CLIENT IMPLEMENTATION DIFF" not in calls[0]

    # 2. Tier 2: src/client.py (receives diff of src/models.py)
    assert "update 'src/client.py'" in calls[1]
    assert "ALREADY-PATCHED CLIENT IMPLEMENTATION DIFF" in calls[1]
    assert "+item_id: str" in calls[1]

    # 3. Tier 3: tests/test_service.py (receives diffs of BOTH models.py and client.py, plus upstream post-patch snippets)
    assert "update 'tests/test_service.py'" in calls[2]
    assert "ALREADY-PATCHED CLIENT IMPLEMENTATION DIFF" in calls[2]
    assert "+item_id: str" in calls[2]
    assert "+def get_item(item_id: str):" in calls[2]
    assert "UPSTREAM FUNCTIONS UPDATED IN PREVIOUS TIERS (POST-PATCH CURRENT CODE):" in calls[2]
    assert "--- Upstream Function: src/client.py (symbol: get_item) ---" in calls[2]
    assert "def get_item(item_id: str):" in calls[2]

    assert len(edits) == 3
    assert edits[0].file_path == "src/models.py"
    assert edits[1].file_path == "src/client.py"
    assert edits[2].file_path == "tests/test_service.py"


def test_upstream_target_snippets_passed_to_callers_and_tests():
    """Verify that when intermediate service methods normalize/cast a response type,
    downstream caller and test prompts receive the post-patch upstream function snippet."""
    from patchpr.patcher import generate_patches

    change = BreakingChange(
        change_type=ChangeType.RESPONSE_FIELD_TYPE_CHANGED,
        method="GET",
        path="/v1/invoices/{invoice}",
        field_path="total",
        old_value="integer",
        new_value="string",
        summary="total changed from integer to string",
    )

    client_target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="get_invoice",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="def get_invoice(id: str) -> dict:\n    return {'total': '4200'}\n",
        matched_changes=[change],
        is_caller_reference=False,
    )

    service_target = CodeTarget(
        file_path="billing_service.py",
        language="python",
        symbol_name="fetch_invoice_amount",
        start_line=10,
        end_line=15,
        imports_header="",
        snippet="def fetch_invoice_amount(id: str) -> int:\n    inv = client.get_invoice(id)\n    return inv['total']\n",
        matched_changes=[change],
        is_caller_reference=True,
    )

    test_target = CodeTarget(
        file_path="test_billing.py",
        language="python",
        symbol_name="test_fetch_amount",
        start_line=20,
        end_line=25,
        imports_header="",
        snippet="def test_fetch_amount():\n    assert service.fetch_invoice_amount('inv_1') == 4200\n",
        matched_changes=[change],
        is_caller_reference=True,
    )

    captured_prompts: dict[str, str] = {}

    def mock_patcher(prompt: str) -> PatchBatch:
        for fname in ("client.py", "billing_service.py", "test_billing.py"):
            if f"'{fname}'" in prompt:
                captured_prompts[fname] = prompt

        if "'billing_service.py'" in prompt:
            # Service adapts string to int
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="billing_service.py",
                        search_block="    return inv['total']",
                        replace_block="    return int(inv['total'])",
                        rationale="Normalize string total to integer",
                    )
                ]
            )
        return PatchBatch(edits=[])

    generate_patches([change], [test_target, service_target, client_target], client=mock_patcher)

    # test_billing.py must receive the post-patch implementation of fetch_invoice_amount
    assert "test_billing.py" in captured_prompts
    test_prompt = captured_prompts["test_billing.py"]
    assert "UPSTREAM FUNCTIONS UPDATED IN PREVIOUS TIERS (POST-PATCH CURRENT CODE):" in test_prompt
    assert "--- Upstream Function: billing_service.py (symbol: fetch_invoice_amount) ---" in test_prompt
    assert "return int(inv['total'])" in test_prompt
    assert "When upstream service functions adapt or cast response types" in test_prompt


def test_verify_in_sandbox_retry_clean_state_non_stacking(tmp_path: Path):
    """Test retry accumulation does not stack Attempt 1 + Attempt 2 edits and attaches compiler-guided file context."""
    repo_dir = tmp_path / "mock_stacking_repo"
    repo_dir.mkdir()

    (repo_dir / "client.py").write_text(
        "def compute(a: int, b: int) -> int:\n"
        "    return a + b\n",
        encoding="utf-8",
    )
    tests_dir = repo_dir / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_calc.py").write_text(
        "from client import compute\n\n"
        "def test_compute():\n"
        "    assert compute(2, 3) == 50\n",
        encoding="utf-8",
    )

    change = BreakingChange(
        change_type=ChangeType.RESPONSE_FIELD_RENAMED,
        method="GET",
        path="/compute",
        summary="compute multiplier updated",
    )
    target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="compute",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="def compute(a: int, b: int) -> int:\n    return a + b\n",
        matched_changes=[change],
    )

    call_prompts = []

    def mock_generator(prompt: str) -> PatchBatch:
        call_prompts.append(prompt)
        # Attempt 2 retry returns 2 winning edits
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="client.py",
                    search_block="    return a + b",
                    replace_block="    return (a + b) * 10",
                    rationale="Winning edit 1",
                ),
                PatchEdit(
                    file_path="client.py",
                    search_block="def compute(a: int, b: int) -> int:",
                    replace_block="def compute(a: int, b: int) -> int:  # scale 10",
                    rationale="Winning edit 2",
                ),
            ]
        )

    # Attempt 1 initially had 3 failing edits
    attempt1_edits = [
        PatchEdit(file_path="client.py", search_block="return a + b", replace_block="return a + b + 1"),
        PatchEdit(file_path="client.py", search_block="def compute", replace_block="def compute_v1"),
        PatchEdit(file_path="client.py", search_block="a: int", replace_block="a: int = 0"),
    ]

    result = verify_in_sandbox(
        repo_path=repo_dir,
        edits=attempt1_edits,
        client=mock_generator,
        changes=[change],
        targets=[target],
        max_retries=1,
        apply_to_repo=True,
    )

    assert result.verification_passed is True
    # Crucial assertion: edits_applied reflects ONLY winning attempt 2 edits (2 edits, not 3 + 2 = 5)
    assert len(result.edits_applied) == 2
    assert [e.rationale for e in result.edits_applied] == ["Winning edit 1", "Winning edit 2"]

    # Verify compiler-guided context attached the contents of the referenced failure file
    assert len(call_prompts) >= 1
    retry_prompt = call_prompts[-1]
    assert "REFERENCED REPOSITORY SOURCE FILES" in retry_prompt
    assert "test_calc.py" in retry_prompt or "client.py" in retry_prompt


def test_groq_429_retry_after_parsing_and_pacing(monkeypatch):
    """Test parsing Groq 429 wait seconds (including ms, s, m...s) and pacing retry on <= 15s before falling back."""
    from patchpr.patcher import _parse_groq_retry_after, _invoke_groq
    import httpx

    # 1. Regex parsing unit checks
    assert _parse_groq_retry_after("Please try again in 329.999999ms.") == 0.329999999
    assert _parse_groq_retry_after("Rate limit reached. Please try again in 329.999999ms") == 0.329999999
    assert _parse_groq_retry_after("Try again in 500ms") == 0.5
    assert _parse_groq_retry_after("Please try again in 2.5425s.") == 2.5425
    assert _parse_groq_retry_after("Rate limit reached. Please try again in 8.5s") == 8.5
    assert _parse_groq_retry_after("Try again in 15.0s, tokens per minute exceeded") == 15.0
    assert _parse_groq_retry_after("Please try again in 1m23.4s.") == 83.4
    assert _parse_groq_retry_after("Please try again in 1m 23.4s.") == 83.4
    assert _parse_groq_retry_after("Please try again in 2m.") == 120.0
    assert _parse_groq_retry_after("Please try again in 2 mins.") == 120.0
    assert _parse_groq_retry_after("Generic internal error") is None

    # 2. Pacing retry execution: wait <= 15s retries 120b once with sleep(wait + 0.5)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.delenv("PATCHPR_PROVIDER", raising=False)

    sleep_calls = []
    monkeypatch.setattr("time.sleep", lambda s: sleep_calls.append(s))

    class Mock429Response:
        status_code = 429
        text = '{"error": {"message": "Rate limit exceeded. Please try again in 2.5425s."}}'
        request = MagicMock()

        def raise_for_status(self):
            req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
            resp = httpx.Response(429, request=req, text=self.text)
            raise httpx.HTTPStatusError("429 Too Many Requests", request=req, response=resp)

    class MockSuccessResponse:
        status_code = 200
        text = '{"choices": [{"message": {"content": "{\\"edits\\": []}"}}]}'

        def json(self):
            return {"choices": [{"message": {"content": '{"edits": []}'}}]}

    models_called = []
    call_count = 0

    def mock_post_pacing(self, url, headers=None, json=None, **kwargs):
        nonlocal call_count
        call_count += 1
        model = json.get("model")
        models_called.append(model)
        if call_count == 1:
            # First attempt on 120b returns 429 (2.5425s wait)
            return Mock429Response()
        # Second attempt succeeds!
        return MockSuccessResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post_pacing)

    creds = ProviderCredentials.from_env()
    batch = _invoke_groq("test pacing prompt", creds=creds)
    assert batch.edits == []
    # Both calls were made to 120b (retried once instead of falling back to 20b!)
    assert models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-120b"]
    # Pacing sleep was called with wait + 0.5 (2.5425 + 0.5 = 3.0425)
    assert len(sleep_calls) == 1
    assert round(sleep_calls[0], 4) == 3.0425

    # 2b. Test pacing with 329.999999ms: sleeps (0.329999999 + 0.5) = 0.83s and retries 120b
    sleep_calls.clear()
    models_called.clear()
    call_count = 0

    class Mock429MsResponse:
        status_code = 429
        text = '{"error": {"message": "Rate limit exceeded. Please try again in 329.999999ms."}}'
        request = MagicMock()

        def raise_for_status(self):
            req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
            resp = httpx.Response(429, request=req, text=self.text)
            raise httpx.HTTPStatusError("429 Too Many Requests", request=req, response=resp)

    def mock_post_ms_pacing(self, url, headers=None, json=None, **kwargs):
        nonlocal call_count
        call_count += 1
        model = json.get("model")
        models_called.append(model)
        if call_count == 1:
            return Mock429MsResponse()
        return MockSuccessResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post_ms_pacing)
    batch_ms = _invoke_groq("test ms prompt", creds=creds)
    assert batch_ms.edits == []
    assert models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-120b"]
    assert len(sleep_calls) == 1
    assert round(sleep_calls[0], 4) == round(0.329999999 + 0.5, 4)

    # 3. Pacing with 18.5s (<= 20s): sleeps (18.5 + 0.5) = 19.0s and retries 120b
    sleep_calls.clear()
    models_called.clear()
    call_count = 0

    class Mock429Pacing18sResponse:
        status_code = 429
        text = '{"error": {"message": "Rate limit exceeded. Please try again in 18.5s."}}'
        request = MagicMock()

        def raise_for_status(self):
            req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
            resp = httpx.Response(429, request=req, text=self.text)
            raise httpx.HTTPStatusError("429 Too Many Requests", request=req, response=resp)

    def mock_post_18s_pacing(self, url, headers=None, json=None, **kwargs):
        nonlocal call_count
        call_count += 1
        model = json.get("model")
        models_called.append(model)
        if call_count == 1:
            return Mock429Pacing18sResponse()
        return MockSuccessResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post_18s_pacing)
    batch_18s = _invoke_groq("test 18.5s prompt", creds=creds)
    assert batch_18s.edits == []
    assert models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-120b"]
    assert len(sleep_calls) == 1
    assert round(sleep_calls[0], 1) == 19.0

    # 4. When wait > 20s: does not sleep wait+0.5, falls back immediately to 20b
    sleep_calls.clear()
    models_called.clear()

    class Mock429LongWaitResponse:
        status_code = 429
        text = '{"error": {"message": "Rate limit exceeded. Please try again in 22.5s."}}'
        request = MagicMock()

        def raise_for_status(self):
            req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
            resp = httpx.Response(429, request=req, text=self.text)
            raise httpx.HTTPStatusError("429 Too Many Requests", request=req, response=resp)

    def mock_post_long_wait(self, url, headers=None, json=None, **kwargs):
        model = json.get("model")
        models_called.append(model)
        if model == "openai/gpt-oss-120b":
            return Mock429LongWaitResponse()
        return MockSuccessResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post_long_wait)

    batch_long = _invoke_groq("test long wait prompt", creds=creds)
    assert batch_long.edits == []
    # Fell back to 20b because 22.5s > 20s
    assert models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]
    # The sleep for fallback model is 1.0s, NOT 19.0s
    assert sleep_calls == [1.0]


def test_groq_400_json_validate_failed_recovery(monkeypatch):
    """Test recovery from Groq HTTP 400 json_validate_failed: retries once on same model, then falls back."""
    from patchpr.patcher import _invoke_groq, reset_sticky_model
    import httpx

    reset_sticky_model()
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")
    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    monkeypatch.delenv("PATCHPR_PROVIDER", raising=False)

    sleep_calls = []
    monkeypatch.setattr("time.sleep", lambda s: sleep_calls.append(s))

    class Mock400JsonFailedResponse:
        status_code = 400
        text = '{"error": {"message": "Failed to generate JSON: json_validate_failed: failed_generation: \\"\\"", "code": "json_validate_failed"}}'
        request = MagicMock()

        def raise_for_status(self):
            req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
            resp = httpx.Response(400, request=req, text=self.text)
            raise httpx.HTTPStatusError("400 Bad Request", request=req, response=resp)

    class MockSuccessResponse:
        status_code = 200
        text = '{"choices": [{"message": {"content": "{\\"edits\\": []}"}}]}'

        def json(self):
            return {"choices": [{"message": {"content": '{"edits": []}'}}]}

    # 1. First attempt fails with 400 json_validate_failed, second attempt on 120b succeeds!
    models_called = []
    call_count = 0

    def mock_post_retry_same_model(self, url, headers=None, json=None, **kwargs):
        nonlocal call_count
        call_count += 1
        model = json.get("model")
        models_called.append(model)
        if call_count == 1:
            return Mock400JsonFailedResponse()
        return MockSuccessResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post_retry_same_model)

    creds = ProviderCredentials.from_env()
    batch1 = _invoke_groq("test prompt json retry", creds=creds)
    assert batch1.edits == []
    assert models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-120b"]
    assert sleep_calls == [1.0]

    # 2. Both attempts on 120b fail with 400 json_validate_failed -> falls back to 20b
    sleep_calls.clear()
    models_called.clear()

    def mock_post_fallback_to_20b(self, url, headers=None, json=None, **kwargs):
        model = json.get("model")
        models_called.append(model)
        if model == "openai/gpt-oss-120b":
            return Mock400JsonFailedResponse()
        return MockSuccessResponse()

    monkeypatch.setattr(httpx.Client, "post", mock_post_fallback_to_20b)

    batch2 = _invoke_groq("test prompt json fallback", creds=creds)
    assert batch2.edits == []
    # 2 calls on 120b, then 1 call on 20b
    assert models_called == [
        "openai/gpt-oss-120b",
        "openai/gpt-oss-120b",
        "openai/gpt-oss-20b",
    ]
    # Sleep 1.0s between attempts and 1.0s before fallback
    assert sleep_calls == [1.0, 1.0]


def test_extract_referenced_repo_files_mjs_file_uri_and_snippet(tmp_path: Path):
    """Test recognizing file:/// URIs, .mjs/.js files and extracting +/-15 line snippets around failing lines."""
    from patchpr.verifier import _extract_referenced_repo_files

    repo_dir = tmp_path / "mock_ts_repo"
    repo_dir.mkdir()
    tests_dir = repo_dir / "tests"
    tests_dir.mkdir()

    # Generate 40 lines in tests/client.test.mjs
    lines = [f"// line {i}" for i in range(1, 41)]
    lines[19] = "    assert.strictEqual(res.output_text, 'success');"  # line 20
    test_file = tests_dir / "client.test.mjs"
    test_file.write_text("\n".join(lines), encoding="utf-8")

    abs_path = test_file.resolve().as_posix()
    error_text = (
        "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:\n"
        f"    at TestContext.<anonymous> (file://{abs_path}:20:12)\n"
        "    at Test.run (node:internal/test_runner/test:888:25)"
    )

    extracted = _extract_referenced_repo_files(error_text, repo_dir)
    assert "tests/client.test.mjs" in extracted

    content = extracted["tests/client.test.mjs"]
    assert "[Failing Line 20 (lines 5-35)]:" in content
    assert ">>>   20 |     assert.strictEqual(res.output_text, 'success');" in content
    # Verify +/-15 lines bounds (line 5 to line 35)
    assert "   5 | // line 5" in content
    assert "  35 | // line 35" in content
    assert "// line 4" not in content
    assert "// line 36" not in content


def test_typescript_pipeline_end_to_end_verification_and_protection(tmp_path: Path):
    """Integration test verifying TypeScript pipeline end-to-end:
    - Differ discovers 3 contract changes
    - Locator finds 5 targets across types.ts, aiClient.ts, service.ts
    - Sandbox verification runs './node_modules/.bin/tsc --noEmit && npm test'
    - Failing patch leaves original repo untouched
    - Valid patch passes sandbox verification
    - With apply=True, customer repo is updated and passes compilation & contract test directly
    """
    import subprocess
    import shutil
    from patchpr.cli import run_pipeline

    demo_repo = Path("examples/ts_demo/client_repo").resolve()
    if not (demo_repo / "node_modules").is_dir():
        pytest.skip("client_repo node_modules not installed")

    # 1. Test failing patch: customer repo must remain untouched
    failing_repo = tmp_path / "failing_repo"
    shutil.copytree(demo_repo, failing_repo, ignore=shutil.ignore_patterns("node_modules"), symlinks=True)
    os.symlink(demo_repo / "node_modules", failing_repo / "node_modules")

    orig_types = (failing_repo / "src/types.ts").read_text(encoding="utf-8")

    def mock_failing_patcher(prompt: str) -> PatchBatch:
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="src/types.ts",
                    search_block="  max_tokens?: number;",
                    replace_block="  invalid_syntax: ;;;;",
                    rationale="Broken edit causing tsc error",
                )
            ]
        )

    fail_res = run_pipeline(
        old_spec_source="examples/ts_demo/openapi_v1.json",
        new_spec_source="examples/ts_demo/openapi_v2.json",
        repo_path=failing_repo,
        apply=True,  # Even with apply=True, failure MUST NOT touch the repo!
        client=mock_failing_patcher,
    )
    assert fail_res.verification_passed is False
    # Original repo untouched!
    assert (failing_repo / "src/types.ts").read_text(encoding="utf-8") == orig_types

    # 2. Test valid patch with apply=True
    working_repo = tmp_path / "working_repo"
    shutil.copytree(demo_repo, working_repo, ignore=shutil.ignore_patterns("node_modules"), symlinks=True)
    os.symlink(demo_repo / "node_modules", working_repo / "node_modules")

    valid_edits = [
        PatchEdit(
            file_path="src/types.ts",
            search_block=(
                "export interface CompletionRequest {\n"
                "  model: string;\n"
                "  prompt: string;\n"
                "  max_tokens?: number;\n"
                "  user?: string | null;\n"
                "}\n\n"
                "export interface Choice {\n"
                "  text: string;\n"
                "  index: number;\n"
                "}"
            ),
            replace_block=(
                "export interface CompletionRequest {\n"
                "  model: string;\n"
                "  prompt: string;\n"
                "  max_output_tokens?: number;\n"
                "  metadata?: {\n"
                "    user_id?: string;\n"
                "  };\n"
                "}\n\n"
                "export interface Choice {\n"
                "  output_text: string;\n"
                "  index: number;\n"
                "}"
            ),
            rationale="Update types to v2 contract",
        ),
        PatchEdit(
            file_path="src/aiClient.ts",
            search_block=(
                "    if (req.max_tokens !== undefined) {\n"
                "      payload.max_tokens = req.max_tokens;\n"
                "    }\n"
                "    if (req.user) {\n"
                "      payload.user = req.user;\n"
                "    }"
            ),
            replace_block=(
                "    if (req.max_output_tokens !== undefined) {\n"
                "      payload.max_output_tokens = req.max_output_tokens;\n"
                "    }\n"
                "    if (req.metadata?.user_id) {\n"
                "      payload.metadata = { user_id: req.metadata.user_id };\n"
                "    }"
            ),
            rationale="Update aiClient payload to v2 contract",
        ),
        PatchEdit(
            file_path="src/service.ts",
            search_block=(
                "    const response = await this.client.createCompletion({\n"
                '      model: "gpt-4o",\n'
                "      prompt,\n"
                "      max_tokens: 150,\n"
                "      user: userId,\n"
                "    });\n\n"
                '    return response.choices[0]?.text ?? "";'
            ),
            replace_block=(
                "    const response = await this.client.createCompletion({\n"
                '      model: "gpt-4o",\n'
                "      prompt,\n"
                "      max_output_tokens: 150,\n"
                "      metadata: userId ? { user_id: userId } : undefined,\n"
                "    });\n\n"
                '    return response.choices[0]?.output_text ?? "";'
            ),
            rationale="Update service caller to v2 contract",
        ),
    ]

    def mock_valid_patcher(prompt: str) -> PatchBatch:
        return PatchBatch(edits=valid_edits)

    pass_res = run_pipeline(
        old_spec_source="examples/ts_demo/openapi_v1.json",
        new_spec_source="examples/ts_demo/openapi_v2.json",
        repo_path=working_repo,
        apply=True,
        client=mock_valid_patcher,
    )
    # Phase 4 (strict differ): max_tokens -> max_output_tokens and text -> output_text are inferred
    # renames, so the run needs review even though every sandbox check passed; --apply writes nothing.
    assert pass_res.outcome == MigrationOutcome.NEEDS_REVIEW
    assert pass_res.verification_passed is False
    assert pass_res.checks and all(c.status == "passed" for c in pass_res.checks)
    assert len(pass_res.edits_applied) == 3
    # Phase 4: 5 -> 6, tests/client.test.mjs is now parsed (.mjs) and traced as a caller.
    assert pass_res.targets_found == 6
    assert (working_repo / "src/types.ts").read_text(encoding="utf-8") == orig_types

    # A reviewer accepting the patch: apply it, then compile and test the real repository.
    from patchpr.patcher import apply_edits_safely

    assert len(apply_edits_safely(working_repo, valid_edits, atomic=True)) == 3

    # Run tsc and npm test directly on the applied repository
    tsc_proc = subprocess.run(
        "./node_modules/.bin/tsc --noEmit",
        shell=True,
        cwd=working_repo,
        capture_output=True,
        text=True,
    )
    assert tsc_proc.returncode == 0, f"tsc failed: {tsc_proc.stderr}"

    test_proc = subprocess.run(
        "npm test",
        shell=True,
        cwd=working_repo,
        capture_output=True,
        text=True,
    )
    assert test_proc.returncode == 0, f"npm test failed: {test_proc.stderr}\n{test_proc.stdout}"


def test_same_language_context_scoping_and_prompt_dedup():
    """Verify that prior file diffs and upstream post-patch snippets are strictly scoped
    to files of the same language (no cross-contamination between Python backend and TS web),
    and repeated target schema summaries are deduplicated once per endpoint in the prompt."""
    from patchpr.patcher import generate_patches

    # Endpoint with repeated target request schema summary across multiple changes
    change1 = BreakingChange(
        change_type=ChangeType.REQUIRED_REQUEST_FIELD_ADDED,
        method="POST",
        path="/v1/users",
        field_path="metadata.user_id",
        old_value=None,
        new_value="required",
        summary="Required request field 'metadata.user_id' was added [target request fields: {name: str, metadata: {user_id: str}}]",
    )
    change2 = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_REMOVED,
        method="POST",
        path="/v1/users",
        field_path="user_id",
        old_value="str",
        new_value=None,
        summary="Request field 'user_id' was removed [target request fields: {name: str, metadata: {user_id: str}}]",
    )

    py_model = CodeTarget(
        file_path="backend/models.py",
        language="python",
        symbol_name="UserModel",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="class UserModel:\n    user_id: str\n",
        matched_changes=[change1, change2],
        is_type_definition=True,
    )

    ts_type = CodeTarget(
        file_path="web/types.ts",
        language="typescript",
        symbol_name="UserType",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="export interface UserType {\n  user_id: string;\n}\n",
        matched_changes=[change1, change2],
        is_type_definition=True,
    )

    py_client = CodeTarget(
        file_path="backend/client.py",
        language="python",
        symbol_name="create_user",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="def create_user(uid: str):\n    return http.post('/v1/users', json={'user_id': uid})\n",
        matched_changes=[change1, change2],
        is_caller_reference=False,
    )

    ts_client = CodeTarget(
        file_path="web/api.ts",
        language="typescript",
        symbol_name="createUser",
        start_line=1,
        end_line=5,
        imports_header="",
        snippet="export function createUser(uid: string) {\n  return fetch('/v1/users', { body: JSON.stringify({ user_id: uid }) });\n}\n",
        matched_changes=[change1, change2],
        is_caller_reference=False,
    )

    captured_prompts: dict[str, str] = {}

    def mock_patcher(prompt: str) -> PatchBatch:
        for f in ("backend/models.py", "web/types.ts", "backend/client.py", "web/api.ts"):
            if f"update '{f}'" in prompt:
                captured_prompts[f] = prompt

        if "backend/models.py" in prompt:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="backend/models.py",
                        search_block="user_id: str",
                        replace_block="metadata: dict",
                        rationale="Update python model",
                    )
                ]
            )
        elif "web/types.ts" in prompt:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="web/types.ts",
                        search_block="user_id: string;",
                        replace_block="metadata: { user_id: string };",
                        rationale="Update typescript interface",
                    )
                ]
            )
        return PatchBatch(edits=[])

    generate_patches(
        [change1, change2],
        [py_model, ts_type, py_client, ts_client],
        client=mock_patcher,
    )

    # 1. Verify prompt deduplication:
    # Under BREAKING CHANGES TO ADDRESS, the individual lines should NOT repeat [target request fields: ...]
    # Instead, TARGET ENDPOINT SCHEMAS should contain it once.
    py_model_prompt = captured_prompts["backend/models.py"]
    assert "TARGET ENDPOINT SCHEMAS:" in py_model_prompt
    assert "- POST /v1/users: [target request fields: {name: str, metadata: {user_id: str}}]" in py_model_prompt
    # Count occurrences of the bracketed schema summary in the prompt - should be exactly 1!
    assert py_model_prompt.count("[target request fields: {name: str, metadata: {user_id: str}}]") == 1

    # 2. Verify language-scoping:
    # backend/client.py is Python: it MUST receive backend/models.py diff and snippet, but NEVER web/types.ts
    py_client_prompt = captured_prompts["backend/client.py"]
    assert "+metadata: dict" in py_client_prompt
    assert "backend/models.py" in py_client_prompt
    assert "web/types.ts" not in py_client_prompt
    assert "metadata: { user_id: string };" not in py_client_prompt

    # web/api.ts is TypeScript: it MUST receive web/types.ts diff and snippet, but NEVER backend/models.py
    ts_client_prompt = captured_prompts["web/api.ts"]
    assert "+metadata: { user_id: string };" in ts_client_prompt
    assert "web/types.ts" in ts_client_prompt
    assert "backend/models.py" not in ts_client_prompt
    assert "+metadata: dict" not in ts_client_prompt


def test_scoped_monorepo_retry_passing_subproject_preserved(tmp_path: Path):
    """Verify that in a monorepo when one subproject passes (backend/) and another fails (web/),
    scoped retry keeps backend edits untouched and only retries web/ targets, logging per-verifier progress."""
    import json
    import sys
    from patchpr.verifier import verify_in_sandbox, detect_verifiers
    import patchpr.verifier as verifier_mod

    repo = tmp_path / "monorepo"
    repo.mkdir()

    backend_dir = repo / "backend"
    backend_dir.mkdir()
    (backend_dir / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    (backend_dir / "service.py").write_text("def run():\n    return 'old_backend'\n", encoding="utf-8")
    (backend_dir / "test_backend.py").write_text(
        "import service\ndef test_backend():\n    assert service.run() == 'new_backend'\n",
        encoding="utf-8",
    )

    web_dir = repo / "web"
    web_dir.mkdir()
    (web_dir / "package.json").write_text(
        json.dumps({
            "name": "web",
            "scripts": {"test": f"{sys.executable} test_web.py"}
        }),
        encoding="utf-8",
    )
    (web_dir / "api.js").write_text("exports.run = () => 'old_web';\n", encoding="utf-8")
    (web_dir / "test_web.py").write_text(
        "content = open('api.js').read()\nassert 'new_web_fixed' in content\n",
        encoding="utf-8",
    )

    verifiers = detect_verifiers(repo)
    v_names = [v[0] for v in verifiers]
    assert "backend" in v_names
    assert "web" in v_names

    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_METHOD_CHANGED,
        method="GET",
        path="/v1/data",
        old_value="GET",
        new_value="POST",
        summary="Method changed",
    )

    backend_target = CodeTarget(
        file_path="backend/service.py",
        language="python",
        symbol_name="run",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="def run():\n    return 'old_backend'\n",
        matched_changes=[change],
    )
    web_target = CodeTarget(
        file_path="web/api.js",
        language="typescript",
        symbol_name="run",
        start_line=1,
        end_line=1,
        imports_header="",
        snippet="exports.run = () => 'old_web';\n",
        matched_changes=[change],
    )

    initial_backend_edit = PatchEdit(
        file_path="backend/service.py",
        search_block="    return 'old_backend'",
        replace_block="    return 'new_backend'",
        rationale="Update backend to new return value",
    )
    initial_web_edit = PatchEdit(
        file_path="web/api.js",
        search_block="'old_web'",
        replace_block="'wrong_web'",
        rationale="Incorrect web update that fails test",
    )

    retry_calls: list[list[CodeTarget]] = []

    def mock_patcher_retry(prompt: str) -> PatchBatch:
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="web/api.js",
                    search_block="'old_web'",
                    replace_block="'new_web_fixed'",
                    rationale="Corrected web update on retry",
                )
            ]
        )

    orig_gen = verifier_mod.generate_patches

    def tracked_generate_patches(changes, targets, client=None, error_context=None):
        retry_calls.append(list(targets))
        return mock_patcher_retry(error_context or "").edits

    try:
        verifier_mod.generate_patches = tracked_generate_patches

        res = verify_in_sandbox(
            repo_path=repo,
            edits=[initial_backend_edit, initial_web_edit],
            client=mock_patcher_retry,
            changes=[change],
            targets=[backend_target, web_target],
            max_retries=1,
        )

        assert res.verification_passed is True
        # Verify that retry was ONLY called for web_target, NOT backend_target!
        assert len(retry_calls) == 1
        retried_targets = retry_calls[0]
        assert len(retried_targets) == 1
        assert retried_targets[0].file_path == "web/api.js"
        # Passing backend target was NOT regenerated!
        assert all(t.file_path != "backend/service.py" for t in retried_targets)

        # Verify that the passing backend edit was KEPT untouched in edits_applied
        applied_files = {e.file_path: e.replace_block for e in res.edits_applied}
        assert applied_files["backend/service.py"] == "    return 'new_backend'"
        assert applied_files["web/api.js"] == "'new_web_fixed'"
    finally:
        verifier_mod.generate_patches = orig_gen


def test_clean_edits_strips_no_ops_and_duplicates_preserving_order():
    """Verify _clean_edits drops no-op edits and exact duplicate edits while preserving order."""
    from patchpr.patcher import _clean_edits, generate_patches

    e1 = PatchEdit(file_path="a.py", search_block="x = 1", replace_block="x = 2", rationale="valid edit 1")
    e_noop_identical = PatchEdit(file_path="a.py", search_block="y = 10", replace_block="y = 10", rationale="noop identical")
    e_noop_whitespace = PatchEdit(file_path="a.py", search_block="  z = 20\n", replace_block="z = 20", rationale="noop whitespace")
    e_noop_empty = PatchEdit(file_path="a.py", search_block="   \n", replace_block="foo = 1", rationale="noop empty search")
    e2 = PatchEdit(file_path="b.py", search_block="bar = 1", replace_block="bar = 2", rationale="valid edit 2")
    e_duplicate_e1 = PatchEdit(file_path="a.py", search_block="x = 1", replace_block="x = 2", rationale="exact duplicate of e1")
    e3 = PatchEdit(file_path="a.py", search_block="w = 3", replace_block="w = 4", rationale="valid edit 3")

    raw_edits = [e1, e_noop_identical, e_noop_whitespace, e_noop_empty, e2, e_duplicate_e1, e3]
    cleaned = _clean_edits(raw_edits)

    assert len(cleaned) == 3
    assert cleaned[0] == e1
    assert cleaned[1] == e2
    assert cleaned[2] == e3

    # Also test generate_patches filters no-op edits returned by the model
    change = BreakingChange(
        change_type=ChangeType.REQUEST_FIELD_RENAMED,
        method="POST",
        path="/v1/test",
        old_value="old",
        new_value="new",
        summary="renamed",
    )
    target = CodeTarget(
        file_path="a.py",
        language="python",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="x = 1\n",
    )

    def mock_generator(prompt: str) -> PatchBatch:
        return PatchBatch(edits=[e1, e_noop_identical, e_duplicate_e1])

    result_edits = generate_patches([change], [target], client=mock_generator)
    assert len(result_edits) == 1
    assert result_edits[0] == e1


def test_verifier_unapplied_edit_warning_when_tests_pass(tmp_path: Path, capsys):
    """Verify that verifier prints explicit warning when tests pass but an unapplied edit triggers retry."""
    from patchpr.verifier import verify_in_sandbox

    repo = tmp_path / "warn_repo"
    repo.mkdir()
    (repo / "service.py").write_text("def run():\n    return 'initial'\n", encoding="utf-8")
    (repo / "test_service.py").write_text("def test_always_pass():\n    assert True\n", encoding="utf-8")

    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_METHOD_CHANGED,
        method="GET",
        path="/v1/test",
        old_value="GET",
        new_value="POST",
        summary="Method changed",
    )
    target = CodeTarget(
        file_path="service.py",
        language="python",
        symbol_name="run",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="def run():\n    return 'initial'\n",
        matched_changes=[change],
    )

    # Initial edit with non-existent search block so it fails to apply despite test_always_pass passing
    bad_edit = PatchEdit(
        file_path="service.py",
        search_block="non_existent_search_block()",
        replace_block="return 'fixed'",
        rationale="Initial wrong search block",
    )

    def mock_patcher(prompt: str) -> PatchBatch:
        if "Unapplied Edit Errors" in prompt:
            return PatchBatch(
                edits=[
                    PatchEdit(
                        file_path="service.py",
                        search_block="    return 'initial'",
                        replace_block="    return 'fixed'",
                        rationale="Corrected search block on retry",
                    )
                ]
            )
        return PatchBatch(edits=[bad_edit])

    res = verify_in_sandbox(
        repo_path=repo,
        edits=[bad_edit],
        client=mock_patcher,
        changes=[change],
        targets=[target],
        max_retries=1,
    )

    assert res.verification_passed is True
    assert len(res.edits_applied) == 1
    assert res.edits_applied[0].replace_block == "    return 'fixed'"

    captured = capsys.readouterr().out
    assert "⚠️  Attempt 1 had 1 unapplied edit(s) despite tests; retrying affected file(s)..." in captured
    assert "Affected file(s): service.py" in captured
