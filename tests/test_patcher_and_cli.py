"""Tests for the Constrained AI Patcher, Verification Sandbox, and CLI."""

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
    CodeTarget,
    PatchBatch,
    PatchEdit,
)
from patchpr.patcher import apply_edits_safely, generate_patches, reset_sticky_model
from patchpr.verifier import detect_test_command, verify_in_sandbox


@pytest.fixture(autouse=True)
def clean_sticky_model():
    reset_sticky_model()
    yield
    reset_sticky_model()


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

    reset_sticky_model()
    assert DEFAULT_MODEL == "gemini-3.8-flash"
    assert FALLBACK_MODELS == ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite"]

    monkeypatch.delenv("PATCHPR_MODEL", raising=False)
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

    batch = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt")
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
    batch2 = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt")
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

    batch = _invoke_groq("test prompt")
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
    batch2 = _invoke_groq("second prompt")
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
        _invoke_groq("third prompt")
    # Only custom-groq-model was called, no fallback
    assert models_called == ["custom-groq-model"]


def test_default_provider_selection_logic(monkeypatch):
    """Test PATCHPR_PROVIDER defaults to groq if GROQ_API_KEY present, else gemini."""
    monkeypatch.setattr("patchpr.patcher._load_env_if_present", lambda: None)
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

    monkeypatch.setattr("patchpr.patcher._load_env_if_present", lambda: None)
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

    def mock_invoke_gemini(client, model, prompt, allow_groq_fallback=True):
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

    batch = _invoke_groq("test migration prompt")
    assert len(batch.edits) == 1
    assert batch.edits[0].rationale == "From Gemini fallback"
    # Both primary Groq models were tried
    assert groq_models_called == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]
    # Fallback to Gemini occurred with allow_groq_fallback=False
    assert len(gemini_calls) == 1
    assert gemini_calls[0][0] == "gemini-3.8-flash"
    assert gemini_calls[0][2] is False


def test_invoke_gemini_fallback_to_groq_on_all_models_transient_failure(monkeypatch):
    """Test Gemini fallback sequence exhausting 503/504 errors falls back automatically to Groq."""
    from patchpr.patcher import _invoke_gemini, DEFAULT_MODEL

    monkeypatch.setenv("GROQ_API_KEY", "gsk_fallback_key")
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

    batch = _invoke_gemini(mock_client, DEFAULT_MODEL, "test prompt")
    assert len(batch.edits) == 1
    assert batch.edits[0].rationale == "From Groq fallback"
    assert len(groq_called) == 1
    # Gemini should have tried all 3 fallback models with 1-shot retry before falling back to Groq
    assert mock_client.models.generate_content.call_count == 6


def test_gemini_low_latency_http_options_configuration(monkeypatch):
    """Test genai.Client is configured with 90s timeout, httpx timeout 90.0, and 0.0.0.0 local address."""
    monkeypatch.setenv("GEMINI_API_KEY", "test_gemini_key")
    monkeypatch.setenv("PATCHPR_PROVIDER", "gemini")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    captured_kwargs = {}

    def mock_client_init(*args, **kwargs):
        captured_kwargs.update(kwargs)
        mock_c = MagicMock()
        mock_c.models.generate_content.return_value.parsed = PatchBatch(edits=[])
        return mock_c

    from google import genai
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
    assert http_opts.timeout == 90000
    assert http_opts.httpx_client.timeout.read == 90.0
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


def test_detect_test_command(tmp_path: Path):
    """Test auto-detection of test commands for Python and TypeScript/Node."""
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

    # 3. TypeScript repo with tsconfig.json
    ts_repo = tmp_path / "ts_repo"
    ts_repo.mkdir()
    (ts_repo / "tsconfig.json").write_text("{}", encoding="utf-8")
    cmd = detect_test_command(ts_repo)
    assert "tsc" in cmd or "pytest" in cmd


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

    assert result.verification_passed is True
    assert len(result.changes) >= 1
    assert result.targets_found >= 1
    assert len(result.edits_applied) == 1
    assert "payer_pubkey" in (repo_dir / "client.py").read_text(encoding="utf-8")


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
    assert result.verification_passed is True
    assert len(result.changes) == 1
    assert result.targets_found == 0


def test_generate_patches_empty_and_missing_api_key(monkeypatch):
    """Test generate_patches handles empty targets and missing GEMINI_API_KEY cleanly."""
    # Empty targets returns empty list immediately
    assert generate_patches([], []) == []

    # Missing API key raises ValueError when client is None
    monkeypatch.setattr("patchpr.patcher._load_env_if_present", lambda: None)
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

    import subprocess
    def mock_subprocess_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="pytest", timeout=60)

    monkeypatch.setattr("subprocess.run", mock_subprocess_run)

    result = verify_in_sandbox(
        repo_path=repo,
        edits=[],
        test_cmd="pytest",
        max_retries=0,
    )
    assert result.verification_passed is False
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
    batch1 = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt 1")
    assert batch1.edits == []
    assert called_models == ["gemini-3.8-flash", "gemini-3.8-flash", "gemini-3.6-flash"]

    # Call 2: should directly start with sticky model (3.6-flash) on attempt 0!
    called_models.clear()
    batch2 = _invoke_gemini(mock_client, DEFAULT_MODEL, "prompt 2")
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


