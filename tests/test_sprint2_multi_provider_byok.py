"""Multi-provider BYOK: OpenAI, Anthropic and OpenRouter keys (storage, validation, inference,
token accounting, worker selection, redaction). All HTTP is mocked; every key is fake."""

import base64
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.api.routes.tenants import validate_provider_key
from patchpr.budget import TokenBudget, TokenBudgetExceededError
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    ALLOWED_TENANT_MODELS,
    TENANT_PROVIDERS,
    BreakingChange,
    ChangeType,
    CodeTarget,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    MigrationResult,
    ProviderAuthError,
    ProviderCredentials,
)
from patchpr.patcher import (
    ANTHROPIC_MESSAGES_ENDPOINT,
    OPENAI_ENDPOINT,
    OPENROUTER_ENDPOINT,
    PatcherSession,
    _invoke_hosted,
    generate_patches,
)
from patchpr.redaction import redact_for_llm
from patchpr.sandbox.executor import _redact_secrets as executor_redact
from patchpr.security.vault import KeyVault
from patchpr.storage import migrations
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository, sanitize_text

ADMIN_KEY = "admin_sprint2_test_key_0001"  # fake
FAKE_KEYS = {  # realistic shapes, fake values
    "groq": "gsk_" + "Sprint2Fake" + "G" * 30,
    "gemini": "AIza" + "Sprint2Fake" + "M" * 25,
    "openai": "sk-proj-" + "Sprint2Fake" + "O" * 40,
    "anthropic": "sk-ant-api03-" + "Sprint2Fake" + "A" * 40,
    "openrouter": "sk-or-v1-" + "sprint2fake" + "0" * 53,
}
HOSTED = ("openai", "anthropic", "openrouter")
PATCH = {"edits": [{"file_path": "client.py", "search_block": "a", "replace_block": "b", "rationale": "r"}]}
ENV_KEYS = {
    "GROQ_API_KEY": "gsk_platform_env_key_never_used_0001",
    "GEMINI_API_KEY": "AIzaPlatformEnvKeyNeverUsed00000001",
    "OPENAI_API_KEY": "sk-proj-platform-env-key-never-used-0001",
    "ANTHROPIC_API_KEY": "sk-ant-platform-env-key-never-used-0001",
    "OPENROUTER_API_KEY": "sk-or-v1-platform-env-key-never-used-0001",
}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def master_key(monkeypatch):
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))


def _response(status: int, payload: Any = None, *, text: str | None = None, headers=None) -> httpx.Response:
    if text is not None:
        return httpx.Response(status, text=text, headers=headers)
    return httpx.Response(status, json=payload, headers=headers)


def _success(provider: str, *, usage_total: int = 1234, stop: str | None = None) -> httpx.Response:
    answer = json.dumps(PATCH)
    if provider == "anthropic":
        return _response(200, {
            "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": answer}],
            "stop_reason": stop or "end_turn",
            "usage": {"input_tokens": usage_total - 234, "output_tokens": 234},
        })
    return _response(200, {
        "choices": [{"message": {"content": answer}, "finish_reason": stop or "stop"}],
        "usage": {"prompt_tokens": usage_total - 234, "completion_tokens": 234, "total_tokens": usage_total},
    })


class _Recorder:
    """Replaces httpx.Client.post / .get and records each request."""

    def __init__(self, responses: list[httpx.Response]):
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, *args, headers=None, json=None, **kwargs):
        # Set as a class attribute an instance is not bound, so args is (url,), not (client, url).
        url = args[-1]
        self.calls.append({"url": str(url), "headers": dict(headers or {}), "json": json})
        return self.responses.pop(0)


def _creds(provider: str, **extra) -> ProviderCredentials:
    return ProviderCredentials(**{f"{provider}_key": FAKE_KEYS[provider]}, provider=provider, **extra)


# --- models / credentials -----------------------------------------------------------------------


def test_allowed_models_and_credentials_never_leak():
    assert TENANT_PROVIDERS == ("groq", "gemini", "openai", "anthropic", "openrouter")
    assert ALLOWED_TENANT_MODELS["openai"] == ("gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna", "gpt-6.3-astra")
    assert ALLOWED_TENANT_MODELS["anthropic"] == ("claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5")
    assert ALLOWED_TENANT_MODELS["openrouter"] == ("anthropic/claude-sonnet-5.5", "openai/gpt-6.2-sol", "openrouter/free")

    creds = ProviderCredentials(**{f"{p}_key": FAKE_KEYS[p] for p in TENANT_PROVIDERS}, provider="anthropic")
    assert creds.secrets() == [FAKE_KEYS[p] for p in TENANT_PROVIDERS]
    for text in (repr(creds), str(creds)):
        assert not any(key in text for key in FAKE_KEYS.values())
        assert "openai='set'" in text and "anthropic='set'" in text and "openrouter='set'" in text
    assert "openrouter='unset'" in repr(ProviderCredentials(groq_key=FAKE_KEYS["groq"]))
    for provider in TENANT_PROVIDERS:
        assert creds.key_for(provider) == FAKE_KEYS[provider]
    assert creds.key_for("foo") is None


# --- migration 0013 -----------------------------------------------------------------------------


def test_migration_0013_widens_provider_check_and_keeps_existing_keys(tmp_path: Path, monkeypatch, master_key):
    db = Database(db_path=tmp_path / "m0013.db")
    try:
        full = migrations.MIGRATIONS
        index = next(i for i, m in enumerate(full) if m.version.startswith("0013"))
        monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
        migrations.run_migrations(db)
        repo = JobRepository(db)
        vault = KeyVault()
        tenant = repo.create_tenant("T", slug="t", github_installation_id="1")
        repo.save_tenant_provider_key(tenant["id"], "groq", FAKE_KEYS["groq"], vault=vault, model="openai/gpt-oss-20b")
        # old CHECK still in force before 0013
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"), db.transaction() as tx:
            tx.execute(
                "INSERT INTO tenant_provider_keys (id, tenant_id, provider, ciphertext, nonce, wrapped_dek,"
                " kek_version, last4, created_at) VALUES ('x', ?, 'anthropic', x'00', x'00', x'00', '1', 'abcd', 'now')",
                (tenant["id"],),
            )

        monkeypatch.setattr(migrations, "MIGRATIONS", full)
        assert migrations.run_migrations(db)[0] == "0013_more_byok_providers"
        with db.transaction() as tx:
            full[index].apply(tx, db.backend)  # idempotent re-run

        # The existing key survived the table rebuild and still decrypts.
        creds = repo.load_tenant_credentials(tenant["id"], vault)
        assert (creds.provider, creds.groq_key, creds.model) == ("groq", FAKE_KEYS["groq"], "openai/gpt-oss-20b")
        for provider in HOSTED:
            repo.save_tenant_provider_key(tenant["id"], provider, FAKE_KEYS[provider], vault=vault)
        assert {k["provider"] for k in repo.list_tenant_provider_keys(tenant["id"])} == {"groq", *HOSTED}
        # the CHECK still rejects unknown providers
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"), db.transaction() as tx:
            tx.execute(
                "INSERT INTO tenant_provider_keys (id, tenant_id, provider, ciphertext, nonce, wrapped_dek,"
                " kek_version, last4, created_at) VALUES ('y', ?, 'foo', x'00', x'00', x'00', '1', 'abcd', 'now')",
                (tenant["id"],),
            )
        assert migrations.check_database_readiness(db)["ready"] is True
    finally:
        db.close()


# --- API: PUT / GET / DELETE keys ---------------------------------------------------------------


@pytest.fixture()
def api(tmp_path: Path, master_key):
    db = Database(db_path=tmp_path / "keys_api.db")
    validated: list[tuple[str, str]] = []

    def validator(provider: str, key: str) -> bool:
        validated.append((provider, key))
        return not key.endswith("bad")

    with TestClient(create_app(db=db, api_key=ADMIN_KEY, key_validator=validator)) as client:
        created = client.post(
            "/tenants", headers=_auth(ADMIN_KEY), json={"name": "Acme", "slug": "acme", "github_installation_id": "9001"}
        )
        assert created.status_code == 201, created.text
        yield client, db, created.json(), validated
    db.close()


@pytest.mark.parametrize("provider", HOSTED)
def test_key_put_get_delete_for_hosted_providers(api, provider):
    client, db, tenant, validated = api
    key, model = FAKE_KEYS[provider], ALLOWED_TENANT_MODELS[provider][0]
    url = f"/tenants/{tenant['id']}/keys/{provider}"

    saved = client.put(url, headers=_auth(tenant["api_key"]), json={"api_key": key, "model": model})
    assert saved.status_code == 200, saved.text
    assert saved.json()["provider"] == provider and saved.json()["model"] == model
    assert saved.json()["last4"] == key[-4:]
    assert validated[-1] == (provider, key)
    listed = client.get(f"/tenants/{tenant['id']}/keys", headers=_auth(tenant["api_key"]))
    assert [k["provider"] for k in listed.json()] == [provider]
    for resp in (saved, listed):
        assert key not in resp.text and "ciphertext" not in resp.text

    # Encrypted at rest: the raw key appears in no stored column.
    with db.transaction() as tx:
        row = tx.fetchone("SELECT * FROM tenant_provider_keys WHERE provider = ?", (provider,))
    assert key.encode() not in b"".join(bytes(v) if isinstance(v, (bytes, memoryview)) else str(v).encode() for v in row.values())

    assert client.delete(url, headers=_auth(tenant["api_key"])).json() == {"deleted": True, "provider": provider}
    assert client.get(f"/tenants/{tenant['id']}/keys", headers=_auth(tenant["api_key"])).json() == []
    assert client.delete(url, headers=_auth(tenant["api_key"])).status_code == 404


@pytest.mark.parametrize("provider", HOSTED)
def test_key_put_rejects_invalid_key_and_disallowed_model_without_echo(api, provider):
    client, _db, tenant, validated = api
    url = f"/tenants/{tenant['id']}/keys/{provider}"
    bad_key = FAKE_KEYS[provider] + "bad"
    invalid = client.put(url, headers=_auth(tenant["api_key"]), json={"api_key": bad_key})
    assert invalid.status_code == 400
    assert invalid.json() == {"detail": "provider_key_invalid"}
    assert bad_key not in invalid.text

    calls = len(validated)
    wrong_model = client.put(url, headers=_auth(tenant["api_key"]), json={"api_key": FAKE_KEYS[provider], "model": "gpt-4"})
    assert wrong_model.status_code == 422
    assert FAKE_KEYS[provider] not in wrong_model.text
    assert len(validated) == calls  # model checked before the key is sent anywhere
    other = next(p for p in HOSTED if p != provider)
    cross = client.put(
        url, headers=_auth(tenant["api_key"]), json={"api_key": FAKE_KEYS[provider], "model": ALLOWED_TENANT_MODELS[other][-1]}
    )
    assert cross.status_code == 422
    assert client.get(f"/tenants/{tenant['id']}/keys", headers=_auth(tenant["api_key"])).json() == []


def test_unknown_provider_is_rejected(api):
    client, _db, tenant, validated = api
    for provider in ("foo", "OpenAI", "azure"):
        resp = client.put(f"/tenants/{tenant['id']}/keys/{provider}", headers=_auth(tenant["api_key"]), json={"api_key": "k"})
        assert resp.status_code == 422
        assert client.delete(f"/tenants/{tenant['id']}/keys/{provider}", headers=_auth(tenant["api_key"])).status_code == 422
    assert validated == []


@pytest.mark.parametrize(
    ("provider", "url", "expected_headers"),
    [
        ("openai", "https://api.openai.com/v1/models", {"Authorization": "Bearer {key}"}),
        ("anthropic", "https://api.anthropic.com/v1/models", {"x-api-key": "{key}", "anthropic-version": "2023-06-01"}),
        ("openrouter", "https://openrouter.ai/api/v1/auth/key", {"Authorization": "Bearer {key}"}),
    ],
)
def test_live_key_validation_requests(monkeypatch, provider, url, expected_headers):
    key = FAKE_KEYS[provider]
    recorder = _Recorder([_response(200, {"data": []}), _response(401, {"error": "invalid"}), _response(402, {})])
    monkeypatch.setattr(httpx.Client, "get", recorder)
    assert validate_provider_key(provider, f"  {key}  ") is True
    assert validate_provider_key(provider, key) is False
    assert validate_provider_key(provider, key) is False
    assert recorder.calls[0]["url"] == url
    assert recorder.calls[0]["headers"] == {k: v.format(key=key) for k, v in expected_headers.items()}
    assert validate_provider_key("foo", key) is False and len(recorder.calls) == 3


# --- inference adapters and token accounting ----------------------------------------------------


def test_openai_request_shape_and_usage(monkeypatch):
    recorder = _Recorder([_success("openai", usage_total=1500)])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    budget = TokenBudget(50_000)
    batch = _invoke_hosted("openai", "migrate this", creds=_creds("openai", model="gpt-6.1-terra", token_budget=budget))
    assert batch.edits[0].replace_block == "b"
    call = recorder.calls[0]
    assert call["url"] == OPENAI_ENDPOINT
    assert call["headers"]["Authorization"] == f"Bearer {FAKE_KEYS['openai']}"
    body = call["json"]
    assert body["model"] == "gpt-6.1-terra"
    assert body["response_format"] == {"type": "json_object"}
    assert body["max_completion_tokens"] == 8192
    assert "max_tokens" not in body and "temperature" not in body
    assert budget.used == 1500


def test_openrouter_request_shape_and_usage(monkeypatch):
    recorder = _Recorder([_success("openrouter", usage_total=900)])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    budget = TokenBudget(50_000)
    _invoke_hosted("openrouter", "migrate this", creds=_creds("openrouter", token_budget=budget))
    call = recorder.calls[0]
    assert call["url"] == OPENROUTER_ENDPOINT
    assert call["headers"]["Authorization"] == f"Bearer {FAKE_KEYS['openrouter']}"
    assert call["headers"]["HTTP-Referer"] == "https://patchpr.netlify.app"
    assert call["headers"]["X-Title"] == "PatchPR"
    assert call["json"]["model"] == "anthropic/claude-sonnet-5.5"  # default model
    assert call["json"]["max_tokens"] == 8192 and "temperature" not in call["json"]
    assert budget.used == 900


def test_anthropic_request_shape_thinking_blocks_and_usage(monkeypatch):
    recorder = _Recorder([_success("anthropic", usage_total=2000)])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    budget = TokenBudget(50_000)
    batch = _invoke_hosted("anthropic", "migrate this", creds=_creds("anthropic", model="claude-opus-5-5", token_budget=budget))
    assert batch.edits[0].file_path == "client.py"
    call = recorder.calls[0]
    assert call["url"] == ANTHROPIC_MESSAGES_ENDPOINT
    assert call["headers"]["x-api-key"] == FAKE_KEYS["anthropic"]
    assert call["headers"]["anthropic-version"] == "2023-06-01"
    assert "Authorization" not in call["headers"]
    body = call["json"]
    assert body["model"] == "claude-opus-5-5"
    assert isinstance(body["system"], str) and body["messages"] == [{"role": "user", "content": "migrate this"}]
    assert body["max_tokens"] == 16000
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert not {"temperature", "top_p", "top_k", "thinking"} & body.keys()
    assert budget.used == 2000  # input_tokens + output_tokens


@pytest.mark.parametrize("provider", HOSTED)
def test_budget_caps_output_and_estimates_without_usage(monkeypatch, provider):
    reply = _success(provider)
    payload = reply.json()
    payload.pop("usage")
    recorder = _Recorder([_response(200, payload)])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    budget = TokenBudget(5_000)
    _invoke_hosted(provider, "migrate this", creds=_creds(provider, token_budget=budget))
    body = recorder.calls[0]["json"]
    cap = body.get("max_completion_tokens") or body.get("max_tokens")
    assert 2048 <= cap < 5_000  # clamped to what remains, above the reasoning floor
    assert 0 < budget.used < cap  # settled to an estimate of the real exchange


@pytest.mark.parametrize("provider", HOSTED)
def test_budget_preflight_refuses_before_any_request(monkeypatch, provider):
    recorder = _Recorder([])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    with pytest.raises(TokenBudgetExceededError):
        _invoke_hosted(provider, "migrate this", creds=_creds(provider, token_budget=TokenBudget(1_000)))
    assert recorder.calls == []


@pytest.mark.parametrize(("provider", "status"), [(p, s) for p in HOSTED for s in (401, 403)])
def test_auth_errors_raise_provider_auth_error_refund_and_never_leak_key(monkeypatch, provider, status):
    key = FAKE_KEYS[provider]
    recorder = _Recorder([_response(status, text=f'{{"error": "bad key {key}"}}')])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    budget = TokenBudget(50_000)
    with pytest.raises(ProviderAuthError) as info:
        _invoke_hosted(provider, "migrate this", creds=_creds(provider, token_budget=budget))
    assert info.value.provider == provider and info.value.key_invalid is True
    assert key not in str(info.value)
    assert budget.used == 0  # refunded: the provider refused the request
    assert len(recorder.calls) == 1


def test_openrouter_402_is_an_auth_stop_that_keeps_the_key(monkeypatch):
    recorder = _Recorder([_response(402, {"error": {"message": "Insufficient credits"}})])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    with pytest.raises(ProviderAuthError) as info:
        _invoke_hosted("openrouter", "migrate this", creds=_creds("openrouter"))
    assert info.value.provider == "openrouter"
    assert info.value.key_invalid is False
    assert "insufficient credits" in str(info.value)
    assert FAKE_KEYS["openrouter"] not in str(info.value)


@pytest.mark.parametrize("provider", HOSTED)
def test_transient_error_retries_once_then_succeeds(monkeypatch, provider):
    monkeypatch.setattr("patchpr.patcher.time.sleep", lambda _s: None)
    recorder = _Recorder([_response(429, {"error": "slow down"}, headers={"retry-after": "1"}), _success(provider, usage_total=700)])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    budget = TokenBudget(50_000)
    _invoke_hosted(provider, "migrate this", creds=_creds(provider, token_budget=budget))
    assert len(recorder.calls) == 2
    assert budget.used == 700  # the refused attempt was refunded


@pytest.mark.parametrize("provider", HOSTED)
def test_refusal_and_truncation_are_errors(monkeypatch, provider):
    refusal = "refusal" if provider == "anthropic" else None
    if refusal:
        recorder = _Recorder([_success(provider, stop="refusal")])
    else:
        recorder = _Recorder([_response(200, {"choices": [{"message": {"content": None, "refusal": "no"}, "finish_reason": "stop"}]})])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    with pytest.raises(RuntimeError, match="refusal"):
        _invoke_hosted(provider, "migrate this", creds=_creds(provider))

    truncated = "max_tokens" if provider == "anthropic" else "length"
    monkeypatch.setattr(httpx.Client, "post", _Recorder([_success(provider, stop=truncated)]))
    with pytest.raises(TokenBudgetExceededError):  # the budget clamped the output
        _invoke_hosted(provider, "migrate this", creds=_creds(provider, token_budget=TokenBudget(6_000)))
    monkeypatch.setattr(httpx.Client, "post", _Recorder([_success(provider, stop=truncated)]))
    with pytest.raises(RuntimeError, match="output limit"):
        _invoke_hosted(provider, "migrate this", creds=_creds(provider))


@pytest.mark.parametrize("provider", HOSTED)
def test_hosted_provider_never_uses_platform_env_keys(monkeypatch, provider):
    for name, value in ENV_KEYS.items():
        monkeypatch.setenv(name, value)
    recorder = _Recorder([])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    tenant_creds = ProviderCredentials(provider=provider, allow_fallback=False)  # tenant has no key for it
    with pytest.raises(ProviderAuthError):
        _invoke_hosted(provider, "migrate this", creds=tenant_creds)
    assert recorder.calls == []


@pytest.mark.parametrize("provider", HOSTED)
def test_generate_patches_dispatches_hosted_providers(monkeypatch, provider):
    def forbid_gemini():
        raise AssertionError("Gemini must not be used for a hosted-provider tenant")

    monkeypatch.setattr("patchpr.patcher._import_gemini", forbid_gemini)
    recorder = _Recorder([_success(provider)])
    monkeypatch.setattr(httpx.Client, "post", recorder)
    edits = generate_patches(
        changes=[BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method="GET", path="/x", summary="s")],
        targets=[CodeTarget(file_path="client.py", language="python", start_line=1, end_line=1, imports_header="", snippet="a")],
        creds=_creds(provider),
    )
    assert [e.replace_block for e in edits] == ["b"]
    assert len(recorder.calls) == 1


# --- worker credential resolution ---------------------------------------------------------------


@pytest.mark.parametrize("provider", TENANT_PROVIDERS)
def test_load_tenant_credentials_for_each_provider(tmp_path: Path, monkeypatch, master_key, provider):
    for name, value in ENV_KEYS.items():
        monkeypatch.setenv(name, value)
    db = Database(db_path=tmp_path / f"creds_{provider}.db")
    try:
        repo = JobRepository(db)
        repo.init_schema()
        vault = KeyVault()
        tenant = repo.create_tenant("T", slug="t", github_installation_id="1")
        model = ALLOWED_TENANT_MODELS[provider][-1]
        repo.save_tenant_provider_key(tenant["id"], provider, FAKE_KEYS[provider], vault=vault, model=model)
        creds = repo.load_tenant_credentials(tenant["id"], vault)
        assert (creds.provider, creds.model, creds.allow_fallback) == (provider, model, False)
        assert creds.secrets() == [FAKE_KEYS[provider]]  # nothing from the platform environment
        assert not set(ENV_KEYS.values()) & set(creds.secrets())
    finally:
        db.close()


def test_multiple_active_keys_use_fixed_priority(tmp_path: Path, master_key):
    db = Database(db_path=tmp_path / "priority.db")
    try:
        repo = JobRepository(db)
        repo.init_schema()
        vault = KeyVault()
        tenant = repo.create_tenant("T", slug="t", github_installation_id="1")
        # Saved newest-first: the order of saving must not matter.
        for provider in reversed(TENANT_PROVIDERS):
            repo.save_tenant_provider_key(tenant["id"], provider, FAKE_KEYS[provider], vault=vault)
        expected = list(TENANT_PROVIDERS)
        while expected:
            creds = repo.load_tenant_credentials(tenant["id"], vault)
            assert creds.provider == expected[0]
            repo.mark_tenant_key_status(tenant["id"], expected.pop(0), "invalid")
        with pytest.raises(ProviderAuthError):
            repo.load_tenant_credentials(tenant["id"], vault)
    finally:
        db.close()


@pytest.mark.parametrize(
    ("provider", "status", "key_status"),
    [("anthropic", 401, "invalid"), ("openai", 403, "invalid"), ("openrouter", 401, "invalid"), ("openrouter", 402, "active")],
)
def test_worker_fails_job_on_provider_auth_without_env_fallback(tmp_path: Path, monkeypatch, master_key, provider, status, key_status):
    for name, value in ENV_KEYS.items():
        monkeypatch.setenv(name, value)
    db = Database(db_path=tmp_path / "worker_auth.db")
    try:
        repo = JobRepository(db)
        repo.init_schema()
        vault = KeyVault()
        tenant = repo.create_tenant("T", slug="t", github_installation_id="31001")
        repo.save_tenant_provider_key(tenant["id"], provider, FAKE_KEYS[provider], vault=vault)
        repo.create_tenant_repository(tenant["id"], "acme/client", verification_status="verified")
        queue, manager = JobQueue(repo), JobManager(repo)
        queue.enqueue_job(
            repo_slug="acme/client", old_spec_source="https://example.com/v1.json",
            new_spec_source="https://example.com/v2.json", tenant_id=tenant["id"], installation_id="31001",
        )
        recorder = _Recorder([_response(status, {"error": {"message": "denied"}})])
        monkeypatch.setattr(httpx.Client, "post", recorder)

        def runner(old_spec_source, new_spec_source, repo_slug, creds=None, **kwargs):
            PatcherSession(creds).generate_patches(
                [BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method="GET", path="/x", summary="s")],
                [CodeTarget(file_path="client.py", language="python", start_line=1, end_line=1, imports_header="", snippet="a")],
            )
            return GitHubMigrationResult(
                repo_slug=repo_slug, base_branch="main", status=GitHubRunStatus.VERIFIED_DRY_RUN,
                migration_result=MigrationResult(),
            )

        worker = MigrationWorker(
            queue=queue, manager=manager, runner=runner, worker_id="w-sprint2", sandbox_mode="docker", vault=vault,
        )
        done = worker.process_once()
        assert done is not None and done.status == JobStatus.FAILED
        assert done.error_stage == "provider_auth"
        assert FAKE_KEYS[provider] not in (done.error_message or "")
        assert len(recorder.calls) == 1
        sent = recorder.calls[0]
        assert FAKE_KEYS[provider] in json.dumps(sent["headers"])  # the tenant's key, not a platform key
        assert not any(value in json.dumps(sent["headers"]) for value in ENV_KEYS.values())
        assert repo.list_tenant_provider_keys(tenant["id"])[0]["status"] == key_status
    finally:
        db.close()


# --- secret redaction ---------------------------------------------------------------------------


@pytest.mark.parametrize("provider", TENANT_PROVIDERS)
def test_provider_key_formats_are_redacted_everywhere(provider):
    key = FAKE_KEYS[provider]
    text = f"config: api_key used {key} in request"
    for redacted in (sanitize_text(text), redact_for_llm(text), executor_redact(text)):
        assert key not in redacted
        assert "[REDACTED]" in redacted
