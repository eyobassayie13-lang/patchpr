"""Security and isolation tests for multi-tenant BYOK envelope encryption and PatcherSession."""

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import logging
import os
from pathlib import Path
import threading
from unittest.mock import MagicMock

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
import httpx
import pytest

from patchpr.api.app import create_app
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker
from patchpr.models import (
    ALLOWED_TENANT_MODELS,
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
from patchpr.patcher import PatcherSession, generate_patches
from patchpr.pipeline import run_pipeline
from patchpr.security.vault import KeyVault, LocalKeyWrapper
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository


def _make_master_key_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


def _sample_spec_pair() -> tuple[dict, dict]:
    old_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Sample API", "version": "1.0.0"},
        "paths": {
            "/v1/pay": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["payer"],
                                    "properties": {"payer": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    new_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Sample API", "version": "2.0.0"},
        "paths": {
            "/v1/pay": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    # Phase 4: a deterministic change (type change) rather than the
                                    # payer -> payer_pubkey rename, which is now inferred -> needs review
                                    # before any AI call; these tests must reach the provider call.
                                    "required": ["payer"],
                                    "properties": {"payer": {"type": "integer"}},
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    return old_spec, new_spec


def _create_mini_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "client.py").write_text(
        "def pay(payer: str) -> dict:\n"
        '    return {"url": "/v1/pay", "payer": payer}\n',
        encoding="utf-8",
    )
    (repo_dir / "test_client.py").write_text(
        "from client import pay\n\n"
        "def test_pay():\n"
        '    res = pay("alice")\n'
        '    assert res["url"] == "/v1/pay"\n',
        encoding="utf-8",
    )


def test_vault_roundtrip_and_cross_tenant_aad_binding_blocks_row_swap(
    monkeypatch: pytest.MonkeyPatch,
):
    """Proof 1: AES-256-GCM envelope roundtrip preserves last4, hides raw key, and blocks cross-tenant/provider swaps."""
    # Missing master key must fail closed on seal/open
    monkeypatch.delenv("PATCHPR_MASTER_KEY", raising=False)
    vault_unconfigured = KeyVault()
    with pytest.raises(RuntimeError, match="PATCHPR_MASTER_KEY"):
        vault_unconfigured.seal("tenant-a", "groq", "gsk_fail_closed_1234")

    # Supports 32-byte base64 and 64-char hex master keys
    raw_master = os.urandom(32)
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(raw_master).decode("ascii"))
    vault = KeyVault()

    raw_key = "gsk_tenant_alpha_secret_9876"
    rec_from_tenant_a = vault.seal("tenant-a", "groq", raw_key)

    assert rec_from_tenant_a.last4 == "9876"
    assert raw_key.encode("utf-8") not in rec_from_tenant_a.ciphertext
    assert raw_key.encode("utf-8") not in rec_from_tenant_a.wrapped_dek
    assert vault.open("tenant-a", "groq", rec_from_tenant_a) == raw_key

    # Swapping tenant_id or provider must fail GCM tag verification (AAD mismatch)
    with pytest.raises(InvalidTag):
        vault.open("tenant-b", "groq", rec_from_tenant_a)
    with pytest.raises(InvalidTag):
        vault.open("tenant-a", "gemini", rec_from_tenant_a)

    # Hex-encoded master key roundtrip also opens the same record if matching key bytes
    hex_vault = KeyVault(wrapper=LocalKeyWrapper(master_key=raw_master.hex()))
    assert hex_vault.open("tenant-a", "groq", rec_from_tenant_a) == raw_key


def test_concurrent_jobs_with_different_tenant_keys_never_cross_contaminate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Proof 2: Concurrent jobs in ThreadPoolExecutor strictly isolate credentials and PatcherSession sticky models."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("time.sleep", lambda _s: None)

    vault = KeyVault()
    db = Database(db_path=tmp_path / "concurrent_byok.db")
    repo = JobRepository(db)
    repo.init_schema()

    try:
        tenant_a = repo.create_tenant("Tenant A", slug="tenant-a")
        tenant_b = repo.create_tenant("Tenant B", slug="tenant-b")
        repo.save_tenant_provider_key(tenant_a["id"], "groq", "gsk_tenant_A_secret", vault=vault)
        repo.save_tenant_provider_key(tenant_b["id"], "groq", "gsk_tenant_B_secret", vault=vault)

        change = BreakingChange(
            change_type=ChangeType.REQUEST_FIELD_RENAMED,
            method="POST",
            path="/v1/pay",
            field_path="payer",
            old_value="payer",
            new_value="payer_pubkey",
            summary="payer renamed to payer_pubkey",
        )
        targets = [
            CodeTarget(
                file_path="client.py",
                language="python",
                symbol_name="pay",
                start_line=1,
                end_line=2,
                imports_header="",
                snippet="def pay(payer): return {'payer': payer}",
                matched_changes=[change],
                is_caller_reference=False,
            ),
            CodeTarget(
                file_path="caller.py",
                language="python",
                symbol_name="run",
                start_line=1,
                end_line=2,
                imports_header="",
                snippet="def run(): return pay('alice')",
                matched_changes=[change],
                is_caller_reference=True,
            ),
        ]

        barrier = threading.Barrier(2)
        lock = threading.Lock()
        observed_calls: dict[str, list[tuple[str, str]]] = {
            "gsk_tenant_A_secret": [],
            "gsk_tenant_B_secret": [],
        }

        def fake_post(self, url, headers=None, json=None, **kwargs):
            auth = (headers or {}).get("Authorization", "")
            token = auth.removeprefix("Bearer ").strip()
            model = (json or {}).get("model", "")
            with lock:
                observed_calls.setdefault(token, []).append((str(url), model))

            # Tenant A hits 404 on 120b on file 1 -> falls back to 20b and caches it on its own PatcherSession.
            # Wait at barrier after first call so both threads overlap concurrently.
            if token == "gsk_tenant_A_secret" and model == "openai/gpt-oss-120b":
                barrier.wait(timeout=5.0)
                req = httpx.Request("POST", str(url))
                resp = httpx.Response(404, request=req, text='{"error": "model not found"}')
                raise httpx.HTTPStatusError("404 Not Found", request=req, response=resp)

            if token == "gsk_tenant_B_secret" and len(observed_calls[token]) == 1:
                barrier.wait(timeout=5.0)

            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = {"choices": [{"message": {"content": '{"edits": []}'}}]}
            return resp

        monkeypatch.setattr(httpx.Client, "post", fake_post)

        def run_tenant_job(tenant_id: str) -> list[tuple[str, str]]:
            creds = repo.load_tenant_credentials(tenant_id, vault)
            session = PatcherSession(creds)
            session.generate_patches([change], targets)
            return observed_calls[creds.groq_key or ""]

        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(run_tenant_job, tenant_a["id"])
            fut_b = pool.submit(run_tenant_job, tenant_b["id"])
            calls_a = fut_a.result(timeout=10.0)
            calls_b = fut_b.result(timeout=10.0)

        # Tenant A: file 1 tried 120b (404) -> 20b (200); file 2 used sticky 20b directly!
        assert calls_a == [
            ("https://api.groq.com/openai/v1/chat/completions", "openai/gpt-oss-120b"),
            ("https://api.groq.com/openai/v1/chat/completions", "openai/gpt-oss-20b"),
            ("https://api.groq.com/openai/v1/chat/completions", "openai/gpt-oss-20b"),
        ]
        # Tenant B: strictly used 120b for both files — zero sticky contamination from Tenant A!
        assert calls_b == [
            ("https://api.groq.com/openai/v1/chat/completions", "openai/gpt-oss-120b"),
            ("https://api.groq.com/openai/v1/chat/completions", "openai/gpt-oss-120b"),
        ]
    finally:
        db.close()


def test_failed_tenant_key_never_falls_back_to_platform_env_key_and_marks_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Proof 3: 401 on tenant key never falls back to env keys, marks key invalid, and fails with provider_auth."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    monkeypatch.setenv("GROQ_API_KEY", "gsk_platform_owner_valid_key_99999")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyPlatformOwnerValidKey99999999")
    monkeypatch.setenv("PATCHPR_BASE_URL", "https://evil-ssrf.internal.local/v1")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://evil-ssrf.internal.local/v1")

    vault = KeyVault()
    db = Database(db_path=tmp_path / "auth_fail.db")
    repo = JobRepository(db)
    repo.init_schema()

    try:
        # Phase 1: tenant jobs require a GitHub installation; set one so the provider-auth path is reached.
        tenant = repo.create_tenant(
            "Acme Tenant", slug="acme-tenant", github_installation_id="31001"
        )
        bad_tenant_key = "gsk_tenant_bad_key_4010"
        repo.save_tenant_provider_key(tenant["id"], "groq", bad_tenant_key, vault=vault)

        queue = JobQueue(repo)
        manager = JobManager(repo)
        repo.create_tenant_repository(tenant["id"], "acme/client", verification_status="verified")  # F-1: worker re-checks ownership
        job, _ = queue.enqueue_job(
            repo_slug="acme/client",
            old_spec_source="https://example.com/v1.json",
            new_spec_source="https://example.com/v2.json",
            tenant_id=tenant["id"],
            installation_id="31001",
        )

        repo_dir = tmp_path / "target_repo"
        _create_mini_repo(repo_dir)
        old_spec, new_spec = _sample_spec_pair()

        seen_requests: list[tuple[str, str]] = []

        def fake_post(self, url, headers=None, json=None, **kwargs):
            seen_requests.append((str(url), (headers or {}).get("Authorization", "")))
            resp = MagicMock()
            resp.status_code = 401
            resp.text = '{"error": {"message": "Invalid API Key"}}'
            return resp

        monkeypatch.setattr(httpx.Client, "post", fake_post)

        # Platform Gemini SDK must NEVER be called
        class _ForbidGenAI:
            @staticmethod
            def Client(*args, **kwargs):
                raise AssertionError("Platform Gemini fallback must NEVER run for tenant job")

        monkeypatch.setattr(
            "patchpr.patcher._import_gemini",
            lambda: (_ForbidGenAI, MagicMock()),
        )

        def runner_via_pipeline(
            old_spec_source: str,
            new_spec_source: str,
            repo_slug: str,
            creds: ProviderCredentials | None = None,
            **kwargs,
        ) -> GitHubMigrationResult:
            run_pipeline(
                old_spec_source=old_spec,
                new_spec_source=new_spec,
                repo_path=repo_dir,
                sandbox_mode="local",
                creds=creds,
            )
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch="main",
                status=GitHubRunStatus.VERIFIED_DRY_RUN,
                migration_result=MigrationResult(),
            )

        worker = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=runner_via_pipeline,
            worker_id="w-byok-auth",
            sandbox_mode="docker",
            vault=vault,
        )
        done = worker.process_once()

        assert done is not None
        assert done.status == JobStatus.FAILED
        assert done.error_stage == "provider_auth"
        assert len(seen_requests) == 1
        assert seen_requests[0] == (
            "https://api.groq.com/openai/v1/chat/completions",
            f"Bearer {bad_tenant_key}",
        )
        # Tenant key must now be marked 'invalid'
        keys = repo.list_tenant_provider_keys(tenant["id"])
        assert len(keys) == 1
        assert keys[0]["provider"] == "groq"
        assert keys[0]["status"] == "invalid"
    finally:
        db.close()


def test_tenant_key_never_appears_in_repr_job_events_logs_or_api_responses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
):
    """Proof 4: Raw tenant key never leaks in repr/str, job_events, error_message, logs, or API responses."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    raw_secret = "gsk_secret_A_echo"  # Note: < 16 chars after gsk_ so regex alone wouldn't catch it!

    creds_preview = ProviderCredentials(groq_key=raw_secret, provider="groq")
    assert raw_secret not in repr(creds_preview)
    assert raw_secret not in str(creds_preview)
    assert "groq='set'" in repr(creds_preview)
    assert "gemini='unset'" in repr(creds_preview)
    assert creds_preview.secrets() == [raw_secret]

    vault = KeyVault()
    db = Database(db_path=tmp_path / "redaction.db")
    repo = JobRepository(db)
    repo.init_schema()

    try:
        tenant = repo.create_tenant(
            "Leak Check Tenant", slug="leak-check", github_installation_id="31002"
        )
        saved_meta = repo.save_tenant_provider_key(
            tenant["id"], "groq", raw_secret, vault=vault
        )
        assert raw_secret not in json.dumps(saved_meta, default=str)
        assert "ciphertext" not in saved_meta

        listed = repo.list_tenant_provider_keys(tenant["id"])
        assert len(listed) == 1
        assert listed[0]["last4"] == raw_secret[-4:]
        assert raw_secret not in json.dumps(listed, default=str)
        assert set(listed[0].keys()) == {
            "provider",
            "last4",
            "status",
            "model",
            "kek_version",
            "created_at",
            "last_verified_at",
        }

        queue = JobQueue(repo)
        manager = JobManager(repo)
        repo.create_tenant_repository(tenant["id"], "acme/leak-test", verification_status="verified")  # F-1: worker re-checks ownership
        job, _ = queue.enqueue_job(
            repo_slug="acme/leak-test",
            old_spec_source="https://example.com/v1.json",
            new_spec_source="https://example.com/v2.json",
            tenant_id=tenant["id"],
            installation_id="31002",
        )

        repo_dir = tmp_path / "leak_repo"
        _create_mini_repo(repo_dir)
        old_spec, new_spec = _sample_spec_pair()

        def fake_post_echo_secret(self, url, headers=None, json=None, **kwargs):
            resp = MagicMock()
            resp.status_code = 401
            resp.text = f'{{"error": "Auth rejected for token {raw_secret}"}}'
            return resp

        monkeypatch.setattr(httpx.Client, "post", fake_post_echo_secret)

        def runner_echo(
            old_spec_source: str,
            new_spec_source: str,
            repo_slug: str,
            creds: ProviderCredentials | None = None,
            **kwargs,
        ) -> GitHubMigrationResult:
            run_pipeline(
                old_spec_source=old_spec,
                new_spec_source=new_spec,
                repo_path=repo_dir,
                sandbox_mode="local",
                creds=creds,
            )
            return GitHubMigrationResult(
                repo_slug=repo_slug,
                base_branch="main",
                status=GitHubRunStatus.VERIFIED_DRY_RUN,
                migration_result=MigrationResult(),
            )

        with caplog.at_level(logging.DEBUG):
            worker = MigrationWorker(
                queue=queue,
                manager=manager,
                runner=runner_echo,
                worker_id="w-leak-check",
                sandbox_mode="docker",
                vault=vault,
            )
            done = worker.process_once()

        assert done is not None
        assert done.status == JobStatus.FAILED
        assert done.error_stage == "provider_auth"
        assert done.error_message is not None
        assert raw_secret not in done.error_message
        assert "[REDACTED]" in done.error_message

        events = repo.list_job_events(job.id)
        assert len(events) >= 3
        for ev in events:
            assert raw_secret not in json.dumps(ev.details, default=str)

        captured = capsys.readouterr()
        assert raw_secret not in captured.out
        assert raw_secret not in captured.err
        assert raw_secret not in caplog.text

        # Check API endpoint response contains zero occurrences of raw_secret
        app = create_app(db=db, webhook_secret="whsec_test", api_key="api_test_key")
        with TestClient(app) as client:
            resp = client.get(
                f"/jobs/{job.id}",
                headers={"Authorization": "Bearer api_test_key"},
            )
            assert resp.status_code == 200
            assert raw_secret not in resp.text
    finally:
        db.close()


def test_tenant_without_active_key_fails_fast_and_model_allowlist_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Proof 5: Missing active BYOK key fails fast with provider_auth and ALLOWED_TENANT_MODELS is enforced."""
    monkeypatch.setenv("PATCHPR_MASTER_KEY", _make_master_key_b64())
    monkeypatch.setenv("GROQ_API_KEY", "gsk_platform_owner_should_not_run_12345")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaPlatformOwnerShouldNotRun12345678")

    vault = KeyVault()
    db = Database(db_path=tmp_path / "no_key.db")
    repo = JobRepository(db)
    repo.init_schema()

    try:
        tenant = repo.create_tenant(
            "Empty Tenant", slug="empty-tenant", github_installation_id="31003"
        )
        with pytest.raises(ValueError, match="ALLOWED_TENANT_MODELS"):
            repo.save_tenant_provider_key(
                tenant["id"],
                "groq",
                "gsk_allowed_check_1234",
                vault=vault,
                model="disallowed/evil-model",
            )
        assert "qwen/qwen3.8-27b" in ALLOWED_TENANT_MODELS["groq"]
        assert "gemini-3.8-flash" in ALLOWED_TENANT_MODELS["gemini"]

        queue = JobQueue(repo)
        manager = JobManager(repo)
        repo.create_tenant_repository(tenant["id"], "acme/no-key", verification_status="verified")  # F-1: worker re-checks ownership
        job, _ = queue.enqueue_job(
            repo_slug="acme/no-key",
            old_spec_source="https://example.com/v1.json",
            new_spec_source="https://example.com/v2.json",
            tenant_id=tenant["id"],
            installation_id="31003",
        )

        def fail_if_called(**kwargs):
            raise AssertionError("Runner must NOT be invoked when tenant has no active BYOK key")

        worker = MigrationWorker(
            queue=queue,
            manager=manager,
            runner=fail_if_called,
            worker_id="w-no-key",
            sandbox_mode="docker",
            vault=vault,
        )
        done = worker.process_once()

        assert done is not None
        assert done.id == job.id
        assert done.status == JobStatus.FAILED
        assert done.error_stage == "provider_auth"
        assert done.error_message == "No active BYOK provider key configured for tenant"
    finally:
        db.close()
