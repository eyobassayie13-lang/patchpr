"""Tests for security boundaries: path containment, symlink escape protection, subprocess secret isolation, and pipeline entry point."""

from pathlib import Path
import sys
import pytest

from patchpr.models import MigrationOutcome, MigrationResult, PatchEdit
from patchpr.patcher import apply_edits_safely, resolve_contained_path
from patchpr.pipeline import run_pipeline
from patchpr.verifier import _build_sandbox_env, verify_in_sandbox


def test_apply_edits_rejects_path_traversal_and_absolute_paths(tmp_path: Path):
    """Asserts ../escape.py and absolute paths are rejected and never written."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "target.py"
    outside_file.write_text("ORIGINAL_CONTENT", encoding="utf-8")

    escape_file = tmp_path / "escape.py"
    escape_file.write_text("SENSITIVE_SECRET", encoding="utf-8")

    edits = [
        PatchEdit(
            file_path="../escape.py",
            search_block="SENSITIVE_SECRET",
            replace_block="COMPROMISED",
        ),
        PatchEdit(
            file_path=str(outside_file),
            search_block="ORIGINAL_CONTENT",
            replace_block="COMPROMISED",
        ),
        PatchEdit(
            file_path="",
            search_block="FOO",
            replace_block="BAR",
        ),
    ]

    errors: list[str] = []
    applied = apply_edits_safely(ws, edits, strict=False, errors=errors)

    assert applied == []
    assert len(errors) == 3
    assert any("../escape.py" in e and "traversal" in e.lower() for e in errors)
    assert any(str(outside_file) in e and "absolute" in e.lower() for e in errors)
    assert any("empty" in e.lower() for e in errors)

    # Verify outside files were NEVER touched
    assert escape_file.read_text(encoding="utf-8") == "SENSITIVE_SECRET"
    assert outside_file.read_text(encoding="utf-8") == "ORIGINAL_CONTENT"

    # Strict mode should raise ValueError
    with pytest.raises(ValueError, match="(?i)traversal"):
        apply_edits_safely(ws, [edits[0]], strict=True)

    with pytest.raises(ValueError, match="(?i)absolute"):
        apply_edits_safely(ws, [edits[1]], strict=True)


def test_apply_edits_rejects_symlink_escape(tmp_path: Path):
    """Creates a symlink inside workspace pointing to a file outside workspace;
    asserts apply_edits_safely() rejects it and leaves the outside file untouched.
    """
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside_dir = tmp_path / "host_secrets"
    outside_dir.mkdir()
    secret_file = outside_dir / "id_rsa"
    secret_file.write_text("HOST_PRIVATE_KEY_UNTOUCHED", encoding="utf-8")

    symlink_file = ws / "escaped_link.txt"
    symlink_file.symlink_to(secret_file)

    edit = PatchEdit(
        file_path="escaped_link.txt",
        search_block="HOST_PRIVATE_KEY_UNTOUCHED",
        replace_block="EXFILTRATED",
    )

    errors: list[str] = []
    applied = apply_edits_safely(ws, [edit], strict=False, errors=errors)

    assert applied == []
    assert len(errors) == 1
    assert "escapes workspace" in errors[0].lower() or "unsafe" in errors[0].lower()

    # Outside secret file must remain intact
    assert secret_file.read_text(encoding="utf-8") == "HOST_PRIVATE_KEY_UNTOUCHED"

    # In strict mode, must raise ValueError
    with pytest.raises(ValueError, match="(?i)escape"):
        apply_edits_safely(ws, [edit], strict=True)


def test_verifier_subprocess_strips_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Sets GROQ_API_KEY, GEMINI_API_KEY, GITHUB_TOKEN, and DATABASE_URL in parent env;
    runs sandbox test asserting none of those secrets exist in os.environ inside the child process.
    """
    monkeypatch.setenv("GROQ_API_KEY", "gsk_super_secret_groq_key_999")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSySecretGeminiKey123")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret_github_token_abc")
    monkeypatch.setenv("DATABASE_URL", "postgresql://admin:secretpass@db.example.com/prod")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-super-secret-openai-key")
    monkeypatch.setenv("CUSTOM_HOST_SECRET", "arbitrary_secret_value")

    # 1. Directly test _build_sandbox_env
    sandboxed_env = _build_sandbox_env(working_dir=tmp_path)
    assert "GROQ_API_KEY" not in sandboxed_env
    assert "GEMINI_API_KEY" not in sandboxed_env
    assert "GITHUB_TOKEN" not in sandboxed_env
    assert "DATABASE_URL" not in sandboxed_env
    assert "OPENAI_API_KEY" not in sandboxed_env
    assert "CUSTOM_HOST_SECRET" not in sandboxed_env
    assert "PATH" in sandboxed_env

    # 2. Run real subprocess in verify_in_sandbox to assert the child process cannot read any of them
    repo = tmp_path / "repo"
    repo.mkdir()
    test_file = repo / "test_secrets.py"
    test_file.write_text(
        """import os
for secret in ("GROQ_API_KEY", "GEMINI_API_KEY", "GITHUB_TOKEN", "DATABASE_URL", "OPENAI_API_KEY", "CUSTOM_HOST_SECRET"):
    assert secret not in os.environ, f"Secret leaked to child subprocess: {secret}={os.environ[secret]}"
print("SECRETS_SAFELY_STRIPPED")
""",
        encoding="utf-8",
    )

    test_cmd = f"{sys.executable} test_secrets.py"
    result = verify_in_sandbox(
        repo_path=repo,
        edits=[],
        test_cmd=test_cmd,
    )
    assert result.verification_passed is True
    assert "SECRETS_SAFELY_STRIPPED" in result.verification_output


def test_programmatic_pipeline_entrypoint(tmp_path: Path):
    """Invokes patchpr.pipeline.run_pipeline directly and verifies it returns a valid MigrationResult."""
    repo = tmp_path / "client_repo"
    repo.mkdir()
    main_py = repo / "main.py"
    main_py.write_text("print('hello')", encoding="utf-8")

    # Up-to-date specs: should return 0 breaking changes and verification_passed=True
    old_spec = """
openapi: 3.0.3
info:
  title: Test API
  version: 1.0.0
paths:
  /users:
    get:
      responses:
        '200':
          description: OK
"""
    new_spec = old_spec

    result = run_pipeline(
        old_spec_source=old_spec,
        new_spec_source=new_spec,
        repo_path=repo,
    )

    assert isinstance(result, MigrationResult)
    assert result.changes == []
    assert result.outcome == MigrationOutcome.NO_CHANGES
    assert result.verification_passed is False
    assert result.targets_found == 0
    assert result.edits_applied == []
    assert result.old_spec_sha256 is not None and len(result.old_spec_sha256) == 64
    assert result.new_spec_sha256 == result.old_spec_sha256
