"""Phase 1 regression tests for the AI retry context (finding 8 and regex bug N1).

On 5c4c198 a failing traceback that mentioned settings.py caused the whole file, including
hard-coded passwords and API keys, to be pasted into the prompt sent to the AI provider,
with no size limit; and 'secrets.json' was matched as 'secrets.js' and silently skipped.
"""

from pathlib import Path

from patchpr.models import BreakingChange, ChangeType, CodeTarget, PatchBatch, PatchEdit
from patchpr.verifier import (
    MAX_REFERENCED_FILE_CHARS,
    MAX_REFERENCED_TOTAL_CHARS,
    _extract_referenced_repo_files,
    verify_in_sandbox,
)

FAKE_PASSWORD = "Hunter2-db-password-p1"
FAKE_GROQ_KEY = "gsk_" + "A1b2C3d4" * 7


def test_retry_context_excludes_sensitive_files_and_caps_size(tmp_path: Path):
    """End-to-end: the retry prompt must not contain secrets from a file named in a traceback."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "settings.py").write_text(
        f'DB_PASSWORD = "{FAKE_PASSWORD}"\n'
        f'GROQ_API_KEY = "{FAKE_GROQ_KEY}"\n'
        "def check():\n"
        "    raise ValueError('settings check failed')\n",
        encoding="utf-8",
    )
    (repo_dir / "client.py").write_text(
        "def compute(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    (repo_dir / "tests").mkdir()
    (repo_dir / "tests" / "test_calc.py").write_text(
        "import settings\nfrom client import compute\n\n"
        "def test_compute():\n"
        "    settings.check()\n"
        "    assert compute(2, 3) == 5\n",
        encoding="utf-8",
    )

    change = BreakingChange(
        change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/compute", summary="x"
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
    prompts: list[str] = []

    def generator(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        return PatchBatch(
            edits=[
                PatchEdit(
                    file_path="client.py",
                    search_block="    return a + b",
                    replace_block="    return b + a",
                    rationale="retry",
                )
            ]
        )

    verify_in_sandbox(
        repo_path=repo_dir,
        edits=[PatchEdit(file_path="client.py", search_block="return a + b", replace_block="return a + b  # v2")],
        client=generator,
        changes=[change],
        targets=[target],
        max_retries=1,
        sandbox_mode="local",
    )

    assert prompts, "the failing test should have triggered a retry prompt"
    retry_prompt = prompts[-1]
    assert "settings check failed" in retry_prompt  # the failure itself is still reported
    assert FAKE_PASSWORD not in retry_prompt
    assert FAKE_GROQ_KEY not in retry_prompt
    assert "--- Content of 'settings.py' ---" not in retry_prompt


def test_extract_skips_sensitive_names_and_caps_sizes(tmp_path: Path):
    for name in (
        "settings.py",
        "local_settings.py",
        "secrets.json",
        "credentials.py",
        "api_keys.py",
        "auth_token.ts",
        ".env.js",
    ):
        (tmp_path / name).write_text(f'VALUE = "{FAKE_PASSWORD}"\n', encoding="utf-8")
    (tmp_path / "huge.py").write_text("x = 1\n" * 10_000, encoding="utf-8")
    for i in range(10):
        (tmp_path / f"mod{i}.py").write_text(f"# module {i}\n" + "y = 2\n" * 3000, encoding="utf-8")

    error_text = (
        "settings.py local_settings.py secrets.json credentials.py api_keys.py auth_token.ts .env.js "
        "huge.py " + " ".join(f"mod{i}.py" for i in range(10))
    )
    found = _extract_referenced_repo_files(error_text, tmp_path)

    assert not {
        "settings.py",
        "local_settings.py",
        "secrets.json",
        "credentials.py",
        "api_keys.py",
        "auth_token.ts",
        ".env.js",
    } & set(found)
    assert all(FAKE_PASSWORD not in v for v in found.values())
    assert "huge.py" in found
    assert len(found["huge.py"]) <= MAX_REFERENCED_FILE_CHARS + 64
    assert "truncated" in found["huge.py"]
    assert sum(len(v) for v in found.values()) <= MAX_REFERENCED_TOTAL_CHARS


def test_extract_referenced_json_not_misparsed_as_js(tmp_path: Path):
    (tmp_path / "schema.json").write_text('{"type": "object"}', encoding="utf-8")
    (tmp_path / "app.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (tmp_path / "app.jsx").write_text("export const A = () => null;\n", encoding="utf-8")

    found = _extract_referenced_repo_files(
        "Error in schema.json:1 while loading app.jsx:1 and app.js:1", tmp_path
    )
    assert set(found) == {"schema.json", "app.js", "app.jsx"}
    # The json file is matched as json, not truncated to a nonexistent 'schema.js'.
    assert "schema.js" not in found


def test_retry_context_redacts_secret_assignments(tmp_path: Path):
    (tmp_path / "db_client.py").write_text(
        "import os\n"
        f'password = "{FAKE_PASSWORD}"\n'
        f"config = {{'api_key': '{FAKE_GROQ_KEY}', 'host': 'db.internal'}}\n"
        'name = "keep-me"\n'
        "def connect():\n"
        "    raise RuntimeError('boom')\n",
        encoding="utf-8",
    )
    found = _extract_referenced_repo_files('File "db_client.py", line 6, in connect', tmp_path)
    text = found["db_client.py"]
    assert FAKE_PASSWORD not in text
    assert FAKE_GROQ_KEY not in text
    assert "[REDACTED]" in text
    assert 'name = "keep-me"' in text
    assert "'host': 'db.internal'" in text
