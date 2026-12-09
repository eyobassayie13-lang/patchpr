"""GitHub Action outcome -> exit code (audit F9).

On f548db7 the Action exited 0 for NO_IMPACT (breaking API change, no affected code located),
so the workflow went green although nothing was migrated. The process-level tests run the
real entry point (`python -m patchpr.integrations.github.action_entrypoint`) as action.yml does.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

import patchpr
from patchpr import cli
from patchpr.integrations.github import action_entrypoint
from patchpr.models import MigrationOutcome, PatchEdit

REPO_ROOT = Path(patchpr.__file__).resolve().parent.parent

OLD_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Users API", "version": "1"},
    "paths": {
        "/users": {
            "post": {
                "requestBody": {"required": True, "content": {"application/json": {"schema": {
                    "type": "object", "properties": {"fullName": {"type": "string"}}, "required": ["fullName"],
                }}}},
                "responses": {"200": {"description": "ok"}},
            }
        }
    },
}
NEW_SPEC = json.loads(json.dumps(OLD_SPEC))
_schema = NEW_SPEC["paths"]["/users"]["post"]["requestBody"]["content"]["application/json"]["schema"]
_schema["properties"]["orgId"] = {"type": "string"}
_schema["required"] = ["fullName", "orgId"]

CLIENT_USING_USERS = (
    "import httpx\n\n"
    "def create_user(name: str):\n"
    '    return httpx.post("https://api.example.com/users", json={"fullName": name})\n'
)
CLIENT_UNRELATED = "def add(a: int, b: int) -> int:\n    return a + b\n"
TEST_SRC = "def test_ok():\n    assert True\n"


def _repo(tmp_path: Path, client_src: str, new_spec: dict = NEW_SPEC) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "old.json").write_text(json.dumps(OLD_SPEC), encoding="utf-8")
    (repo / "new.json").write_text(json.dumps(new_spec), encoding="utf-8")
    (repo / "client.py").write_text(client_src, encoding="utf-8")
    (repo / "test_client.py").write_text(TEST_SRC, encoding="utf-8")
    return repo


def _action_env(repo: Path, tmp_path: Path, **inputs: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("INPUT_", "GITHUB_"))}
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "PATCHPR_BASE_URL", "OPENAI_BASE_URL"):
        env.pop(key, None)
    env.update({
        "PYTHONPATH": str(REPO_ROOT),
        "PYTHON_DOTENV_DISABLED": "1",
        "INPUT_OLD_SPEC": str(repo / "old.json"),
        "INPUT_NEW_SPEC": str(repo / "new.json"),
        "INPUT_WORKING_DIRECTORY": str(repo),
        "INPUT_OPEN_PR": "false",
        "GITHUB_OUTPUT": str(tmp_path / "out.txt"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
    })
    env.update({f"INPUT_{k.upper()}": v for k, v in inputs.items()})
    return env


def _run_entrypoint(env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "patchpr.integrations.github.action_entrypoint"],
        env=env, cwd=cwd, capture_output=True, text=True, timeout=180, check=False,
    )


def _outputs(tmp_path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in (tmp_path / "out.txt").read_text().splitlines() if "=" in line)


def test_no_impact_fails_by_default_with_clear_message(tmp_path: Path):
    repo = _repo(tmp_path, CLIENT_UNRELATED)
    proc = _run_entrypoint(_action_env(repo, tmp_path), cwd=repo)

    assert proc.returncode == 4, proc.stdout + proc.stderr
    assert _outputs(tmp_path)["outcome"] == "NO_IMPACT"
    assert "::error::" in proc.stderr
    assert "could not locate any affected code" in proc.stderr


def test_no_impact_succeeds_only_with_explicit_opt_in(tmp_path: Path):
    repo = _repo(tmp_path, CLIENT_UNRELATED)
    proc = _run_entrypoint(_action_env(repo, tmp_path, allow_no_impact="true"), cwd=repo)

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _outputs(tmp_path)["outcome"] == "NO_IMPACT"
    assert "::warning::" in proc.stderr  # still visible in the workflow log


def test_no_changes_succeeds_and_is_distinct_from_no_impact(tmp_path: Path):
    repo = _repo(tmp_path, CLIENT_UNRELATED, new_spec=OLD_SPEC)
    proc = _run_entrypoint(_action_env(repo, tmp_path), cwd=repo)

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _outputs(tmp_path)["outcome"] == "NO_CHANGES"
    assert "could not locate any affected code" not in proc.stderr


def test_invalid_input_fails(tmp_path: Path):
    repo = _repo(tmp_path, CLIENT_UNRELATED)
    proc = _run_entrypoint(_action_env(repo, tmp_path, allow_no_impact="maybe"), cwd=repo)
    assert proc.returncode == 1
    assert _outputs(tmp_path)["outcome"] == "FAILED"


def _set_env(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> None:
    for key in list(os.environ):
        if key.startswith(("INPUT_", "GITHUB_")):
            monkeypatch.delenv(key)
    for key, value in env.items():
        monkeypatch.setenv(key, value)


def test_verified_dry_run_succeeds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = _repo(tmp_path, CLIENT_USING_USERS)
    _set_env(monkeypatch, _action_env(repo, tmp_path, dry_run="true"))
    edit = PatchEdit(
        file_path="client.py",
        search_block='json={"fullName": name})',
        replace_block='json={"fullName": name, "orgId": "default"})',
    )
    with patch("patchpr.pipeline.generate_patches", return_value=[edit]):
        code = action_entrypoint.main()
    assert _outputs(tmp_path)["outcome"] == "VERIFIED"
    assert code == 0


def test_needs_review_fails_with_review_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = _repo(tmp_path, CLIENT_USING_USERS)
    _set_env(monkeypatch, _action_env(repo, tmp_path, dry_run="true"))
    with patch("patchpr.pipeline.generate_patches", return_value=[]):  # nothing migrated
        code = action_entrypoint.main()
    assert _outputs(tmp_path)["outcome"] == "NEEDS_REVIEW"
    assert code == 3


@pytest.mark.parametrize("outcome", list(MigrationOutcome))
def test_action_and_cli_exit_codes_agree(outcome: MigrationOutcome):
    assert action_entrypoint.action_exit_code(outcome.name, error=False) == cli.migration_exit_code(outcome)


def test_action_specific_outcomes():
    assert action_entrypoint.action_exit_code("PR_CREATED", error=False) == 0
    for failed in ("VERIFIED_PUSH_FAILED", "PUSHED_PR_FAILED", "FAILED"):
        assert action_entrypoint.action_exit_code(failed, error=False) == 1
    assert action_entrypoint.action_exit_code("VERIFIED", error=True) == 1
    assert action_entrypoint.action_exit_code("NO_IMPACT", error=False, allow_no_impact=True) == 0
