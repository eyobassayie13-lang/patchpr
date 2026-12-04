"""Offline tests for the Companion GitHub Action (action.yml & action_entrypoint.py)."""

import json
import os
from pathlib import Path
import shlex
import subprocess
from unittest.mock import patch

import yaml

from patchpr.integrations.github import action_entrypoint
from patchpr.models import PatchEdit
from patchpr.verifier import detect_test_command, detect_verifiers


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _create_client_repo_with_bare_remote(tmp_path: Path) -> tuple[Path, Path]:
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)

    repo = tmp_path / "client_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Dev")
    _git(repo, "config", "user.email", "dev@example.com")

    old_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Users API", "version": "1.0.0"},
        "paths": {
            "/users": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"fullName": {"type": "string"}},
                                    "required": ["fullName"],
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    new_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Users API", "version": "2.0.0"},
        "paths": {
            "/users": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "fullName": {"type": "string"},
                                        "orgId": {"type": "string"},
                                    },
                                    "required": ["fullName", "orgId"],
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    (repo / "old_spec.json").write_text(json.dumps(old_spec), encoding="utf-8")
    (repo / "new_spec.json").write_text(json.dumps(new_spec), encoding="utf-8")

    (repo / "client.py").write_text(
        "import os\n"
        "import httpx\n\n"
        "def create_user(name: str):\n"
        '    assert "GITHUB_TOKEN" not in os.environ\n'
        '    return httpx.post("https://api.example.com/users", json={"fullName": name})\n',
        encoding="utf-8",
    )
    (repo / "test_client.py").write_text(
        "from unittest.mock import patch\n"
        "from client import create_user\n\n"
        "def test_create_user():\n"
        '    with patch("client.httpx.post", return_value="ok") as mock_post:\n'
        '        res = create_user("Ada")\n'
        '    assert res == "ok"\n'
        "    payload = mock_post.call_args.kwargs['json']\n"
        '    assert payload["fullName"] == "Ada"\n',
        encoding="utf-8",
    )

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")
    _git(repo, "remote", "add", "origin", str(bare))
    _git(repo, "push", "-u", "origin", "main")
    return bare, repo


def _parse_github_output(path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k] = v
    return parsed


def test_action_yml_valid_schema_and_no_shell_injection():
    action_file = Path(__file__).resolve().parent.parent / "action.yml"
    assert action_file.is_file()
    data = yaml.safe_load(action_file.read_text(encoding="utf-8"))

    assert data["name"].startswith("PatchPR")
    assert data["description"]
    assert data["branding"]["icon"] == "git-pull-request"

    required_inputs = {"old-spec", "new-spec"}
    optional_inputs = {
        "working-directory",
        "test-cmd",
        "provider",
        "model",
        "base-branch",
        "open-pr",
        "dry-run",
        "github-token",
    }
    assert required_inputs | optional_inputs <= set(data["inputs"].keys())
    for key in required_inputs:
        assert data["inputs"][key]["required"] is True

    expected_outputs = {
        "outcome",
        "changes-count",
        "edits-applied",
        "pr-url",
        "pr-number",
        "migration-branch",
    }
    assert expected_outputs <= set(data["outputs"].keys())

    runs = data["runs"]
    assert runs["using"] == "composite"
    steps = runs["steps"]
    assert len(steps) == 3

    for step in steps:
        assert step["shell"] == "bash"
        assert "${{" not in step["run"], f"Disallowed expression interpolation in run block: {step['run']}"

    assert "PATCHPR_TARGET_PYTHON" in steps[0]["run"]
    assert "[gemini]" in steps[1]["run"]
    assert "patchpr.integrations.github.action_entrypoint" in steps[2]["run"]
    step3_env = steps[2]["env"]
    assert step3_env["INPUT_OLD_SPEC"] == "${{ inputs.old-spec }}"
    assert step3_env["INPUT_NEW_SPEC"] == "${{ inputs.new-spec }}"
    assert step3_env["INPUT_GITHUB_TOKEN"] == "${{ inputs.github-token }}"


def test_verifier_uses_patchpr_target_python_when_set(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "test_sample.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    custom_py = tmp_path / "bin with space" / "python"
    custom_py.parent.mkdir(parents=True)
    custom_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    custom_py.chmod(0o755)

    monkeypatch.setenv("PATCHPR_TARGET_PYTHON", str(custom_py))
    cmd = detect_test_command(project, sandbox_mode="local")
    assert cmd == f"{shlex.quote(str(custom_py))} -m pytest"

    # When PATCHPR_TARGET_PYTHON is unset, repo-local .venv/bin/python is selected
    # even when sandbox_path is a clean copy excluding .venv.
    monkeypatch.delenv("PATCHPR_TARGET_PYTHON", raising=False)
    repo_venv_py = project / ".venv" / "bin" / "python"
    repo_venv_py.parent.mkdir(parents=True)
    repo_venv_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    repo_venv_py.chmod(0o755)

    sandbox_copy = tmp_path / "sandbox_copy"
    sandbox_copy.mkdir()
    (sandbox_copy / "test_sample.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    verifiers = detect_verifiers(sandbox_copy, sandbox_mode="local", repo_path=project)
    assert verifiers == [(".", sandbox_copy, f"{shlex.quote(str(repo_venv_py))} -m pytest")]


def test_action_entrypoint_verified_pr_creation_and_outputs(tmp_path, monkeypatch):
    bare, repo = _create_client_repo_with_bare_remote(tmp_path)
    output_file = tmp_path / "github_output.txt"
    summary_file = tmp_path / "github_summary.md"

    valid_edit = PatchEdit(
        file_path="client.py",
        search_block='    return httpx.post("https://api.example.com/users", json={"fullName": name})',
        replace_block='    return httpx.post("https://api.example.com/users", json={"fullName": name, "orgId": "default"})',
        rationale="Include newly required orgId field",
    )

    seen_tokens_during_patch: list[str | None] = []

    def fake_generate_patches(*args, **kwargs):
        seen_tokens_during_patch.append(os.environ.get("GITHUB_TOKEN"))
        seen_tokens_during_patch.append(os.environ.get("INPUT_GITHUB_TOKEN"))
        return [valid_edit]

    monkeypatch.setenv("GROQ_API_KEY", "gsk_action_secret_999")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_action_secret_token_123")
    monkeypatch.setenv("INPUT_GITHUB_TOKEN", "ghp_action_secret_token_123")
    monkeypatch.setenv("INPUT_OLD_SPEC", str(repo / "old_spec.json"))
    monkeypatch.setenv("INPUT_NEW_SPEC", str(repo / "new_spec.json"))
    monkeypatch.setenv("INPUT_WORKING_DIRECTORY", str(repo))
    monkeypatch.setenv("INPUT_OPEN_PR", "true")
    monkeypatch.setenv("INPUT_DRY_RUN", "false")
    monkeypatch.setenv("INPUT_BASE_BRANCH", "main")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widgets")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    with (
        patch("patchpr.pipeline.generate_patches", side_effect=fake_generate_patches),
        patch("patchpr.integrations.github.client.GitHubClient.list_pull_requests", return_value=[]),
        patch(
            "patchpr.integrations.github.client.GitHubClient.create_pull_request",
            return_value={"number": 42, "html_url": "https://github.com/acme/widgets/pull/42"},
        ) as mock_create_pr,
    ):
        exit_code = action_entrypoint.main()

    assert exit_code == 0
    assert seen_tokens_during_patch == [None, None]
    assert mock_create_pr.called

    # Bare remote received patchpr migration branch and local repo was restored cleanly to main.
    remote_heads = subprocess.run(
        ["git", "--git-dir", str(bare), "for-each-ref", "--format=%(refname:short)", "refs/heads"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    migration_branches = [b for b in remote_heads if b.startswith("patchpr/api-migration-")]
    assert len(migration_branches) == 1
    assert _git(repo, "symbolic-ref", "--short", "HEAD") == "main"
    assert _git(repo, "status", "--porcelain") == ""

    outputs = _parse_github_output(output_file)
    assert outputs["outcome"] == "PR_CREATED"
    assert outputs["changes-count"] == "1"
    assert outputs["edits-applied"] == "1"
    assert outputs["pr-url"] == "https://github.com/acme/widgets/pull/42"
    assert outputs["pr-number"] == "42"
    assert outputs["migration-branch"] == migration_branches[0]

    summary = summary_file.read_text(encoding="utf-8")
    assert "PR_CREATED" in summary
    assert "https://github.com/acme/widgets/pull/42" in summary
    assert "orgId" in summary
    assert "ghp_action_secret_token_123" not in summary
    assert "gsk_action_secret_999" not in summary


def test_action_entrypoint_failed_verification_skips_push_and_pr(tmp_path, monkeypatch):
    bare, repo = _create_client_repo_with_bare_remote(tmp_path)
    output_file = tmp_path / "github_output.txt"
    summary_file = tmp_path / "github_summary.md"

    breaking_edit = PatchEdit(
        file_path="client.py",
        search_block='    return httpx.post("https://api.example.com/users", json={"fullName": name})',
        replace_block='    raise RuntimeError("broken edit")',
        rationale="Intentionally broken patch to fail tests",
    )

    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_key")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test_token")
    monkeypatch.setenv("INPUT_OLD_SPEC", str(repo / "old_spec.json"))
    monkeypatch.setenv("INPUT_NEW_SPEC", str(repo / "new_spec.json"))
    monkeypatch.setenv("INPUT_WORKING_DIRECTORY", str(repo))
    monkeypatch.setenv("INPUT_OPEN_PR", "true")
    monkeypatch.setenv("INPUT_DRY_RUN", "false")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widgets")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    with (
        patch("patchpr.pipeline.generate_patches", return_value=[breaking_edit]),
        patch("patchpr.verifier.generate_patches", return_value=[breaking_edit]),
        patch("patchpr.integrations.github.action_entrypoint.prepare_and_push_migration_branch") as mock_push,
        patch("patchpr.integrations.github.action_entrypoint.create_or_find_pull_request") as mock_pr,
    ):
        exit_code = action_entrypoint.main()

    assert exit_code == 1
    assert not mock_push.called
    assert not mock_pr.called
    assert _git(repo, "status", "--porcelain") == ""

    remote_heads = subprocess.run(
        ["git", "--git-dir", str(bare), "for-each-ref", "--format=%(refname:short)", "refs/heads"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert remote_heads == ["main"]

    outputs = _parse_github_output(output_file)
    assert outputs["outcome"] == "VERIFICATION_FAILED"
    assert outputs["pr-url"] == ""
    assert outputs["migration-branch"] == ""


def test_action_entrypoint_dry_run_skips_push_and_pr(tmp_path, monkeypatch):
    bare, repo = _create_client_repo_with_bare_remote(tmp_path)
    output_file = tmp_path / "github_output.txt"
    summary_file = tmp_path / "github_summary.md"

    valid_edit = PatchEdit(
        file_path="client.py",
        search_block='    return httpx.post("https://api.example.com/users", json={"fullName": name})',
        replace_block='    return httpx.post("https://api.example.com/users", json={"fullName": name, "orgId": "default"})',
        rationale="Include newly required orgId field",
    )

    monkeypatch.setenv("GEMINI_API_KEY", "AIza_test_key")
    monkeypatch.setenv("INPUT_OLD_SPEC", str(repo / "old_spec.json"))
    monkeypatch.setenv("INPUT_NEW_SPEC", str(repo / "new_spec.json"))
    monkeypatch.setenv("INPUT_WORKING_DIRECTORY", str(repo))
    monkeypatch.setenv("INPUT_OPEN_PR", "true")
    monkeypatch.setenv("INPUT_DRY_RUN", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/widgets")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    with (
        patch("patchpr.pipeline.generate_patches", return_value=[valid_edit]),
        patch("patchpr.integrations.github.action_entrypoint.prepare_and_push_migration_branch") as mock_push,
        patch("patchpr.integrations.github.action_entrypoint.create_or_find_pull_request") as mock_pr,
    ):
        exit_code = action_entrypoint.main()

    assert exit_code == 0
    assert not mock_push.called
    assert not mock_pr.called
    assert _git(repo, "status", "--porcelain") == ""

    remote_heads = subprocess.run(
        ["git", "--git-dir", str(bare), "for-each-ref", "--format=%(refname:short)", "refs/heads"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert remote_heads == ["main"]

    outputs = _parse_github_output(output_file)
    assert outputs["outcome"] == "VERIFIED"
    assert outputs["changes-count"] == "1"
    assert outputs["edits-applied"] == "1"
    assert outputs["pr-url"] == ""
    assert outputs["migration-branch"] == ""
    assert "Verified Diff" in summary_file.read_text(encoding="utf-8")
