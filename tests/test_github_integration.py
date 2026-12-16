"""Offline integration and security tests for GitHub PR Automator (Milestone 2B)."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt
import pytest

from patchpr.integrations.github.client import (
    GitHubAppAuth,
    GitHubClient,
    redact_secret,
)
from patchpr.integrations.github.clone import clone_workspace
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.models import GitHubMigrationResult, GitHubRunStatus, PatchEdit
from patchpr.verifier import _build_sandbox_env, verify_in_sandbox

# Phase 4: fixture moves carry a matching operationId, so the /v1 -> /v2 move is deterministic
# (inferred moves now require review; these tests exercise PR/worker paths, not inference).

OLD_SPEC = """
openapi: 3.0.3
info:
  title: Test API
  version: 1.0.0
paths:
  /v1/users:
    get:
      operationId: listUsers
      responses:
        '200':
          description: OK
"""

NEW_SPEC = """
openapi: 3.0.3
info:
  title: Test API
  version: 2.0.0
paths:
  /v2/users:
    get:
      operationId: listUsers
      responses:
        '200':
          description: OK
"""


def generate_rsa_key_pem() -> tuple[bytes, bytes]:
    """Generates an ephemeral RSA private key and public key in PEM format."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def create_test_git_repo(tmp_path: Path, test_passes: bool = True) -> tuple[Path, Path, str]:
    """Creates a local bare git repo and seeds it with an initial commit.

    Returns:
        (bare_repo_path, seed_worktree_path, seed_head_sha)
    """
    bare_path = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare_path)], check=True, capture_output=True)

    seed_path = tmp_path / "seed"
    seed_path.mkdir()
    subprocess.run(["git", "init", str(seed_path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_path), "config", "user.name", "Seeder"], check=True)
    subprocess.run(["git", "-C", str(seed_path), "config", "user.email", "seed@example.com"], check=True)

    client_file = seed_path / "client.py"
    client_file.write_text(
        'import requests\n\ndef get_users():\n    return requests.get("https://api.example.com/v1/users")\n',
        encoding="utf-8",
    )

    test_file = seed_path / "test_client.py"
    if test_passes:
        test_file.write_text(
            'from client import get_users\n\ndef test_users():\n    assert callable(get_users)\n',
            encoding="utf-8",
        )
    else:
        test_file.write_text(
            'from client import get_users\n\ndef test_users():\n    assert False, "Verification deliberately failed"\n',
            encoding="utf-8",
        )

    subprocess.run(["git", "-C", str(seed_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(seed_path), "commit", "-m", "Initial commit"], check=True)
    subprocess.run(["git", "-C", str(seed_path), "branch", "-M", "master"], check=True)
    subprocess.run(["git", "-C", str(seed_path), "remote", "add", "origin", str(bare_path)], check=True)
    subprocess.run(["git", "-C", str(seed_path), "push", "-u", "origin", "master"], check=True, capture_output=True)

    res = subprocess.run(["git", "-C", str(seed_path), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    seed_head_sha = res.stdout.strip()

    return bare_path, seed_path, seed_head_sha


def test_github_app_jwt_generation_and_token_exchange():
    """Verifies RS256 JWT claims (iss, iat, exp) and installation token exchange."""
    priv_pem, pub_pem = generate_rsa_key_pem()
    app_id = 98765
    installation_id = 123456

    auth = GitHubAppAuth(app_id=app_id, private_key_pem=priv_pem)
    jwt_token = auth.create_jwt(expiration_seconds=300)

    # Decode without verification to inspect claims
    payload = jwt.decode(jwt_token, options={"verify_signature": False})
    assert payload["iss"] == "98765"
    assert payload["exp"] - payload["iat"] == 360  # 300s + 60s iat drift margin

    # Verify signature with the public key
    decoded_verified = jwt.decode(jwt_token, pub_pem, algorithms=["RS256"])
    assert decoded_verified["iss"] == "98765"

    # Mock token exchange HTTP request
    mock_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        mock_requests.append(request)
        if request.url.path == f"/app/installations/{installation_id}/access_tokens":
            assert request.headers["Authorization"].startswith("Bearer ey")
            assert request.headers["Accept"] == "application/vnd.github+json"
            assert request.headers["X-GitHub-Api-Version"] == "2022-11-28"
            return httpx.Response(
                201,
                json={"token": "ghs_mocked_installation_token_xyz", "expires_at": "2026-11-26T02:00:00Z"},
            )
        return httpx.Response(404, json={"message": "Not Found"})

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    token = auth.get_installation_access_token(installation_id=installation_id, client=mock_client)
    assert token == "ghs_mocked_installation_token_xyz"
    assert len(mock_requests) == 1


def test_end_to_end_verified_pr_creation(tmp_path: Path):
    """Verifies clone, base SHA recording, run_pipeline() verification, branch push

    to bare repo (asserting base branch untouched and migration branch pushed!),
    .git/config contains NO token, and exact PR creation payload.
    """
    bare_path, _, seed_head_sha = create_test_git_repo(tmp_path, test_passes=True)

    pr_calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/acme/sample-repo/pulls":
            if request.method == "GET":
                return httpx.Response(200, json=[])
            if request.method == "POST":
                payload = json.loads(request.content.decode("utf-8"))
                pr_calls.append(payload)
                return httpx.Response(
                    201,
                    json={"number": 42, "html_url": "https://github.com/acme/sample-repo/pull/42"},
                )
        return httpx.Response(404, json={"message": "Not Found"})

    mock_client = GitHubClient(
        token="ghs_super_secret_token_12345",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )

    mock_edits = [
        PatchEdit(
            file_path="client.py",
            search_block='    return requests.get("https://api.example.com/v1/users")',
            replace_block='    return requests.get("https://api.example.com/v2/users")',
        )
    ]

    with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
        result = run_github_pr_migration(
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            repo_slug="acme/sample-repo",
            token="ghs_super_secret_token_12345",
            base_branch="master",
            test_cmd=f"{sys.executable} -m pytest",
            clone_url_override=str(bare_path),
            client=mock_client,
            sandbox_mode="local",
        )

    # 1. Assert overall result status and data
    assert result.status == GitHubRunStatus.PR_CREATED
    assert result.pr_url == "https://github.com/acme/sample-repo/pull/42"
    assert result.pr_number == 42
    assert result.base_commit_sha == seed_head_sha
    assert result.migration_branch is not None
    assert result.migration_branch.startswith("patchpr/api-migration-")

    # 2. Inspect the bare repository: master must be UNTOUCHED, migration branch pushed
    master_sha = subprocess.run(
        ["git", "-C", str(bare_path), "rev-parse", "master"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert master_sha == seed_head_sha

    mig_sha = subprocess.run(
        ["git", "-C", str(bare_path), "rev-parse", result.migration_branch],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert mig_sha != seed_head_sha

    # 3. Assert PR creation payload details
    assert len(pr_calls) == 1
    pr_payload = pr_calls[0]
    assert pr_payload["head"] == result.migration_branch
    assert pr_payload["base"] == "master"
    assert "Detected Breaking Changes" in pr_payload["body"]
    assert "client.py" in pr_payload["body"]
    assert "Passed ✅" in pr_payload["body"]
    assert "ghs_super_secret_token_12345" not in pr_payload["body"]


def _run_failing_repo(tmp_path: Path, **kwargs):
    bare_path, _, seed_head_sha = create_test_git_repo(tmp_path, test_passes=False)
    pr_calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/failing-repo/pulls":
            if request.method == "POST":
                pr_calls.append(json.loads(request.content.decode("utf-8")))
                return httpx.Response(201, json={"number": 7, "html_url": "https://github.com/acme/failing-repo/pull/7"})
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    mock_client = GitHubClient(
        token="ghs_secret_tok",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    mock_edits = [
        PatchEdit(
            file_path="client.py",
            search_block='    return requests.get("https://api.example.com/v1/users")',
            replace_block='    return requests.get("https://api.example.com/v2/users")',
            rationale="Move the users call to /v2/users",
        )
    ]
    with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
        result = run_github_pr_migration(
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            repo_slug="acme/failing-repo",
            token="ghs_secret_tok",
            base_branch="master",
            test_cmd=f"{sys.executable} -m pytest",
            clone_url_override=str(bare_path),
            client=mock_client,
            sandbox_mode="local",
            **kwargs,
        )
    branches = subprocess.run(
        ["git", "-C", str(bare_path), "branch", "--list", "patchpr/*"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    return result, pr_calls, branches


def test_failed_verification_opens_only_a_draft_pr(tmp_path: Path):
    """Phase: verification failed with an applied edit -> NEEDS_REVIEW plus a GitHub *draft* PR.

    (Previously: zero branches and zero PRs. Unverified work is now reviewable as a draft; it is
    never a ready PR, never PR_CREATED, and never on a patchpr/api-migration-* branch.)
    """
    result, pr_calls, branches = _run_failing_repo(tmp_path)

    assert result.status == GitHubRunStatus.NEEDS_REVIEW
    assert result.error_stage == "verification"
    assert result.is_draft is True
    assert result.pr_url == "https://github.com/acme/failing-repo/pull/7"
    assert result.migration_branch is not None and result.migration_branch.startswith("patchpr/draft-")
    assert branches == [result.migration_branch]  # no patchpr/api-migration-* branch
    # The repo's test failed before the patch too: the baseline says so honestly.
    assert result.migration_result is not None
    assert result.migration_result.baseline_verdict == "still_failing"
    assert [c.status for c in result.migration_result.baseline_checks] == ["failed"]

    assert len(pr_calls) == 1
    payload = pr_calls[0]
    assert payload["draft"] is True
    assert payload["title"].startswith("[Draft / Needs Review] fix(api):")
    assert "What's left before merging" in payload["body"]
    assert "Pre-patch baseline" in payload["body"]
    assert "ghs_secret_tok" not in payload["body"]


def test_failed_verification_without_drafts_prevents_push_and_pr(tmp_path: Path):
    """With draft PRs turned off, failed verification pushes nothing and opens no PR."""
    result, pr_calls, branches = _run_failing_repo(tmp_path, open_draft_prs=False)
    assert result.status == GitHubRunStatus.NEEDS_REVIEW
    assert result.error_stage == "verification"
    assert result.pr_url is None and result.is_draft is False
    assert branches == []
    assert pr_calls == []


def test_push_failure_and_pr_failure_are_distinct_states(tmp_path: Path):
    """Tests VERIFIED_PUSH_FAILED and PUSHED_PR_FAILED independently per ADR-003."""
    bare_path, _, _ = create_test_git_repo(tmp_path, test_passes=True)

    # Case 1: VERIFIED_PUSH_FAILED (push fails, e.g. pre-receive rejection)
    hooks_dir = bare_path / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    pre_receive = hooks_dir / "pre-receive"
    pre_receive.write_text("#!/bin/sh\necho 'Pre-receive hook rejected push' >&2\nexit 1\n", encoding="utf-8")
    pre_receive.chmod(0o755)

    pr_calls: list[dict] = []

    def handler_push_fail(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/repo/pulls" and request.method == "POST":
            pr_calls.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(201, json={"number": 1, "html_url": "url"})
        return httpx.Response(200, json=[])

    mock_client = GitHubClient(
        token="ghs_token",
        client=httpx.Client(transport=httpx.MockTransport(handler_push_fail)),
    )

    mock_edits = [
        PatchEdit(
            file_path="client.py",
            search_block='    return requests.get("https://api.example.com/v1/users")',
            replace_block='    return requests.get("https://api.example.com/v2/users")',
        )
    ]

    with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
        result_push_fail = run_github_pr_migration(
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            repo_slug="acme/repo",
            token="ghs_token",
            base_branch="master",
            test_cmd=f"{sys.executable} -m pytest",
            clone_url_override=str(bare_path),
            client=mock_client,
            sandbox_mode="local",
        )

    assert result_push_fail.status == GitHubRunStatus.VERIFIED_PUSH_FAILED
    assert result_push_fail.error_stage == "push"
    assert len(pr_calls) == 0  # Zero PR calls made!

    # Clean up pre-receive hook so push succeeds for Case 2
    pre_receive.unlink()

    # Case 2: PUSHED_PR_FAILED (push succeeds, but PR creation API returns 422 Unprocessable)
    def handler_pr_fail(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/repo/pulls":
            if request.method == "GET":
                return httpx.Response(200, json=[])
            if request.method == "POST":
                return httpx.Response(422, json={"message": "Validation Failed", "errors": ["No commits between master and branch"]})
        return httpx.Response(404)

    mock_client_pr_fail = GitHubClient(
        token="ghs_token",
        client=httpx.Client(transport=httpx.MockTransport(handler_pr_fail)),
    )

    with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
        result_pr_fail = run_github_pr_migration(
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            repo_slug="acme/repo",
            token="ghs_token",
            base_branch="master",
            test_cmd=f"{sys.executable} -m pytest",
            clone_url_override=str(bare_path),
            client=mock_client_pr_fail,
            sandbox_mode="local",
        )

    assert result_pr_fail.status == GitHubRunStatus.PUSHED_PR_FAILED
    assert result_pr_fail.error_stage == "pull_request"
    assert result_pr_fail.migration_branch is not None

    # Assert branch was pushed to bare repo despite PR API error
    pushed_branch = subprocess.run(
        ["git", "-C", str(bare_path), "rev-parse", result_pr_fail.migration_branch],
        check=True,
        capture_output=True,
        text=True,
    )
    assert pushed_branch.returncode == 0


def test_token_redaction_and_verifier_env_isolation(tmp_path: Path):
    """Asserts GitHub token never appears in error messages, logs, .git/config,

    or verifier subprocess os.environ.
    """
    secret_token = "ghs_my_ultra_secret_github_token_9999"

    # 1. Test redact_secret helper directly
    err_text = f"git push failed for https://github.com/org/repo with AUTHORIZATION: basic {base64.b64encode(b'x-access-token:' + secret_token.encode()).decode()} and token {secret_token}"
    redacted = redact_secret(err_text, [secret_token])
    assert secret_token not in redacted
    assert "basic" in redacted
    assert "[REDACTED]" in redacted

    # 2. Test clone_workspace leaves NO token in .git/config
    bare_path, _, _ = create_test_git_repo(tmp_path)
    temp_dir, _, _ = clone_workspace(
        repo_slug="acme/repo",
        token=secret_token,
        clone_url_override=str(bare_path),
    )
    with temp_dir:
        git_config_content = (Path(temp_dir.name) / "repo" / ".git" / "config").read_text(encoding="utf-8")
        assert secret_token not in git_config_content

    # 3. Test verifier environment isolation: GITHUB_TOKEN stripped from sandbox
    isolated_env = _build_sandbox_env(working_dir=tmp_path, base_env={"GITHUB_TOKEN": secret_token, "PATH": "/usr/bin"})
    assert "GITHUB_TOKEN" not in isolated_env
    assert "PATH" in isolated_env


def test_github_pr_cli_parsing_and_dispatch(monkeypatch: pytest.MonkeyPatch):
    """Verifies CLI correctly parses github-pr flags and invokes run_github_pr_migration."""
    from patchpr.cli import main
    from patchpr.models import GitHubMigrationResult, GitHubRunStatus

    called_kwargs = {}

    def mock_runner(**kwargs):
        called_kwargs.update(kwargs)
        return GitHubMigrationResult(
            repo_slug=kwargs["repo_slug"],
            base_branch=kwargs.get("base_branch") or "master",
            status=GitHubRunStatus.VERIFIED_DRY_RUN,
        )

    monkeypatch.setattr("patchpr.cli.run_github_pr_migration", mock_runner)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_mock_token_123")

    exit_code = main([
        "github-pr",
        "--old", "openapi.yaml",
        "--new", "openapi_v2.yaml",
        "--repo", "myorg/myrepo",
        "--branch", "develop",
        "--test-cmd", "pytest",
        "--dry-run",
        "--allow-dep-install",
    ])

    assert exit_code == 0
    assert called_kwargs["repo_slug"] == "myorg/myrepo"
    assert called_kwargs["token"] == "ghp_mock_token_123"
    assert called_kwargs["base_branch"] == "develop"
    assert called_kwargs["test_cmd"] == "pytest"
    assert called_kwargs["dry_run"] is True
    assert called_kwargs["allow_dependency_install"] is True
    assert called_kwargs["sandbox_mode"] == "docker"


def test_dotenv_loading_and_tilde_key_path_expansion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    """Verifies load_dotenv() runs before reading GITHUB_APP_* vars and expands ~ in key path."""
    from patchpr.cli import _resolve_github_token
    from patchpr.integrations.github.client import resolve_github_token

    priv_pem, _ = generate_rsa_key_pem()
    fake_home = tmp_path / "home"
    key_dir = fake_home / ".secrets"
    key_dir.mkdir(parents=True)
    key_file = key_dir / "patchpr-app.pem"
    key_file.write_bytes(priv_pem)

    work_dir = tmp_path / "workspace"
    work_dir.mkdir()
    (work_dir / ".env").write_text(
        "GITHUB_APP_ID=554433\n"
        "GITHUB_APP_INSTALLATION_ID=998877\n"
        "GITHUB_APP_PRIVATE_KEY_PATH=~/.secrets/patchpr-app.pem\n",
        encoding="utf-8",
    )

    for var in (
        "GITHUB_TOKEN",
        "GITHUB_APP_ID",
        "GITHUB_APP_INSTALLATION_ID",
        "GITHUB_APP_PRIVATE_KEY",
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "PYTHON_DOTENV_DISABLED",
    ):
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.chdir(work_dir)

    seen: dict[str, object] = {}

    def fake_exchange(self, installation_id, client=None):
        seen["app_id"] = self.app_id
        seen["private_key_pem"] = self.private_key_pem
        seen["installation_id"] = installation_id
        return "ghs_minted_from_dotenv_token"

    monkeypatch.setattr(GitHubAppAuth, "get_installation_access_token", fake_exchange)

    try:
        # Phase 1 (finding 11): the library function reads the process environment only;
        # .env loading moved to entry points, so the cwd .env must NOT be picked up here.
        with pytest.raises(RuntimeError):
            resolve_github_token()
        assert "GITHUB_APP_ID" not in os.environ
        assert seen == {}

        # The CLI entry point loads the cwd .env, expands ~ in the key path, and prints progress
        from patchpr.cli import _load_cli_environment

        _load_cli_environment(["github-pr"])
        cli_token = _resolve_github_token()
        assert cli_token == "ghs_minted_from_dotenv_token"
        assert seen["app_id"] == "554433"
        assert seen["installation_id"] == "998877"
        assert seen["private_key_pem"] == priv_pem
        assert "🔑 Authenticated via GitHub App installation" in capsys.readouterr().out
    finally:
        for var in ("GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY_PATH"):
            os.environ.pop(var, None)


def test_dry_run_mints_installation_token_before_cloning_and_skips_push_pr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    """Verifies dry_run=True still mints GitHub App token before cloning while skipping push/PR."""
    bare_path, _, seed_head_sha = create_test_git_repo(tmp_path, test_passes=True)
    priv_pem, _ = generate_rsa_key_pem()

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / "app.pem").write_bytes(priv_pem)

    for var in ("GITHUB_TOKEN", "GITHUB_APP_PRIVATE_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("GITHUB_APP_ID", "112233")
    monkeypatch.setenv("GITHUB_APP_INSTALLATION_ID", "445566")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_PATH", "~/app.pem")

    minted_token = "ghs_ephemeral_private_clone_token_123"
    monkeypatch.setattr(
        GitHubAppAuth,
        "get_installation_access_token",
        lambda self, installation_id, client=None: minted_token,
    )

    clone_tokens: list[str | None] = []
    real_clone = clone_workspace

    def spy_clone_workspace(**kwargs):
        clone_tokens.append(kwargs.get("token"))
        return real_clone(**kwargs)

    monkeypatch.setattr("patchpr.integrations.github.runner.clone_workspace", spy_clone_workspace)

    def fail_if_pushed(*args, **kwargs):
        raise AssertionError("prepare_and_push_migration_branch must not run during dry_run=True")

    def fail_if_pr_created(*args, **kwargs):
        raise AssertionError("create_or_find_pull_request must not run during dry_run=True")

    monkeypatch.setattr("patchpr.integrations.github.runner.prepare_and_push_migration_branch", fail_if_pushed)
    monkeypatch.setattr("patchpr.integrations.github.runner.create_or_find_pull_request", fail_if_pr_created)

    mock_edits = [
        PatchEdit(
            file_path="client.py",
            search_block='    return requests.get("https://api.example.com/v1/users")',
            replace_block='    return requests.get("https://api.example.com/v2/users")',
        )
    ]

    with patch("patchpr.pipeline.generate_patches", return_value=mock_edits):
        result = run_github_pr_migration(
            old_spec_source=OLD_SPEC,
            new_spec_source=NEW_SPEC,
            repo_slug="acme/private-repo",
            token=None,
            base_branch="master",
            test_cmd=f"{sys.executable} -m pytest",
            dry_run=True,
            clone_url_override=str(bare_path),
            sandbox_mode="local",
        )

    assert result.status == GitHubRunStatus.VERIFIED_DRY_RUN
    assert result.base_commit_sha == seed_head_sha
    assert result.migration_branch is None
    assert result.pr_url is None
    assert clone_tokens == [minted_token]

    out = capsys.readouterr().out
    assert "🔑 Authenticated via GitHub App installation" in out
    assert minted_token not in out


def test_runner_fails_fast_when_github_app_credentials_missing(
    monkeypatch: pytest.MonkeyPatch,
):
    """Verifies run_github_pr_migration fails fast with a clear message if GITHUB_APP_* vars are missing."""
    for var in (
        "GITHUB_TOKEN",
        "GITHUB_APP_ID",
        "GITHUB_APP_INSTALLATION_ID",
        "GITHUB_APP_PRIVATE_KEY",
        "GITHUB_APP_PRIVATE_KEY_PATH",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")

    def fail_if_cloned(**kwargs):
        raise AssertionError("clone_workspace should not be called when credentials are missing")

    monkeypatch.setattr("patchpr.integrations.github.runner.clone_workspace", fail_if_cloned)

    result = run_github_pr_migration(
        old_spec_source=OLD_SPEC,
        new_spec_source=NEW_SPEC,
        repo_slug="acme/private-repo",
        token=None,
        dry_run=True,
    )

    # Phase 3: infrastructure failures (auth, spec fetch, clone, sandbox preflight) are FAILED, not NEEDS_REVIEW.
    assert result.status == GitHubRunStatus.FAILED
    assert result.error_stage == "auth"
    assert result.error_message is not None
    assert "GITHUB_APP_ID" in result.error_message


def test_git_auth_header_non_interactive_and_full_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Verifies GIT_TERMINAL_PROMPT=0, ephemeral GIT_ASKPASS isolation (no tokens in argv), and raw+base64 redaction."""
    import os
    import stat
    from patchpr.integrations.github.branches import prepare_and_push_migration_branch

    secret_token = "ghs_private_clone_secret_987654"
    expected_b64 = base64.b64encode(f"x-access-token:{secret_token}".encode("utf-8")).decode("ascii")
    expected_header = f"http.https://github.com/.extraheader=AUTHORIZATION: basic {expected_b64}"

    # 1. Verify clone_workspace uses GIT_ASKPASS + GIT_TERMINAL_PROMPT=0, keeps argv token-free, cleans up, and redacts
    captured_clone: dict[str, object] = {}

    def fake_clone_run(cmd, env=None, **kwargs):
        captured_clone["cmd"] = cmd
        captured_clone["env"] = dict(env or {})
        askpass_path = Path(env["GIT_ASKPASS"])
        captured_clone["askpass_exists_during"] = askpass_path.is_file()
        captured_clone["askpass_mode"] = stat.S_IMODE(askpass_path.stat().st_mode)
        captured_clone["askpass_content"] = askpass_path.read_text(encoding="utf-8")
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=128,
            stdout="",
            stderr=(
                f"fatal: Authentication failed with -c {expected_header} "
                f"and raw token {secret_token}"
            ),
        )

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.clone.subprocess.run", fake_clone_run)
        with pytest.raises(RuntimeError) as clone_exc_info:
            clone_workspace(repo_slug="acme/private-repo", token=secret_token)

    clone_cmd = captured_clone["cmd"]
    clone_env = captured_clone["env"]
    assert isinstance(clone_cmd, list)
    assert isinstance(clone_env, dict)
    assert clone_env.get("GIT_TERMINAL_PROMPT") == "0"
    assert clone_env.get("PATCHPR_GIT_TOKEN") == secret_token
    assert captured_clone["askpass_exists_during"] is True
    assert captured_clone["askpass_mode"] == 0o700
    assert secret_token not in str(captured_clone["askpass_content"])
    assert not Path(clone_env["GIT_ASKPASS"]).exists()
    assert "-c" not in clone_cmd
    assert all(secret_token not in arg and expected_b64 not in arg and "extraheader" not in arg for arg in clone_cmd)

    clone_err = str(clone_exc_info.value)
    assert secret_token not in clone_err
    assert expected_b64 not in clone_err
    assert "[REDACTED]" in clone_err

    # 2. Verify prepare_and_push_migration_branch also uses GIT_ASKPASS + GIT_TERMINAL_PROMPT=0 and redacts
    bare_path, _, seed_head_sha = create_test_git_repo(tmp_path, test_passes=True)
    ws_dir = tmp_path / "ws"
    subprocess.run(["git", "clone", str(bare_path), str(ws_dir)], check=True, capture_output=True)

    edit = PatchEdit(
        file_path="client.py",
        search_block='    return requests.get("https://api.example.com/v1/users")',
        replace_block='    return requests.get("https://api.example.com/v2/users")',
    )

    real_run = subprocess.run
    captured_push: dict[str, object] = {}

    def spy_push_run(cmd, env=None, **kwargs):
        if "push" in cmd:
            captured_push["cmd"] = cmd
            captured_push["env"] = dict(env or {})
            askpass_path = Path(env["GIT_ASKPASS"])
            captured_push["askpass_exists_during"] = askpass_path.is_file()
            captured_push["askpass_mode"] = stat.S_IMODE(askpass_path.stat().st_mode)
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout="",
                stderr=f"error: failed push with {expected_header} and {secret_token}",
            )
        return real_run(cmd, env=env, **kwargs)

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.branches.subprocess.run", spy_push_run)
        with pytest.raises(RuntimeError) as push_exc_info:
            prepare_and_push_migration_branch(
                workspace_path=ws_dir,
                base_commit_sha=seed_head_sha,
                edits=[edit],
                repo_slug="acme/private-repo",
                token=secret_token,
            )

    push_cmd = captured_push["cmd"]
    push_env = captured_push["env"]
    assert isinstance(push_cmd, list)
    assert isinstance(push_env, dict)
    assert push_env.get("GIT_TERMINAL_PROMPT") == "0"
    assert push_env.get("PATCHPR_GIT_TOKEN") == secret_token
    assert captured_push["askpass_exists_during"] is True
    assert captured_push["askpass_mode"] == 0o700
    assert not os.path.exists(push_env["GIT_ASKPASS"])
    assert "-c" not in push_cmd
    assert all(secret_token not in arg and expected_b64 not in arg and "extraheader" not in arg for arg in push_cmd)

    push_err = str(push_exc_info.value)
    assert secret_token not in push_err
    assert expected_b64 not in push_err
    assert "[REDACTED]" in push_err


def test_cli_github_pr_dry_run_with_dotenv_and_missing_key_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    """Verifies CLI github-pr --dry-run loads .env, expands ~, and fails fast on missing key file."""
    from patchpr.cli import main

    priv_pem, _ = generate_rsa_key_pem()
    fake_home = tmp_path / "home"
    (fake_home / ".keys").mkdir(parents=True)
    (fake_home / ".keys" / "app.pem").write_bytes(priv_pem)

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / ".env").write_text(
        "GITHUB_APP_ID=778899\n"
        "GITHUB_APP_INSTALLATION_ID=334455\n"
        "GITHUB_APP_PRIVATE_KEY_PATH=~/.keys/app.pem\n",
        encoding="utf-8",
    )

    for var in (
        "GITHUB_TOKEN",
        "GITHUB_APP_ID",
        "GITHUB_APP_INSTALLATION_ID",
        "GITHUB_APP_PRIVATE_KEY",
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "PYTHON_DOTENV_DISABLED",
    ):
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.chdir(work_dir)

    minted_token = "ghs_cli_dotenv_token_555"
    monkeypatch.setattr(
        GitHubAppAuth,
        "get_installation_access_token",
        lambda self, installation_id, client=None: minted_token,
    )

    called_kwargs: dict[str, object] = {}

    def mock_runner(**kwargs):
        called_kwargs.update(kwargs)
        return GitHubMigrationResult(
            repo_slug=kwargs["repo_slug"],
            base_branch=kwargs.get("base_branch") or "main",
            status=GitHubRunStatus.VERIFIED_DRY_RUN,
        )

    monkeypatch.setattr("patchpr.cli.run_github_pr_migration", mock_runner)

    try:
        exit_code = main([
            "github-pr",
            "--old", "old.yaml",
            "--new", "new.yaml",
            "--repo", "acme/private-repo",
            "--dry-run",
        ])

        assert exit_code == 0
        assert called_kwargs["token"] == minted_token
        assert called_kwargs["dry_run"] is True
        out = capsys.readouterr().out
        assert "🔑 Authenticated via GitHub App installation" in out
        assert minted_token not in out

        # Missing expanded key path fails fast cleanly without traceback.
        # Set directly (not monkeypatch.setenv): monkeypatch would record the .env-loaded value
        # and restore it at teardown, leaking it into later tests.
        os.environ["GITHUB_APP_PRIVATE_KEY_PATH"] = "~/.keys/nonexistent.pem"
        err_exit = main([
            "github-pr",
            "--old", "old.yaml",
            "--new", "new.yaml",
            "--repo", "acme/private-repo",
            "--dry-run",
        ])
        assert err_exit == 1
        err_out = capsys.readouterr().out
        # Phase 3: a missing App key is an auth (infrastructure) failure -> FAILED.
        assert "FAILED" in err_out
        assert str(fake_home / ".keys" / "nonexistent.pem") in err_out
    finally:
        for var in ("GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY_PATH"):
            os.environ.pop(var, None)


def test_fetch_spec_routes_raw_github_urls_via_contents_api(monkeypatch: pytest.MonkeyPatch):
    """raw.githubusercontent.com URLs must use /repos/{owner}/{repo}/contents/{path}?ref={ref} with raw Accept."""
    import socket

    monkeypatch.setattr(
        "patchpr.integrations.github.client.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if (
            request.url.path == "/repos/acme/private-api/contents/specs/v1/openapi.yaml"
            and request.url.params.get("ref") == "abc123def456"
        ):
            assert request.headers["Accept"] == "application/vnd.github.raw+json"
            assert request.headers["Authorization"] == "Bearer ghs_private_spec_token_123"
            return httpx.Response(200, text=OLD_SPEC)
        return httpx.Response(404, json={"message": "Not Found"})

    gh_client = GitHubClient(
        token="ghs_private_spec_token_123",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    spec_text = gh_client.fetch_spec(
        "https://raw.githubusercontent.com/acme/private-api/abc123def456/specs/v1/openapi.yaml"
    )
    assert spec_text == OLD_SPEC
    assert len(seen_requests) == 1

    # Failure path: HTTP errors redact token
    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            text="Forbidden for ghs_private_spec_token_123",
            request=request,
        )

    failing_client = GitHubClient(
        token="ghs_private_spec_token_123",
        client=httpx.Client(transport=httpx.MockTransport(fail_handler)),
    )
    with pytest.raises(RuntimeError) as exc_info:
        failing_client.fetch_spec(
            "https://raw.githubusercontent.com/acme/private-api/abc123def456/openapi.yaml"
        )
    assert "ghs_private_spec_token_123" not in str(exc_info.value)


def test_fetch_spec_non_github_urls_omit_authorization_header(monkeypatch: pytest.MonkeyPatch):
    """Non-GitHub URLs must use a plain IPv4 httpx request without GitHub Authorization header."""
    import socket

    monkeypatch.setattr(
        "patchpr.integrations.github.client.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    plain_calls: list[dict[str, object]] = []
    real_httpx_client = httpx.Client

    def external_handler(request: httpx.Request) -> httpx.Response:
        plain_calls.append(
            {
                "url": str(request.url),
                "headers": {k.lower(): v for k, v in request.headers.items()},
            }
        )
        return httpx.Response(200, text=NEW_SPEC)

    def spy_httpx_client(*args, **kwargs):
        # Verify plain IPv4 transport and no auth headers passed at client construction
        transport = kwargs.get("transport")
        if args or (kwargs.get("headers") and "Authorization" in kwargs.get("headers", {})):
            return real_httpx_client(*args, **kwargs)
        assert isinstance(transport, httpx.HTTPTransport)
        assert transport._pool._local_address == "0.0.0.0"
        assert kwargs.get("timeout") == 30.0
        assert "Authorization" not in (kwargs.get("headers") or {})
        return real_httpx_client(transport=httpx.MockTransport(external_handler), timeout=30.0)

    gh_client = GitHubClient(token="ghs_secret_never_leak_999")
    try:
        with monkeypatch.context() as m:
            m.setattr("patchpr.integrations.github.client.httpx.Client", spy_httpx_client)
            ext_spec = gh_client.fetch_spec("https://external.example.com/openapi.yaml")
            evil_spec = gh_client.fetch_spec("https://api.github.com.evil.com/openapi.yaml")
    finally:
        gh_client.close()

    assert ext_spec == NEW_SPEC
    assert evil_spec == NEW_SPEC
    assert len(plain_calls) == 2
    for call in plain_calls:
        assert "authorization" not in call["headers"]

    # Direct api.github.com spec URLs still authenticate via GitHubClient
    api_requests: list[httpx.Request] = []

    def api_handler(request: httpx.Request) -> httpx.Response:
        api_requests.append(request)
        return httpx.Response(200, text=OLD_SPEC)

    api_gh_client = GitHubClient(
        token="ghs_secret_never_leak_999",
        client=httpx.Client(transport=httpx.MockTransport(api_handler)),
    )
    assert (
        api_gh_client.fetch_spec(
            "https://api.github.com/repos/acme/private-api/contents/openapi.yaml?ref=main"
        )
        == OLD_SPEC
    )
    assert len(api_requests) == 1
    assert api_requests[0].headers["Authorization"] == "Bearer ghs_secret_never_leak_999"


def test_runner_mints_github_app_token_before_fetching_github_specs(
    monkeypatch: pytest.MonkeyPatch,
):
    """Runner mints GitHub App installation token before fetch_spec() on GitHub spec URLs."""
    import socket

    monkeypatch.setattr(
        "patchpr.integrations.github.client.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    priv_pem, _ = generate_rsa_key_pem()
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("GITHUB_APP_ID", "112233")
    monkeypatch.setenv("GITHUB_APP_INSTALLATION_ID", "445566")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", priv_pem.decode("utf-8"))

    timeline: list[tuple[str, str]] = []
    minted_token = "ghs_minted_before_fetch_spec_777"

    def fake_exchange(self, installation_id, client=None):
        timeline.append(("mint_token", str(installation_id)))
        return minted_token

    monkeypatch.setattr(GitHubAppAuth, "get_installation_access_token", fake_exchange)

    real_httpx_client = httpx.Client

    def gh_handler(request: httpx.Request) -> httpx.Response:
        timeline.append(("http_get", str(request.url)))
        assert request.headers["Authorization"] == f"Bearer {minted_token}"
        if request.url.path.startswith("/repos/acme/private-api/contents/"):
            return httpx.Response(200, text=OLD_SPEC)
        return httpx.Response(404)

    monkeypatch.setattr(
        "patchpr.integrations.github.runner.GitHubClient",
        lambda token=None, api_base="https://api.github.com": GitHubClient(
            token=token,
            api_base=api_base,
            client=real_httpx_client(
                transport=httpx.MockTransport(gh_handler),
                headers={"Authorization": f"Bearer {token}"} if token else {},
            ),
        ),
    )

    result = run_github_pr_migration(
        old_spec_source="https://raw.githubusercontent.com/acme/private-api/1111111/openapi.yaml",
        new_spec_source="https://api.github.com/repos/acme/private-api/contents/openapi.yaml?ref=2222222",
        repo_slug="acme/private-api",
        token=None,
        dry_run=True,
    )

    assert result.status == GitHubRunStatus.NO_CHANGES
    assert timeline == [
        ("mint_token", "445566"),
        (
            "http_get",
            "https://api.github.com/repos/acme/private-api/contents/openapi.yaml?ref=1111111",
        ),
        (
            "http_get",
            "https://api.github.com/repos/acme/private-api/contents/openapi.yaml?ref=2222222",
        ),
    ]


def test_create_or_find_pull_request_ignores_unrelated_pr_and_uses_owner_head_prefix():
    """create_or_find_pull_request must query head=owner:branch and verify head.ref client-side."""
    from patchpr.integrations.github.pull_requests import create_or_find_pull_request

    list_calls: list[dict[str, object]] = []
    create_calls: list[dict[str, object]] = []

    class FakeClient:
        def __init__(self, existing_prs: list[dict[str, object]]) -> None:
            self._existing_prs = existing_prs

        def list_pull_requests(self, repo_slug: str, head=None, base=None, state: str = "open"):
            list_calls.append({"repo_slug": repo_slug, "head": head, "base": base, "state": state})
            return self._existing_prs

        def create_pull_request(self, repo_slug: str, title: str, head: str, base: str, body: str):
            create_calls.append({"repo_slug": repo_slug, "title": title, "head": head, "base": base})
            return {"number": 2, "html_url": f"https://github.com/{repo_slug}/pull/2"}

    # Case 1: Unrelated open PR #1 returned by API -> ignored; creates PR #2
    unrelated_pr = {
        "number": 1,
        "html_url": "https://github.com/owner/repo/pull/1",
        "head": {"ref": "patchpr/api-migration-old"},
    }
    pr_num, pr_url = create_or_find_pull_request(
        client=FakeClient([unrelated_pr]),  # type: ignore[arg-type]
        repo_slug="owner/repo",
        migration_branch="patchpr/api-migration-new",
        base_branch="main",
        changes=[],
        edits=[],
    )

    assert pr_num == 2
    assert pr_url == "https://github.com/owner/repo/pull/2"
    assert list_calls == [
        {
            "repo_slug": "owner/repo",
            "head": "owner:patchpr/api-migration-new",
            "base": "main",
            "state": "open",
        }
    ]
    assert len(create_calls) == 1
    assert create_calls[0]["head"] == "patchpr/api-migration-new"

    # Case 2: Exact matching head.ref PR #7 returned -> reused without creating a duplicate
    list_calls.clear()
    create_calls.clear()
    matching_pr = {
        "number": 7,
        "html_url": "https://github.com/owner/repo/pull/7",
        "head": {"ref": "patchpr/api-migration-new"},
    }
    existing_num, existing_url = create_or_find_pull_request(
        client=FakeClient([unrelated_pr, matching_pr]),  # type: ignore[arg-type]
        repo_slug="owner/repo",
        migration_branch="patchpr/api-migration-new",
        base_branch="main",
        changes=[],
        edits=[],
    )

    assert existing_num == 7
    assert existing_url == "https://github.com/owner/repo/pull/7"
    assert len(create_calls) == 0



