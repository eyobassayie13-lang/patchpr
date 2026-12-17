"""Offline unit and ADR-002 security tests for PatchPR's Docker & Local sandbox."""

import ast
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest
import yaml

from patchpr.cli import build_parser, main
from patchpr.integrations.github.branches import prepare_and_push_migration_branch
from patchpr.integrations.github.clone import clone_workspace
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import MigrationWorker, build_parser as build_worker_parser
from patchpr.models import GitHubRunStatus, MigrationOutcome, MigrationResult, PatchEdit
from patchpr.sandbox import (
    MAX_OUTPUT_BYTES,
    DockerSandboxExecutor,
    ExecutionResult,
    LocalSubprocessExecutor,
    SandboxWorkspace,
    copy_repo_to_sandbox,
    create_executor,
    rewrite_command_for_container,
)
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from patchpr.verifier import detect_test_command, verify_in_sandbox


def _extract_env_pairs(argv: list[str]) -> list[str]:
    pairs: list[str] = []
    for idx, tok in enumerate(argv):
        if tok == "-e" and idx + 1 < len(argv):
            pairs.append(argv[idx + 1])
    return pairs


def _make_fake_popen(
    *,
    returncode: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    timeout_exc: subprocess.TimeoutExpired | None = None,
    pid: int = 999999,
):
    class _FakePopen:
        def __init__(self, argv, **kwargs):
            self.pid = pid
            self.argv = argv
            self.kwargs = kwargs
            self.stdout = io.BytesIO(stdout)
            self.stderr = io.BytesIO(stderr)
            self._rc = returncode

        def wait(self, timeout=None):
            if timeout_exc is not None:
                raise timeout_exc
            return self._rc

        def poll(self):
            return None if timeout_exc is not None else self._rc

        def terminate(self):
            pass

        def kill(self):
            pass

    return _FakePopen


def test_docker_executor_enforces_all_adr002_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Mocks subprocess.run/Popen and asserts exact ADR-002 security flags and zero leaked secrets."""
    workspace = tmp_path / "ws"
    subproj = workspace / "backend"
    subproj.mkdir(parents=True)

    # Plant host secrets that MUST NOT reach container argv or env
    secrets = {
        "GROQ_API_KEY": "gsk_super_secret_groq_value_123456",
        "GEMINI_API_KEY": "AIzaSySuperSecretGeminiKey987654321",
        "GITHUB_TOKEN": "ghp_super_secret_github_token_12345678",
        "GITHUB_APP_PRIVATE_KEY": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
        "DATABASE_URL": "postgresql://admin:supersecretdbpass@db.example.com/prod",
        "OPENAI_API_KEY": "sk-proj-super_secret_openai_123456",
    }
    for k, v in secrets.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("PATCHPR_SANDBOX_IMAGE", "custom-patchpr-sandbox:v1")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    recorded_run_calls: list[tuple[list[str], dict]] = []
    recorded_popen_calls: list[tuple[list[str], dict]] = []

    def fake_run(argv, **kwargs):
        recorded_run_calls.append((list(argv), dict(kwargs)))
        if argv[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    fake_popen_cls = _make_fake_popen(returncode=0, stdout=b"2 passed\n", stderr=b"")

    def fake_popen(argv, **kwargs):
        recorded_popen_calls.append((list(argv), dict(kwargs)))
        return fake_popen_cls(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    executor = DockerSandboxExecutor()
    result = executor.execute(
        cmd=f"{sys.executable} -m pytest",
        working_dir=subproj,
        sandbox_path=workspace,
        timeout=45,
    )

    assert result == ExecutionResult(returncode=0, output="2 passed\n", timed_out=False)

    assert len(recorded_popen_calls) == 1
    argv, kwargs = recorded_popen_calls[0]

    # Never shell=True on host
    assert kwargs["shell"] is False
    assert "env" not in kwargs  # does not pass host secrets dict directly

    # Required ADR-002 flags
    for required_flag in (
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--cpus=1.0",
        "--memory=512m",
        "--memory-swap=512m",
        "--pids-limit=128",
    ):
        assert required_flag in argv

    assert argv[argv.index("--name") + 1].startswith("patchpr-sbx-")
    assert argv[argv.index("--tmpfs") + 1] == "/tmp:rw,noexec,nosuid,size=64m"
    assert any(
        tok.startswith("/workspace:rw,exec,nosuid,nodev,size=128m,mode=1777")
        for tok in argv
    )
    assert argv[argv.index("--user") + 1] == "10001:10001"
    assert argv[argv.index("-v") + 1] == f"{workspace.resolve()}:/workspace_src:ro"
    assert argv[argv.index("-w") + 1] == "/workspace"

    # Only minimal safe -e vars (including tmpfs cache redirects for pytest & npm)
    env_pairs = _extract_env_pairs(argv)
    assert set(env_pairs) == {
        "PYTHONDONTWRITEBYTECODE=1",
        "HOME=/tmp",
        "CI=true",
        "PYTEST_ADDOPTS=-o cache_dir=/tmp/.pytest_cache",
        "npm_config_cache=/tmp/.npm",
    }

    # Image and wrapped container command referencing subproj & python -m pytest
    img_idx = argv.index("custom-patchpr-sandbox:v1")
    assert argv[img_idx + 1 : img_idx + 3] == ["sh", "-c"]
    wrapped = argv[img_idx + 3]
    assert "/workspace_src" in wrapped
    assert "cd /workspace/backend" in wrapped
    assert "python -m pytest" in wrapped

    # Zero host secrets anywhere in argv
    joined_argv = " ".join(argv)
    for k, v in secrets.items():
        assert k not in joined_argv
        assert v not in joined_argv
    assert "GITHUB_" not in joined_argv


def test_docker_mode_fails_closed_when_docker_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Asserts Docker mode fails closed with RuntimeError/ValueError instead of falling back to local."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "test_ok.py").write_text("def test_ok(): assert True\n", encoding="utf-8")

    # 1. Binary missing in PATH
    monkeypatch.setattr(shutil, "which", lambda _name: None)

    with pytest.raises(RuntimeError, match="docker"):
        DockerSandboxExecutor().execute("pytest", repo, repo)

    with pytest.raises(RuntimeError, match="docker"):
        create_executor("docker")

    with pytest.raises(RuntimeError, match="docker"):
        verify_in_sandbox(repo_path=repo, edits=[], sandbox_mode="docker")

    monkeypatch.setenv("PATCHPR_SANDBOX_MODE", "docker")
    with pytest.raises(RuntimeError, match="docker"):
        verify_in_sandbox(repo_path=repo, edits=[])

    # 2. Binary present, daemon unavailable (non-zero `docker info`)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    def fake_daemon_down(argv, **kwargs):
        assert kwargs.get("shell") is False
        return subprocess.CompletedProcess(
            argv, 1, stdout="", stderr="Cannot connect to the Docker daemon"
        )

    monkeypatch.setattr(subprocess, "run", fake_daemon_down)
    with pytest.raises(RuntimeError, match="daemon"):
        DockerSandboxExecutor().execute("pytest", repo, repo)

    with pytest.raises(RuntimeError, match="daemon"):
        verify_in_sandbox(repo_path=repo, edits=[], sandbox_mode="docker")

    # 3. docker run returning 125 (CLI/daemon error) also fails closed
    def fake_run_125(argv, **kwargs):
        if argv[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run_125)
    monkeypatch.setattr(
        subprocess,
        "Popen",
        _make_fake_popen(returncode=125, stdout=b"", stderr=b"Unable to find image"),
    )
    with pytest.raises(RuntimeError, match="125"):
        DockerSandboxExecutor().execute("pytest", repo, repo)

    # 4. Unknown sandbox mode fails closed (never silently downgrades to local)
    monkeypatch.setenv("PATCHPR_SANDBOX_MODE", "kubernetes")
    with pytest.raises(ValueError, match="Unsupported sandbox mode"):
        verify_in_sandbox(repo_path=repo, edits=[])


def test_docker_timeout_forces_container_removal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Simulates TimeoutExpired and asserts docker rm -f <container_name> runs in finally."""
    repo = tmp_path / "timeout_repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_x(): assert True\n", encoding="utf-8")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    calls: list[tuple[list[str], dict]] = []
    popen_calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append((list(argv), dict(kwargs)))
        if argv[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr="")
        if argv[:3] == ["docker", "rm", "-f"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise AssertionError(f"Unexpected docker command: {argv}")

    def fake_popen(argv, **kwargs):
        popen_calls.append(list(argv))
        return _make_fake_popen(
            timeout_exc=subprocess.TimeoutExpired(
                cmd=argv,
                timeout=30,
                output=b"partial stdout",
                stderr=b"partial stderr",
            )
        )(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    res = DockerSandboxExecutor().execute("python -m pytest", repo, repo, timeout=30)
    assert res.timed_out is True
    assert res.returncode != 0
    assert "timed out after 30s" in res.output
    assert "partial stdout" in res.output

    rm_calls = [(argv, kw) for argv, kw in calls if argv[:3] == ["docker", "rm", "-f"]]
    assert len(popen_calls) == 1
    assert len(rm_calls) >= 1

    container_name = popen_calls[0][popen_calls[0].index("--name") + 1]
    assert rm_calls[0][0] == ["docker", "rm", "-f", container_name]
    assert rm_calls[0][1]["shell"] is False

    # Verify verify_in_sandbox does not apply edits when container times out
    calls.clear()
    popen_calls.clear()
    edit = PatchEdit(file_path="app.py", search_block="x = 1", replace_block="x = 2")
    mig = verify_in_sandbox(
        repo_path=repo,
        edits=[edit],
        test_cmd="python -m pytest",
        max_retries=1,
        apply_to_repo=True,
        sandbox_mode="docker",
    )
    assert mig.verification_passed is False
    assert "timed out" in mig.verification_output
    assert (repo / "app.py").read_text(encoding="utf-8") == "x = 1\n"
    assert any(argv[:3] == ["docker", "rm", "-f"] for argv, _ in calls)


def test_output_truncation_prevents_memory_exhaustion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Asserts huge >64 KB stdout/stderr is truncated cleanly and secrets are redacted."""
    monkeypatch.setenv("GROQ_API_KEY", "gsk_leaky_secret_token_999999999")
    huge_stdout = (("A" * 90_000) + "\ngsk_leaky_secret_token_999999999\n").encode("utf-8")
    huge_stderr = ("B" * 90_000).encode("utf-8")

    # 1. LocalSubprocessExecutor
    monkeypatch.setattr(
        subprocess,
        "Popen",
        _make_fake_popen(returncode=1, stdout=huge_stdout, stderr=huge_stderr),
    )
    local_res = LocalSubprocessExecutor().execute("echo big", tmp_path, tmp_path)
    assert len(local_res.output.encode("utf-8")) <= MAX_OUTPUT_BYTES
    assert "truncated" in local_res.output
    assert "gsk_leaky_secret_token_999999999" not in local_res.output

    # 2. DockerSandboxExecutor
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr=""),
    )
    monkeypatch.setattr(
        subprocess,
        "Popen",
        _make_fake_popen(returncode=1, stdout=huge_stdout, stderr=huge_stderr),
    )
    docker_res = DockerSandboxExecutor().execute("pytest", tmp_path, tmp_path)
    assert len(docker_res.output.encode("utf-8")) <= MAX_OUTPUT_BYTES
    assert "truncated" in docker_res.output
    assert "gsk_leaky_secret_token_999999999" not in docker_res.output

    # 3. Process exiting 0 before kill still fails non-zero when max_total_output_bytes is exceeded
    monkeypatch.setattr(subprocess, "Popen", _make_fake_popen(returncode=0, stdout=b"X" * 2048))
    capped_res = LocalSubprocessExecutor(
        max_captured_bytes=256, max_total_output_bytes=512
    ).execute("echo flood", tmp_path, tmp_path)
    assert capped_res.returncode != 0
    assert "[OUTPUT TRUNCATED / LIMIT EXCEEDED]" in capped_res.output


def test_docker_workspace_strips_escaping_symlinks(tmp_path: Path):
    """Creates escaping symlinks and host node_modules; asserts Docker workspace prep strips them."""
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    secret_file = outside_dir / "host_secret.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")

    host_nm = outside_dir / "shared_node_modules"
    (host_nm / ".bin").mkdir(parents=True)
    (host_nm / ".bin" / "tsc").write_text("#!/bin/sh\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "safe.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "internal_rel").symlink_to("safe.py")
    (repo / "escape_rel").symlink_to(Path("..") / "outside" / "host_secret.txt")
    (repo / "escape_abs").symlink_to(secret_file)
    (repo / "escape_dir").symlink_to(outside_dir)
    (repo / "node_modules").symlink_to(host_nm)

    # Also test symlink chain inside repo that escapes outside
    (repo / "chain_hop").symlink_to("escape_rel")

    dst = tmp_path / "docker_ws"
    copy_repo_to_sandbox(repo, dst, mode="docker")

    # Normal files and safe internal relative symlinks are preserved
    assert (dst / "safe.py").is_file()
    assert (dst / "internal_rel").is_symlink()
    assert (dst / "internal_rel").read_text(encoding="utf-8") == "VALUE = 1\n"

    # Escaping symlinks and host node_modules MUST NOT enter the container mount
    for forbidden in ("escape_rel", "escape_abs", "escape_dir", "chain_hop", "node_modules"):
        target = dst / forbidden
        assert not target.exists(), f"{forbidden} must not exist in Docker workspace"
        assert not target.is_symlink(), f"{forbidden} symlink must be stripped in Docker workspace"

    # Permissions allow non-root UID 10001 read/write access inside container
    assert (dst.stat().st_mode & 0o777) == 0o777
    assert (dst / "safe.py").stat().st_mode & 0o666 == 0o666

    # Context manager cleans up cleanly on exit
    with SandboxWorkspace(repo, mode="docker") as ws_path:
        assert ws_path.is_dir()
        assert not (ws_path / "escape_abs").is_symlink()
        assert not (ws_path / "node_modules").is_symlink()
    assert not ws_path.exists()


def test_docker_rewrites_host_venv_python_to_container_python(tmp_path: Path):
    """Ensures host venv Python and local tsc commands become container-local binaries."""
    assert (
        rewrite_command_for_container("/home/eyob/Projects/patchpr/venv/bin/python -m pytest")
        == "python -m pytest"
    )
    assert rewrite_command_for_container(f"{sys.executable} -m pytest") == "python -m pytest"
    assert rewrite_command_for_container("/usr/bin/python3.14 -m pytest -q") == "python -m pytest -q"
    assert (
        rewrite_command_for_container("./node_modules/.bin/tsc --noEmit && npm test")
        == "tsc --noEmit && npm test"
    )
    assert (
        rewrite_command_for_container("npx tsc --noEmit && npm test")
        == "tsc --noEmit && npm test"
    )

    py_repo = tmp_path / "py_repo"
    py_repo.mkdir()
    (py_repo / "tests").mkdir()
    assert detect_test_command(py_repo, sandbox_mode="docker") == "python -m pytest"

    ts_repo = tmp_path / "ts_repo"
    ts_repo.mkdir()
    (ts_repo / "tsconfig.json").write_text("{}", encoding="utf-8")
    (ts_repo / "package.json").write_text(
        json.dumps({"name": "ts", "scripts": {"test": "node --test"}}),
        encoding="utf-8",
    )
    assert detect_test_command(ts_repo, sandbox_mode="docker") == "tsc --noEmit && npm test"


def test_cli_sandbox_flag_and_env_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    """Verifies --sandbox flag, PATCHPR_SANDBOX_MODE env default, and ADR-001 boundary."""
    monkeypatch.delenv("PATCHPR_SANDBOX_MODE", raising=False)
    assert build_parser().parse_args(["run"]).sandbox == "local"
    assert build_parser().parse_args(["--sandbox", "docker", "run"]).sandbox == "docker"
    assert build_parser().parse_args(["run", "--sandbox", "docker"]).sandbox == "docker"
    assert (
        build_parser().parse_args(["github-pr", "--old", "a", "--new", "b", "--repo", "o/r"]).sandbox
        == "docker"
    )
    assert (
        build_parser()
        .parse_args(["github-pr", "--old", "a", "--new", "b", "--repo", "o/r", "--sandbox", "local"])
        .sandbox
        == "local"
    )

    monkeypatch.setenv("PATCHPR_SANDBOX_MODE", "docker")
    assert build_parser().parse_args(["run"]).sandbox == "docker"
    assert build_parser().parse_args(["run", "--sandbox", "local"]).sandbox == "local"

    monkeypatch.setenv("PATCHPR_SANDBOX_MODE", "local")
    assert (
        build_parser().parse_args(["github-pr", "--old", "a", "--new", "b", "--repo", "o/r"]).sandbox
        == "docker"
    )

    # CLI propagates --sandbox docker and fails closed if Docker is unavailable
    repo = tmp_path / "cli_repo"
    repo.mkdir()
    (repo / "client.py").write_text("url = '/v1/old'\n", encoding="utf-8")
    old_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "paths": {"/v1/old": {"get": {"responses": {"200": {"description": "OK"}}}}},
    })
    new_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "2"},
        "paths": {},
    })

    seen_modes: list[str | None] = []

    def fake_run_pipeline(**kwargs):
        seen_modes.append(os.environ.get("PATCHPR_SANDBOX_MODE"))
        return MigrationResult(verification_passed=True, outcome=MigrationOutcome.VERIFIED)

    monkeypatch.setattr("patchpr.cli.run_pipeline", fake_run_pipeline)
    monkeypatch.delenv("PATCHPR_SANDBOX_MODE", raising=False)

    code = main([
        "run",
        "--old", old_spec,
        "--new", new_spec,
        "--repo", str(repo),
        "--sandbox", "docker",
    ])
    assert code == 0
    assert seen_modes == ["docker"]
    # Restored cleanly after CLI invocation
    assert "PATCHPR_SANDBOX_MODE" not in os.environ

    # Verify CLI fails closed (exit 1) when --sandbox docker is passed and Docker is unavailable
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr("patchpr.cli.run_pipeline", __import__("patchpr.pipeline", fromlist=["run_pipeline"]).run_pipeline)
    monkeypatch.setattr("patchpr.pipeline.generate_patches", lambda *args, **kwargs: [])
    (repo / "client.py").write_text("import httpx\nhttpx.get('/v1/old')\n", encoding="utf-8")
    fail_code = main([
        "run",
        "--old", old_spec,
        "--new", new_spec,
        "--repo", str(repo),
        "--sandbox", "docker",
    ])
    assert fail_code == 1
    assert "docker" in capsys.readouterr().err.lower()
    assert "PATCHPR_SANDBOX_MODE" not in os.environ

    # Verify ADR-001 boundary: patchpr/sandbox/ imports no web, storage, jobs, or GitHub modules
    forbidden = ("patchpr.api", "patchpr.storage", "patchpr.jobs", "patchpr.integrations", "fastapi", "psycopg2")
    for py_file in Path("patchpr/sandbox").glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden)


def test_verify_in_sandbox_docker_mode_applies_verified_edits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """End-to-end mocked Docker verify_in_sandbox applies patches only after container passes."""
    repo = tmp_path / "py_app"
    repo.mkdir()
    (repo / "client.py").write_text("def greet(): return 'old'\n", encoding="utf-8")
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_client.py").write_text(
        "from client import greet\ndef test_greet(): assert greet() == 'new'\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    observed_mounts: list[str] = []

    def fake_run(argv, **kwargs):
        if argv[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr="")
        raise AssertionError(f"Unexpected command: {argv}")

    def fake_popen(argv, **kwargs):
        assert argv[:2] == ["docker", "run"]
        mount = argv[argv.index("-v") + 1]
        assert mount.endswith(":/workspace_src:ro")
        ws_dir = Path(mount.split(":", 1)[0])
        observed_mounts.append((ws_dir / "client.py").read_text(encoding="utf-8"))
        assert argv[argv.index("-w") + 1] == "/workspace"
        assert argv[-3:-1] == ["sh", "-c"]
        assert "python -m pytest" in argv[-1]
        return _make_fake_popen(returncode=0, stdout=b"1 passed\n")(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    edit = PatchEdit(
        file_path="client.py",
        search_block="return 'old'",
        replace_block="return 'new'",
    )
    res = verify_in_sandbox(
        repo_path=repo,
        edits=[edit],
        apply_to_repo=True,
        sandbox_mode="docker",
    )
    assert res.verification_passed is True
    assert observed_mounts == ["def greet(): return 'new'\n"]
    assert (repo / "client.py").read_text(encoding="utf-8") == "def greet(): return 'new'\n"


def test_docker_workspace_cleanup_handles_eperm_with_container_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Mocks shutil.rmtree raising PermissionError once and verifies UID-10001 container cleanup fallback."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setenv("PATCHPR_SANDBOX_IMAGE", "custom-patchpr-sandbox:v1")

    real_rmtree = shutil.rmtree
    rmtree_attempts: list[Path] = []
    docker_cleanup_calls: list[tuple[list[str], dict]] = []

    def fake_rmtree(path, *args, **kwargs):
        rmtree_attempts.append(Path(path))
        if len(rmtree_attempts) == 1:
            raise PermissionError(1, "Operation not permitted", str(path))
        return real_rmtree(path, *args, **kwargs)

    def fake_run(argv, **kwargs):
        docker_cleanup_calls.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "rmtree", fake_rmtree)
    monkeypatch.setattr(subprocess, "run", fake_run)

    with SandboxWorkspace(repo, mode="docker") as ws_path:
        root_dir = ws_path.parent
        assert ws_path.is_dir()

    assert len(rmtree_attempts) == 2
    assert rmtree_attempts[0] == root_dir
    assert rmtree_attempts[1] == root_dir
    assert not root_dir.exists()

    assert len(docker_cleanup_calls) == 1
    argv, kwargs = docker_cleanup_calls[0]
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 15
    assert "--rm" in argv
    assert "--network=none" in argv
    assert argv[argv.index("--user") + 1] == "10001:10001"
    assert argv[argv.index("-v") + 1] == f"{ws_path.resolve()}:/workspace:rw"
    img_idx = argv.index("custom-patchpr-sandbox:v1")
    assert argv[img_idx + 1 :] == [
        "sh",
        "-c",
        "rm -rf /workspace/* /workspace/.[!.]* /workspace/..?*",
    ]

    # In local mode, PermissionError must NOT trigger Docker fallback
    rmtree_attempts.clear()
    docker_cleanup_calls.clear()
    ws_local = SandboxWorkspace(repo, mode="local")
    local_path = ws_local.__enter__()
    try:
        with pytest.raises(PermissionError):
            ws_local.cleanup()
        assert docker_cleanup_calls == []
    finally:
        real_rmtree(local_path, ignore_errors=True)


def test_automation_defaults_to_docker_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Assert github-pr / runner / worker default to 'docker', pin Dockerfile tools, and fail closed without Docker."""
    import inspect

    # 1. Verify Dockerfile.sandbox pins base images and all runtime packages
    dockerfile = Path("docker/Dockerfile.sandbox").read_text(encoding="utf-8")
    # Pinned by tag and digest since 0b6283e (base-image bump, PR #1).
    assert re.search(r"^FROM node:22\.24\.0-bookworm-slim@sha256:[0-9a-f]{64} AS node_runtime$", dockerfile, re.MULTILINE)
    assert re.search(r"^FROM python:3\.12\.16-slim-bookworm@sha256:[0-9a-f]{64}$", dockerfile, re.MULTILINE)
    assert "typescript@5.9.3" in dockerfile
    assert "pytest==8.3.4" in dockerfile
    assert "httpx==0.28.1" in dockerfile
    assert "pydantic==2.10.6" in dockerfile

    # 2. Verify defaults in parsers, runner, and worker even when PATCHPR_SANDBOX_MODE=local
    monkeypatch.setenv("PATCHPR_SANDBOX_MODE", "local")
    assert (
        build_parser().parse_args(["github-pr", "--old", "a", "--new", "b", "--repo", "o/r"]).sandbox
        == "docker"
    )
    assert build_worker_parser().parse_args([]).sandbox == "docker"
    assert inspect.signature(run_github_pr_migration).parameters["sandbox_mode"].default == "docker"
    assert inspect.signature(MigrationWorker.__init__).parameters["sandbox_mode"].default == "docker"

    old_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "paths": {"/v1/users": {"get": {"responses": {"200": {"description": "OK"}}}}},
    })
    new_spec = yaml.dump({
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "2"},
        "paths": {"/v2/users": {"get": {"responses": {"200": {"description": "OK"}}}}},
    })

    # 3. Fail closed when Docker is unavailable: runner NEVER falls back to local
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        "patchpr.integrations.github.runner.clone_workspace",
        lambda **kw: (_ for _ in ()).throw(AssertionError("Must fail closed before cloning")),
    )

    runner_res = run_github_pr_migration(
        old_spec_source=old_spec,
        new_spec_source=new_spec,
        repo_slug="acme/repo",
        token="ghs_test_token_123",
        allow_local_files=True,
    )
    # Phase 3: infrastructure failures (auth, spec fetch, clone, sandbox preflight) are FAILED, not NEEDS_REVIEW.
    assert runner_res.status == GitHubRunStatus.FAILED
    assert runner_res.error_stage == "sandbox"
    assert runner_res.error_message is not None
    assert "docker" in runner_res.error_message.lower()

    # 4. CLI github-pr without --sandbox fails closed with non-zero exit code
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_test_token_123")
    exit_code = main([
        "github-pr",
        "--old", old_spec,
        "--new", new_spec,
        "--repo", "acme/repo",
    ])
    assert exit_code == 1

    # 5. MigrationWorker with default sandbox_mode='docker' fails closed when Docker daemon is unavailable
    db = Database(db_path=tmp_path / "worker_docker.db")
    try:
        repo = JobRepository(db)
        repo.init_schema()
        queue = JobQueue(repo)
        manager = JobManager(repo)
        job, _ = queue.enqueue_job(
            repo_slug="acme/repo",
            old_spec_source="https://example.com/v1.yaml",
            new_spec_source="https://example.com/v2.yaml",
            base_branch="main",
        )

        monkeypatch.setattr(
            "patchpr.integrations.github.client.GitHubClient.fetch_spec",
            lambda self, source, allow_local_files=False: (
                old_spec if "v1" in source else new_spec
            ),
        )
        worker = MigrationWorker(queue=queue, manager=manager, worker_id="w-docker")
        assert worker.sandbox_mode == "docker"
        processed = worker.process_once()
        assert processed is not None
        # Phase 3: sandbox preflight failure is an infrastructure failure -> failed.
        assert processed.status == "failed"
        assert processed.error_stage == "sandbox"
        assert processed.error_message is not None
        assert "docker" in processed.error_message.lower()
    finally:
        db.close()


def test_docker_workspace_preserves_controlled_deps_without_host_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Assert controlled deps stay accessible inside /workspace while external symlinks are stripped and never staged."""
    # 1. Verify clone_workspace(..., allow_dependency_install=True) uses lockfiles & secret-stripped env
    bare_path = tmp_path / "bare.git"
    subprocess.run(["git", "init", "--bare", str(bare_path)], check=True, capture_output=True)
    seed_dir = tmp_path / "seed"
    seed_dir.mkdir()
    subprocess.run(["git", "init", str(seed_dir)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_dir), "config", "user.name", "Seeder"], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "config", "user.email", "seed@example.com"], check=True)
    (seed_dir / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")
    (seed_dir / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (seed_dir / "requirements.txt").write_text("httpx==0.28.1\n", encoding="utf-8")
    (seed_dir / "client.py").write_text("URL = '/v1/users'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_dir), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "remote", "add", "origin", str(bare_path)], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "push", "-u", "origin", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(bare_path), "symbolic-ref", "HEAD", "refs/heads/main"], check=True)

    monkeypatch.setenv("GITHUB_TOKEN", "ghs_secret_clone_tok_999")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_secret_groq_999")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:pass@db.example.com/db")

    dep_calls: list[tuple[list[str], dict[str, str]]] = []
    real_run = subprocess.run

    def spy_dep_run(cmd, env=None, **kwargs):
        if cmd[0] == "npm" or (len(cmd) >= 3 and cmd[1] == "-m" and cmd[2] == "pip"):
            dep_calls.append((list(cmd), dict(env or {})))
            cwd = Path(kwargs["cwd"])
            if cmd[0] == "npm":
                nm_bin = cwd / "node_modules" / ".bin"
                nm_bin.mkdir(parents=True, exist_ok=True)
                ts_bin = cwd / "node_modules" / "typescript" / "bin"
                ts_bin.mkdir(parents=True, exist_ok=True)
                (ts_bin / "tsc").write_text("#!/usr/bin/env node\n", encoding="utf-8")
                (ts_bin / "tsc").chmod(0o700)
                (nm_bin / "tsc").symlink_to("../typescript/bin/tsc")
            else:
                pydeps = cwd / ".patchpr_pydeps"
                pydeps.mkdir(parents=True, exist_ok=True)
                (pydeps / "dep_mod.py").write_text("OK = True\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        return real_run(cmd, env=env, **kwargs)

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.clone.subprocess.run", spy_dep_run)
        td, _, base_sha = clone_workspace(
            repo_slug="acme/deps-repo",
            clone_url_override=str(bare_path),
            allow_dependency_install=True,
        )

    try:
        assert len(dep_calls) == 2
        npm_cmd, npm_env = dep_calls[0]
        assert npm_cmd == ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
        pip_cmd, pip_env = dep_calls[1]
        assert "--no-deps" not in pip_cmd  # transitive deps resolve (wheels only)
        assert "--only-binary=:all:" in pip_cmd
        assert "--target" in pip_cmd

        for dep_env in (npm_env, pip_env):
            assert "GITHUB_TOKEN" not in dep_env
            assert "GROQ_API_KEY" not in dep_env
            assert "DATABASE_URL" not in dep_env
            assert dep_env.get("npm_config_ignore_scripts") == "true"

        cloned_repo = Path(td.name) / "repo"

        # Plant external secret & escaping symlinks inside node_modules and repo
        outside_dir = tmp_path / "host_outside"
        outside_dir.mkdir()
        outside_secret = outside_dir / "secret.txt"
        outside_secret.write_text("HOST_SECRET", encoding="utf-8")
        (cloned_repo / "node_modules" / "evil_escape").symlink_to(outside_secret)
        (cloned_repo / "escape_top").symlink_to(outside_dir)

        # 2. Docker workspace prep keeps controlled deps & contained .bin symlink, strips escaping symlinks
        with SandboxWorkspace(cloned_repo, mode="docker") as ws_path:
            assert (ws_path / "node_modules" / "typescript" / "bin" / "tsc").is_file()
            assert (ws_path / "node_modules" / ".bin" / "tsc").is_symlink()
            assert (ws_path / "node_modules" / ".bin" / "tsc").resolve().is_relative_to(ws_path.resolve())
            assert ((ws_path / "node_modules" / "typescript" / "bin" / "tsc").stat().st_mode & 0o111) == 0o111
            assert (ws_path / ".patchpr_pydeps" / "dep_mod.py").is_file()
            assert not (ws_path / "node_modules" / "evil_escape").exists()
            assert not (ws_path / "node_modules" / "evil_escape").is_symlink()
            assert not (ws_path / "escape_top").exists()
            assert not (ws_path / "escape_top").is_symlink()

            # Docker argv injects PYTHONPATH=/workspace/.patchpr_pydeps
            argv = DockerSandboxExecutor()._build_docker_run_argv(
                container_name="test-c",
                container_cmd="python -m pytest",
                working_dir=ws_path,
                sandbox_path=ws_path,
            )
            assert "PYTHONPATH=/workspace/.patchpr_pydeps" in _extract_env_pairs(argv)

        # Remove planted escaping symlink so branches.py operates on clean controlled deps
        (cloned_repo / "node_modules" / "evil_escape").unlink()
        (cloned_repo / "escape_top").unlink()

        # 3. branches.py rejects direct edits targeting controlled dep dirs and NEVER commits node_modules/.patchpr_pydeps
        with pytest.raises(ValueError, match="protected directory"):
            prepare_and_push_migration_branch(
                workspace_path=cloned_repo,
                base_commit_sha=base_sha,
                edits=[PatchEdit(file_path=".patchpr_pydeps/dep_mod.py", search_block="OK", replace_block="BAD")],
                repo_slug="acme/deps-repo",
                branch_name_override="patchpr/bad-dep-edit",
            )

        # Reset checkout and verify valid edit commits ONLY client.py (no node_modules or .patchpr_pydeps)
        subprocess.run(["git", "-C", str(cloned_repo), "checkout", base_sha], check=True, capture_output=True)
        branch = prepare_and_push_migration_branch(
            workspace_path=cloned_repo,
            base_commit_sha=base_sha,
            edits=[PatchEdit(file_path="client.py", search_block="URL = '/v1/users'", replace_block="URL = '/v2/users'")],
            repo_slug="acme/deps-repo",
            branch_name_override="patchpr/deps-clean",
        )
        assert branch == "patchpr/deps-clean"
        committed_files = subprocess.run(
            ["git", "-C", str(bare_path), "ls-tree", "-r", "--name-only", branch],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        assert "client.py" in committed_files
        assert not any(f.startswith(("node_modules/", ".patchpr_pydeps/")) or f in ("node_modules", ".patchpr_pydeps") for f in committed_files)
    finally:
        td.cleanup()


def test_streaming_executor_kills_runaway_output_without_memory_spike(tmp_path: Path):
    """Spawns a real >3 MB stdout generator and verifies early kill, 64 KB cap, and non-zero exit."""
    bomb_cmd = (
        f'"{sys.executable}" -c '
        '"import sys; chunk = b\'X\' * 65536; '
        '[sys.stdout.buffer.write(chunk) or sys.stdout.buffer.flush() for _ in range(64)]"'
    )
    res = LocalSubprocessExecutor().execute(bomb_cmd, tmp_path, tmp_path, timeout=30)
    assert res.returncode != 0
    assert res.timed_out is False
    assert "[OUTPUT TRUNCATED / LIMIT EXCEEDED]" in res.output
    assert len(res.output.encode("utf-8")) <= MAX_OUTPUT_BYTES


def test_docker_executor_mounts_host_ro_and_bounded_tmpfs_workspace(tmp_path: Path):
    """Asserts docker run mounts host workspace :ro at /workspace_src and bounds /workspace tmpfs."""
    ws = tmp_path / "ws"
    sub = ws / "packages" / "api"
    sub.mkdir(parents=True)

    argv = DockerSandboxExecutor(check_daemon=False, max_workspace_mb=128)._build_docker_run_argv(
        container_name="patchpr-sbx-ro-test",
        container_cmd="python -m pytest",
        working_dir=sub,
        sandbox_path=ws,
    )

    mount_specs = [argv[i + 1] for i, tok in enumerate(argv) if tok == "-v"]
    assert mount_specs == [f"{ws.resolve()}:/workspace_src:ro"]
    assert not any(":rw" in m for m in mount_specs)

    tmpfs_specs = [argv[i + 1] for i, tok in enumerate(argv) if tok == "--tmpfs"]
    assert "/tmp:rw,noexec,nosuid,size=64m" in tmpfs_specs
    assert any(
        spec.startswith("/workspace:rw,exec,nosuid,nodev,size=128m,mode=1777")
        for spec in tmpfs_specs
    )
    assert argv[argv.index("-w") + 1] == "/workspace"
    wrapped = argv[-1]
    assert "/workspace_src" in wrapped
    assert "/workspace/" in wrapped
    assert "cd /workspace/packages/api" in wrapped
    assert "python -m pytest" in wrapped
