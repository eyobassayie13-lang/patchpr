"""Offline unit and ADR-002 security tests for PatchPR's Docker & Local sandbox."""

import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
import yaml

from patchpr.cli import build_parser, main
from patchpr.models import MigrationResult, PatchEdit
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
from patchpr.verifier import detect_test_command, verify_in_sandbox


def _extract_env_pairs(argv: list[str]) -> list[str]:
    pairs: list[str] = []
    for idx, tok in enumerate(argv):
        if tok == "-e" and idx + 1 < len(argv):
            pairs.append(argv[idx + 1])
    return pairs


def test_docker_executor_enforces_all_adr002_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Mocks subprocess.run and asserts exact ADR-002 security flags and zero leaked secrets."""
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

    recorded_calls: list[tuple[list[str], dict]] = []

    def fake_run(argv, **kwargs):
        recorded_calls.append((list(argv), dict(kwargs)))
        if argv[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="2 passed\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    executor = DockerSandboxExecutor()
    result = executor.execute(
        cmd=f"{sys.executable} -m pytest",
        working_dir=subproj,
        sandbox_path=workspace,
        timeout=45,
    )

    assert result == ExecutionResult(returncode=0, output="2 passed\n", timed_out=False)

    run_calls = [(argv, kw) for argv, kw in recorded_calls if argv[:2] == ["docker", "run"]]
    assert len(run_calls) == 1
    argv, kwargs = run_calls[0]

    # Never shell=True on host
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 45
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
    assert argv[argv.index("--user") + 1] == "10001:10001"
    assert argv[argv.index("-v") + 1] == f"{workspace.resolve()}:/workspace:rw"
    assert argv[argv.index("-w") + 1] == "/workspace/backend"

    # Only minimal safe -e vars (including tmpfs cache redirects for pytest & npm)
    env_pairs = _extract_env_pairs(argv)
    assert set(env_pairs) == {
        "PYTHONDONTWRITEBYTECODE=1",
        "HOME=/tmp",
        "CI=true",
        "PYTEST_ADDOPTS=-o cache_dir=/tmp/.pytest_cache",
        "npm_config_cache=/tmp/.npm",
    }

    # Image and rewritten container command
    img_idx = argv.index("custom-patchpr-sandbox:v1")
    assert argv[img_idx + 1 :] == ["sh", "-c", "python -m pytest"]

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
        if argv[:2] == ["docker", "run"]:
            return subprocess.CompletedProcess(argv, 125, stdout="", stderr="Unable to find image")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run_125)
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

    def fake_run(argv, **kwargs):
        calls.append((list(argv), dict(kwargs)))
        if argv[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr="")
        if argv[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(
                cmd=argv,
                timeout=30,
                output=b"partial stdout",
                stderr=b"partial stderr",
            )
        if argv[:3] == ["docker", "rm", "-f"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise AssertionError(f"Unexpected docker command: {argv}")

    monkeypatch.setattr(subprocess, "run", fake_run)

    res = DockerSandboxExecutor().execute("python -m pytest", repo, repo, timeout=30)
    assert res.timed_out is True
    assert res.returncode != 0
    assert "timed out after 30s" in res.output
    assert "partial stdout" in res.output

    run_calls = [argv for argv, _ in calls if argv[:2] == ["docker", "run"]]
    rm_calls = [(argv, kw) for argv, kw in calls if argv[:3] == ["docker", "rm", "-f"]]
    assert len(run_calls) == 1
    assert len(rm_calls) == 1

    container_name = run_calls[0][run_calls[0].index("--name") + 1]
    assert rm_calls[0][0] == ["docker", "rm", "-f", container_name]
    assert rm_calls[0][1]["shell"] is False

    # Verify verify_in_sandbox does not apply edits when container times out
    calls.clear()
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
    huge_stdout = ("A" * 90_000) + "\ngsk_leaky_secret_token_999999999\n"
    huge_stderr = "B" * 90_000

    # 1. LocalSubprocessExecutor
    def fake_local_run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 1, stdout=huge_stdout, stderr=huge_stderr)

    monkeypatch.setattr(subprocess, "run", fake_local_run)
    local_res = LocalSubprocessExecutor().execute("echo big", tmp_path, tmp_path)
    assert len(local_res.output.encode("utf-8")) <= MAX_OUTPUT_BYTES
    assert "truncated" in local_res.output
    assert "gsk_leaky_secret_token_999999999" not in local_res.output

    # 2. DockerSandboxExecutor
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    def fake_docker_run(argv, **kwargs):
        if argv[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(argv, 0, stdout="29.0.0\n", stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout=huge_stdout, stderr=huge_stderr)

    monkeypatch.setattr(subprocess, "run", fake_docker_run)
    docker_res = DockerSandboxExecutor().execute("pytest", tmp_path, tmp_path)
    assert len(docker_res.output.encode("utf-8")) <= MAX_OUTPUT_BYTES
    assert "truncated" in docker_res.output
    assert "gsk_leaky_secret_token_999999999" not in docker_res.output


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
        == "local"
    )

    monkeypatch.setenv("PATCHPR_SANDBOX_MODE", "docker")
    assert build_parser().parse_args(["run"]).sandbox == "docker"
    assert build_parser().parse_args(["run", "--sandbox", "local"]).sandbox == "local"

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
        return MigrationResult(verification_passed=True)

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
        if argv[:2] == ["docker", "run"]:
            mount = argv[argv.index("-v") + 1]
            ws_dir = Path(mount.split(":", 1)[0])
            observed_mounts.append((ws_dir / "client.py").read_text(encoding="utf-8"))
            assert argv[argv.index("-w") + 1] == "/workspace"
            assert argv[-3:] == ["sh", "-c", "python -m pytest"]
            return subprocess.CompletedProcess(argv, 0, stdout="1 passed\n", stderr="")
        raise AssertionError(f"Unexpected command: {argv}")

    monkeypatch.setattr(subprocess, "run", fake_run)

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
