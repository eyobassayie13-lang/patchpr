"""Hardened sandbox command execution (local subprocess & ADR-002 Docker container)."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Optional
from urllib.parse import urlsplit
import uuid

MAX_OUTPUT_BYTES = 64 * 1024
DEFAULT_DOCKER_IMAGE = "patchpr-sandbox:latest"
CONTAINER_UID_GID = "10001:10001"
CONTAINER_WORKSPACE = "/workspace"

SAFE_ENV_ALLOWLIST = frozenset({
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "VIRTUAL_ENV",
    "PYTHONPATH",
    "NODE_PATH",
    "CI",
})

BLOCKED_ENV_VARS = frozenset({
    "GROQ_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GITHUB_APP_PRIVATE_KEY",
    "DATABASE_URL",
    "OPENAI_API_KEY",
})

_SECRET_ENV_VARS = (
    "GROQ_API_KEY",
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN",
    "GITHUB_APP_PRIVATE_KEY",
    "GITHUB_WEBHOOK_SECRET",
    "PATCHPR_WEBHOOK_SECRET",
)

_SECRET_PATTERNS = (
    re.compile(r"gsk_[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"gh[opsu]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}"),
    re.compile(r"AUTHORIZATION:\s*basic\s+[A-Za-z0-9+/=]{10,}", re.IGNORECASE),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
    ),
)

_HOST_PYTHON_CMD_RE = re.compile(
    r"(^|&&\s*|\|\|\s*|;\s*)(?:\"[^\"]*?/python(?:\d+(?:\.\d+)*)?\"|'[^']*?/python(?:\d+(?:\.\d+)*)?'|/\S*?/python(?:\d+(?:\.\d+)*)?)(?=\s|$)"
)
_LOCAL_TSC_CMD_RE = re.compile(
    r"(^|&&\s*|\|\|\s*|;\s*)(?:\./node_modules/\.bin/tsc|npx(?:\s+--no-install)?\s+tsc)(?=\s|$)"
)


@dataclass(frozen=True)
class ExecutionResult:
    """Result of executing a verification command inside a sandbox."""

    returncode: int
    output: str
    timed_out: bool = False


def resolve_sandbox_mode(sandbox_mode: Optional[str] = None) -> str:
    """Resolves and validates sandbox execution mode ('local' or 'docker')."""
    raw = (
        sandbox_mode
        if sandbox_mode is not None
        else os.environ.get("PATCHPR_SANDBOX_MODE", "local")
    )
    normalized = raw.strip().lower() or "local"
    if normalized not in ("local", "docker"):
        raise ValueError(
            f"Unsupported sandbox mode {raw!r}; expected 'local' or 'docker'."
        )
    return normalized


def _build_sandbox_env(
    working_dir: Path,
    sandbox_path: Optional[Path] = None,
    base_env: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Builds a minimal, sanitized environment dictionary for local verification subprocesses.

    Only forwards safe runtime variables from base_env (or os.environ), explicitly stripping
    any API keys, database credentials, or ambient host secrets.
    """
    source_env = base_env if base_env is not None else os.environ
    root_path = sandbox_path or working_dir

    env: dict[str, str] = {}
    for key in SAFE_ENV_ALLOWLIST:
        if key in source_env and key not in BLOCKED_ENV_VARS:
            env[key] = source_env[key]

    py_paths: list[str] = []
    for candidate in (
        working_dir / ".patchpr_pydeps",
        root_path / ".patchpr_pydeps",
    ):
        if candidate.is_dir():
            c_str = str(candidate)
            if c_str not in py_paths:
                py_paths.append(c_str)
    for base_dir in (str(working_dir), str(root_path)):
        if base_dir not in py_paths:
            py_paths.append(base_dir)
    py_path = os.pathsep.join(py_paths)
    if "PYTHONPATH" in env and env["PYTHONPATH"]:
        env["PYTHONPATH"] = f"{py_path}{os.pathsep}{env['PYTHONPATH']}"
    else:
        env["PYTHONPATH"] = py_path

    return env


def _redact_secrets(text: str) -> str:
    """Redacts known runtime secrets and credential patterns from sandbox output."""
    if not text:
        return ""

    redacted = text
    for var in _SECRET_ENV_VARS:
        val = os.environ.get(var, "").strip()
        if len(val) >= 8:
            redacted = redacted.replace(val, "[REDACTED]")
            if "\\n" in val:
                redacted = redacted.replace(val.replace("\\n", "\n"), "[REDACTED]")

    db_url = os.environ.get("DATABASE_URL", "").strip()
    if "://" in db_url:
        try:
            parsed = urlsplit(db_url)
            if parsed.password and len(parsed.password) >= 8:
                redacted = redacted.replace(parsed.password, "[REDACTED]")
        except ValueError:
            pass

    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)

    return redacted


def _truncate_output(text: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Caps captured output to max_bytes UTF-8, preserving head and tail context."""
    if not text:
        return ""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text

    marker = "\n...[output truncated]...\n"
    marker_bytes = len(marker.encode("utf-8"))
    budget = max(0, max_bytes - marker_bytes)
    head_bytes = budget // 2
    tail_bytes = budget - head_bytes
    head = raw[:head_bytes].decode("utf-8", errors="ignore")
    tail = raw[-tail_bytes:].decode("utf-8", errors="ignore") if tail_bytes > 0 else ""
    return f"{head}{marker}{tail}"


def _format_output(raw_output: str) -> str:
    return _truncate_output(_redact_secrets(raw_output))


def rewrite_command_for_container(cmd: str) -> str:
    """Normalizes host-specific binary paths in commands to container-local binaries."""
    rewritten = cmd.strip()
    # Replace exact current host sys.executable if present at command start.
    for candidate in (f'"{sys.executable}"', f"'{sys.executable}'", sys.executable):
        if rewritten == candidate:
            rewritten = "python"
            break
        if rewritten.startswith(candidate + " "):
            rewritten = "python" + rewritten[len(candidate):]
            break

    rewritten = _HOST_PYTHON_CMD_RE.sub(r"\1python", rewritten)
    rewritten = _LOCAL_TSC_CMD_RE.sub(r"\1tsc", rewritten)
    return rewritten


def _decode_timeout_stream(stream: Optional[str | bytes]) -> str:
    if stream is None:
        return ""
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    return stream


class SandboxExecutor(ABC):
    """Interface for running verification commands inside an isolated sandbox."""

    @abstractmethod
    def execute(
        self,
        cmd: str,
        working_dir: Path,
        sandbox_path: Optional[Path] = None,
        timeout: int = 60,
    ) -> ExecutionResult:
        """Executes cmd within working_dir under sandbox isolation."""


class LocalSubprocessExecutor(SandboxExecutor):
    """Local subprocess executor preserving sanitized allowlist env, timeout, and output cap."""

    def execute(
        self,
        cmd: str,
        working_dir: Path,
        sandbox_path: Optional[Path] = None,
        timeout: int = 60,
    ) -> ExecutionResult:
        env = _build_sandbox_env(working_dir=working_dir, sandbox_path=sandbox_path)
        try:
            proc = subprocess.run(
                cmd,
                shell=True,
                cwd=working_dir,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            output = proc.stdout or ""
            if proc.stderr:
                output += ("\n" if output else "") + proc.stderr
            return ExecutionResult(
                returncode=proc.returncode,
                output=_format_output(output),
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            return ExecutionResult(
                returncode=-1,
                output=f"Test execution timed out after {exc.timeout}s",
                timed_out=True,
            )
        except Exception as exc:
            return ExecutionResult(
                returncode=-1,
                output=_format_output(f"Test execution command failed: {exc}"),
                timed_out=False,
            )


class DockerSandboxExecutor(SandboxExecutor):
    """Hardened Docker container executor enforcing ADR-002 security controls."""

    def __init__(self, image: Optional[str] = None, check_daemon: bool = True) -> None:
        env_image = os.environ.get("PATCHPR_SANDBOX_IMAGE", "").strip()
        self.image = (image or env_image or DEFAULT_DOCKER_IMAGE).strip()
        self.check_daemon = check_daemon

    def ensure_available(self) -> None:
        """Fails closed with RuntimeError when docker CLI or daemon is unavailable."""
        if shutil.which("docker") is None:
            raise RuntimeError(
                "Docker sandbox mode selected, but 'docker' binary was not found in PATH."
            )
        if not self.check_daemon:
            return

        try:
            probe = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(
                f"Docker sandbox mode selected, but Docker daemon check failed: {_redact_secrets(str(exc))}"
            ) from exc

        if probe.returncode != 0:
            detail = _redact_secrets(probe.stderr or probe.stdout).strip()
            raise RuntimeError(
                f"Docker sandbox mode selected, but Docker daemon is unavailable: {detail or 'non-zero exit'}"
            )

    def _build_docker_run_argv(
        self,
        container_name: str,
        container_cmd: str,
        working_dir: Path,
        sandbox_path: Optional[Path] = None,
    ) -> list[str]:
        sandbox_root = (sandbox_path or working_dir).resolve()
        resolved_cwd = working_dir.resolve()
        if not resolved_cwd.is_relative_to(sandbox_root):
            raise ValueError(
                f"Working directory {resolved_cwd} escapes sandbox root {sandbox_root}"
            )

        rel_cwd = resolved_cwd.relative_to(sandbox_root)
        container_workdir = (
            CONTAINER_WORKSPACE
            if rel_cwd == Path(".")
            else f"{CONTAINER_WORKSPACE}/{rel_cwd.as_posix()}"
        )

        pydeps_paths: list[str] = []
        if (resolved_cwd / ".patchpr_pydeps").is_dir():
            pydeps_paths.append(f"{container_workdir}/.patchpr_pydeps")
        if (sandbox_root / ".patchpr_pydeps").is_dir():
            root_pydeps = f"{CONTAINER_WORKSPACE}/.patchpr_pydeps"
            if root_pydeps not in pydeps_paths:
                pydeps_paths.append(root_pydeps)

        argv = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            CONTAINER_UID_GID,
            "--cpus=1.0",
            "--memory=512m",
            "--memory-swap=512m",
            "--pids-limit=128",
            "-v",
            f"{sandbox_root}:{CONTAINER_WORKSPACE}:rw",
            "-w",
            container_workdir,
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "HOME=/tmp",
            "-e",
            "CI=true",
            "-e",
            "PYTEST_ADDOPTS=-o cache_dir=/tmp/.pytest_cache",
            "-e",
            "npm_config_cache=/tmp/.npm",
        ]
        if pydeps_paths:
            argv.extend(["-e", f"PYTHONPATH={':'.join(pydeps_paths)}"])
        argv.extend([
            self.image,
            "sh",
            "-c",
            container_cmd,
        ])
        return argv

    def execute(
        self,
        cmd: str,
        working_dir: Path,
        sandbox_path: Optional[Path] = None,
        timeout: int = 60,
    ) -> ExecutionResult:
        self.ensure_available()
        container_name = f"patchpr-sbx-{uuid.uuid4().hex}"
        container_cmd = rewrite_command_for_container(cmd)
        argv = self._build_docker_run_argv(
            container_name=container_name,
            container_cmd=container_cmd,
            working_dir=working_dir,
            sandbox_path=sandbox_path,
        )

        cleanup_required = True
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            cleanup_required = proc.returncode == 125
            output = proc.stdout or ""
            if proc.stderr:
                output += ("\n" if output else "") + proc.stderr
            formatted = _format_output(output)
            if proc.returncode == 125:
                raise RuntimeError(
                    f"Docker sandbox failed to run container ({self.image}, exit 125): {formatted.strip()}"
                )
            return ExecutionResult(
                returncode=proc.returncode,
                output=formatted,
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = _decode_timeout_stream(exc.stdout)
            stderr = _decode_timeout_stream(exc.stderr)
            partial = stdout + (("\n" if stdout and stderr else "") + stderr if stderr else "")
            timeout_msg = f"Test execution timed out after {timeout}s"
            combined = f"{timeout_msg}\n{partial}".strip() if partial else timeout_msg
            return ExecutionResult(
                returncode=-1,
                output=_format_output(combined),
                timed_out=True,
            )
        except OSError as exc:
            raise RuntimeError(
                f"Docker sandbox execution error: {_redact_secrets(str(exc))}"
            ) from exc
        finally:
            if cleanup_required:
                try:
                    subprocess.run(
                        ["docker", "rm", "-f", container_name],
                        shell=False,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                except Exception:
                    pass


def create_executor(sandbox_mode: Optional[str] = None) -> SandboxExecutor:
    """Creates and validates the configured SandboxExecutor without silent downgrades."""
    mode = resolve_sandbox_mode(sandbox_mode)
    if mode == "docker":
        executor = DockerSandboxExecutor()
        executor.ensure_available()
        return executor
    return LocalSubprocessExecutor()
