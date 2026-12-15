"""Hardened sandbox command execution (streaming bounded Popen & ADR-002 Docker container)."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urlsplit
import uuid

from patchpr.models import SandboxUnavailableError

MAX_OUTPUT_BYTES = 64 * 1024
MAX_TOTAL_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_DOCKER_IMAGE = "patchpr-sandbox:latest"
DEFAULT_DOCKER_WORKSPACE_MB = 128
DEFAULT_DOCKER_MAX_FILES = 10_000
DEFAULT_DOCKER_NR_INODES = 16_384
CONTAINER_UID_GID = "10001:10001"
CONTAINER_WORKSPACE = "/workspace"
CONTAINER_SRC_MOUNT = "/workspace_src"
_OUTPUT_LIMIT_NOTICE = "[OUTPUT TRUNCATED / LIMIT EXCEEDED]"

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
    re.compile(r"gh[opsur]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"ppr_(?:tnt|ses)_[A-Za-z0-9]{16,}"),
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


def _resolve_positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return value


DEFAULT_VERIFY_COMMAND_TIMEOUT_SECONDS = 60
DEFAULT_DOCKER_MEMORY_MB = 512
DEFAULT_DOCKER_CPUS = 1.0
DEFAULT_DOCKER_PIDS_LIMIT = 128


def _resolve_bounded_number_env(name: str, default: float, minimum: float, maximum: float, *, integer: bool) -> float:
    """Reads a numeric limit from the environment; out-of-range values fail closed (never clamped)."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw) if integer else float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number between {minimum} and {maximum}, got {raw!r}") from exc
    if not (minimum <= value <= maximum):
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {raw!r}")
    return value


def get_verify_command_timeout() -> int:
    """Per-command verification timeout (PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS, default 60, 1-3600).

    Still bounded by the workspace lifetime (PATCHPR_MAX_WORKSPACE_LIFETIME_SECONDS).
    """
    return int(
        _resolve_bounded_number_env(
            "PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS", DEFAULT_VERIFY_COMMAND_TIMEOUT_SECONDS, 1, 3600, integer=True
        )
    )


def get_docker_resource_limits() -> dict[str, float]:
    """Docker sandbox limits: memory (MB, no swap), CPUs and PIDs, each validated against a safe range."""
    return {
        "memory_mb": _resolve_bounded_number_env(
            "PATCHPR_DOCKER_MEMORY_MB", DEFAULT_DOCKER_MEMORY_MB, 64, 32768, integer=True
        ),
        "cpus": _resolve_bounded_number_env("PATCHPR_DOCKER_CPUS", DEFAULT_DOCKER_CPUS, 0.1, 16.0, integer=False),
        "pids_limit": _resolve_bounded_number_env(
            "PATCHPR_DOCKER_PIDS_LIMIT", DEFAULT_DOCKER_PIDS_LIMIT, 16, 4096, integer=True
        ),
    }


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

    # Ensure active interpreter's bin dir (e.g. venv/bin for `pytest`) is resolvable without mutating command strings
    exec_bin_dir = str(Path(sys.executable).parent)
    if exec_bin_dir:
        current_path = env.get("PATH", "")
        path_parts = current_path.split(os.pathsep) if current_path else []
        if exec_bin_dir not in path_parts:
            env["PATH"] = f"{exec_bin_dir}{os.pathsep}{current_path}" if current_path else exec_bin_dir

    return env


def build_dep_fetch_host_env(base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Builds a minimal secret-free host environment for containerized dependency fetches."""
    source_env = base_env if base_env is not None else os.environ
    env: dict[str, str] = {}
    for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "DOCKER_HOST"):
        if key in source_env and key not in BLOCKED_ENV_VARS:
            env[key] = source_env[key]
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


def _format_output(raw_output: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Redacts credentials by content, then truncates (never the reverse: truncating first could
    cut a secret in half so that no pattern recognises the remaining fragment)."""
    # Lazy import: patchpr.redaction imports this module.
    from patchpr.redaction import redact_for_llm

    return _truncate_output(redact_for_llm(raw_output), max_bytes=max_bytes)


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


def _wrap_container_command(
    container_cmd: str,
    *,
    container_workdir: str,
    max_files: int,
) -> str:
    """Copies read-only /workspace_src into bounded tmpfs /workspace, checks file count, then executes."""
    quoted_wd = shlex.quote(container_workdir)
    return (
        "file_count=$(find /workspace_src \\( -type f -o -type l \\) | wc -l) && "
        f'if [ "$file_count" -gt {max_files} ]; then '
        f'echo "Workspace file count quota exceeded: $file_count > {max_files}" >&2; exit 1; '
        "fi && "
        "for entry in /workspace_src/* /workspace_src/.[!.]* /workspace_src/..?*; do "
        '[ -e "$entry" ] || [ -L "$entry" ] || continue; '
        'cp -a "$entry" /workspace/ || exit 1; '
        "done && "
        f"cd {quoted_wd} && "
        f"{container_cmd}"
    )


def _decode_timeout_stream(stream: Optional[str | bytes]) -> str:
    if stream is None:
        return ""
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    return stream


def _terminate_popen_process(proc: Any) -> None:
    """Terminates a Popen process (and its POSIX process group when detached) cleanly."""
    pid = getattr(proc, "pid", None)
    if os.name == "posix" and isinstance(pid, int) and pid > 0:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        proc.wait(timeout=1.0)
        return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=2.0)
    except Exception:
        pass


class _BoundedStreamBuffer:
    """Thread-safe ring buffer capping retained memory to max_captured_bytes while tracking total emitted."""

    def __init__(self, max_captured_bytes: int, max_total_bytes: int) -> None:
        self.max_captured_bytes = max(256, max_captured_bytes)
        self.max_total_bytes = max(self.max_captured_bytes, max_total_bytes)
        self._head_budget = self.max_captured_bytes // 2
        self._tail_budget = self.max_captured_bytes - self._head_budget
        self._head = bytearray()
        self._tail = bytearray()
        self.total_emitted_bytes = 0
        self.truncated = False
        self.limit_exceeded = False
        self._lock = threading.Lock()

    def append(self, chunk: bytes) -> bool:
        """Appends chunk up to memory cap; returns True if max_total_bytes was just exceeded."""
        if not chunk:
            return False
        with self._lock:
            self.total_emitted_bytes += len(chunk)
            if self.total_emitted_bytes > self.max_total_bytes:
                was_exceeded = self.limit_exceeded
                self.limit_exceeded = True
                self.truncated = True
                return not was_exceeded

            remaining_head = self._head_budget - len(self._head)
            if remaining_head > 0:
                head_slice = chunk[:remaining_head]
                self._head.extend(head_slice)
                remainder = chunk[remaining_head:]
            else:
                remainder = chunk

            if remainder:
                self._tail.extend(remainder)
                if len(self._tail) > self._tail_budget:
                    self.truncated = True
                    del self._tail[: len(self._tail) - self._tail_budget]
            return False

    def render(self) -> str:
        with self._lock:
            head_text = self._head.decode("utf-8", errors="replace")
            tail_text = self._tail.decode("utf-8", errors="replace")
            if self.truncated:
                return f"{head_text}\n...[output truncated]...\n{tail_text}"
            return f"{head_text}{tail_text}"


def _stream_popen_process(
    cmd: str | list[str],
    *,
    shell: bool,
    cwd: Optional[Path] = None,
    env: Optional[dict[str, str]] = None,
    timeout: int = 60,
    max_captured_bytes: int = MAX_OUTPUT_BYTES,
    max_total_output_bytes: int = MAX_TOTAL_OUTPUT_BYTES,
    on_abort: Optional[Callable[[], None]] = None,
) -> tuple[int, str, bool, bool]:
    """Runs command with Popen + concurrent pipe reader threads, enforcing output & timeout caps."""
    popen_kwargs: dict[str, Any] = {
        "shell": shell,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if cwd is not None:
        popen_kwargs["cwd"] = cwd
    if env is not None:
        popen_kwargs["env"] = env
    if os.name == "posix" and shell:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    capture = _BoundedStreamBuffer(
        max_captured_bytes=max_captured_bytes,
        max_total_bytes=max_total_output_bytes,
    )
    abort_event = threading.Event()
    eof_count = 0
    eof_lock = threading.Lock()
    all_streams_closed = threading.Event()

    def _drain_stream(stream: Any, is_stderr: bool = False) -> None:
        nonlocal eof_count
        sep_added = False
        try:
            while stream is not None:
                chunk = stream.read(8192)
                if not chunk:
                    break
                if isinstance(chunk, str):
                    chunk_bytes = chunk.encode("utf-8", errors="replace")
                else:
                    chunk_bytes = bytes(chunk)
                if is_stderr and not sep_added:
                    sep_added = True
                    if capture.total_emitted_bytes > 0 and not chunk_bytes.startswith(b"\n"):
                        chunk_bytes = b"\n" + chunk_bytes
                if capture.append(chunk_bytes):
                    abort_event.set()
        except Exception:
            pass
        finally:
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
            with eof_lock:
                eof_count += 1
                if eof_count >= 2:
                    all_streams_closed.set()

    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, False), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, True), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    limit_exceeded = False
    deadline = time.monotonic() + max(0.05, float(timeout))
    returncode: Optional[int] = None

    try:
        while True:
            if abort_event.is_set():
                limit_exceeded = True
                if on_abort is not None:
                    on_abort()
                _terminate_popen_process(proc)
                returncode = -1
                break

            try:
                returncode = proc.wait(timeout=0.05)
                break
            except subprocess.TimeoutExpired as exc:
                if exc.stdout is not None or exc.stderr is not None:
                    # Handle mocked Popen.wait() raising TimeoutExpired immediately with streams.
                    partial_out = _decode_timeout_stream(exc.stdout)
                    partial_err = _decode_timeout_stream(exc.stderr)
                    if partial_out:
                        capture.append(partial_out.encode("utf-8", errors="replace"))
                    if partial_err:
                        capture.append(("\n" + partial_err).encode("utf-8", errors="replace"))
                    timed_out = True
                    if on_abort is not None:
                        on_abort()
                    _terminate_popen_process(proc)
                    returncode = -1
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    if on_abort is not None:
                        on_abort()
                    _terminate_popen_process(proc)
                    returncode = -1
                    break
    finally:
        all_streams_closed.wait(timeout=2.0)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    if capture.limit_exceeded:
        limit_exceeded = True
    if limit_exceeded and (returncode is None or returncode == 0):
        returncode = 1

    rendered = capture.render()
    if limit_exceeded:
        notice = (
            f"{_OUTPUT_LIMIT_NOTICE} Output exceeded {max_total_output_bytes} bytes; "
            "process terminated.\n"
        )
        rendered = _format_output(
            f"{notice}{rendered}",
            max_bytes=max_captured_bytes,
        )
    elif timed_out:
        timeout_msg = f"Test execution timed out after {timeout}s"
        combined = f"{timeout_msg}\n{rendered}".strip() if rendered.strip() else timeout_msg
        rendered = _format_output(combined, max_bytes=max_captured_bytes)
    else:
        rendered = _format_output(rendered, max_bytes=max_captured_bytes)

    return (returncode if returncode is not None else -1), rendered, timed_out, limit_exceeded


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
    """Local subprocess executor with streaming bounded output capture, allowlist env, and timeouts."""

    def __init__(
        self,
        max_captured_bytes: int = MAX_OUTPUT_BYTES,
        max_total_output_bytes: int = MAX_TOTAL_OUTPUT_BYTES,
    ) -> None:
        self.max_captured_bytes = max_captured_bytes
        self.max_total_output_bytes = max_total_output_bytes

    def execute(
        self,
        cmd: str,
        working_dir: Path,
        sandbox_path: Optional[Path] = None,
        timeout: int = 60,
    ) -> ExecutionResult:
        env = _build_sandbox_env(working_dir=working_dir, sandbox_path=sandbox_path)
        try:
            returncode, output, timed_out, _ = _stream_popen_process(
                cmd,
                shell=True,
                cwd=working_dir,
                env=env,
                timeout=timeout,
                max_captured_bytes=self.max_captured_bytes,
                max_total_output_bytes=self.max_total_output_bytes,
            )
            return ExecutionResult(
                returncode=returncode,
                output=output,
                timed_out=timed_out,
            )
        except Exception as exc:
            return ExecutionResult(
                returncode=-1,
                output=_format_output(
                    f"Test execution command failed: {exc}",
                    max_bytes=self.max_captured_bytes,
                ),
                timed_out=False,
            )


class DockerSandboxExecutor(SandboxExecutor):
    """Hardened Docker container executor enforcing ADR-002 security and bounded tmpfs controls."""

    def __init__(
        self,
        image: Optional[str] = None,
        check_daemon: bool = True,
        max_workspace_mb: Optional[int] = None,
        max_workspace_files: Optional[int] = None,
        max_captured_bytes: int = MAX_OUTPUT_BYTES,
        max_total_output_bytes: int = MAX_TOTAL_OUTPUT_BYTES,
    ) -> None:
        env_image = os.environ.get("PATCHPR_SANDBOX_IMAGE", "").strip()
        self.image = (image or env_image or DEFAULT_DOCKER_IMAGE).strip()
        self.check_daemon = check_daemon
        self.max_workspace_mb = (
            max_workspace_mb
            if max_workspace_mb is not None
            else _resolve_positive_int_env("PATCHPR_MAX_WORKSPACE_MB", DEFAULT_DOCKER_WORKSPACE_MB)
        )
        self.max_workspace_files = (
            max_workspace_files
            if max_workspace_files is not None
            else _resolve_positive_int_env("PATCHPR_MAX_FILE_COUNT", DEFAULT_DOCKER_MAX_FILES)
        )
        self.max_captured_bytes = max_captured_bytes
        self.max_total_output_bytes = max_total_output_bytes
        # Validated at construction so a bad limit fails at sandbox preflight, not mid-run.
        self.resource_limits = get_docker_resource_limits()

    def ensure_available(self) -> None:
        """Fails closed with SandboxUnavailableError when docker CLI or daemon is unavailable."""
        if shutil.which("docker") is None:
            raise SandboxUnavailableError(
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
            raise SandboxUnavailableError(
                f"Docker sandbox mode selected, but Docker daemon check failed: {_redact_secrets(str(exc))}"
            ) from exc

        if probe.returncode != 0:
            detail = _redact_secrets(probe.stderr or probe.stdout).strip()
            raise SandboxUnavailableError(
                f"Docker sandbox mode selected, but Docker daemon is unavailable: {detail or 'non-zero exit'}"
            )

    def _force_remove_container(self, container_name: str) -> None:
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

        workspace_tmpfs = (
            f"{CONTAINER_WORKSPACE}:rw,exec,nosuid,nodev,size={self.max_workspace_mb}m,mode=1777"
        )
        if sys.platform.startswith("linux"):
            workspace_tmpfs = f"{workspace_tmpfs},nr_inodes={DEFAULT_DOCKER_NR_INODES}"

        wrapped_cmd = _wrap_container_command(
            container_cmd,
            container_workdir=container_workdir,
            max_files=self.max_workspace_files,
        )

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
            "--tmpfs",
            workspace_tmpfs,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            CONTAINER_UID_GID,
            f"--cpus={float(self.resource_limits['cpus'])}",
            f"--memory={int(self.resource_limits['memory_mb'])}m",
            f"--memory-swap={int(self.resource_limits['memory_mb'])}m",
            f"--pids-limit={int(self.resource_limits['pids_limit'])}",
            "-v",
            f"{sandbox_root}:{CONTAINER_SRC_MOUNT}:ro",
            "-w",
            CONTAINER_WORKSPACE,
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
            wrapped_cmd,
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
            returncode, output, timed_out, limit_exceeded = _stream_popen_process(
                argv,
                shell=False,
                timeout=timeout,
                max_captured_bytes=self.max_captured_bytes,
                max_total_output_bytes=self.max_total_output_bytes,
                on_abort=lambda: self._force_remove_container(container_name),
            )
            cleanup_required = timed_out or limit_exceeded or (returncode == 125)
            if returncode == 125 and not timed_out and not limit_exceeded:
                raise SandboxUnavailableError(
                    f"Docker sandbox failed to run container ({self.image}, exit 125): {output.strip()}"
                )
            return ExecutionResult(
                returncode=returncode,
                output=output,
                timed_out=timed_out,
            )
        except SandboxUnavailableError:
            raise
        except OSError as exc:
            raise SandboxUnavailableError(
                f"Docker sandbox execution error: {_redact_secrets(str(exc))}"
            ) from exc
        finally:
            if cleanup_required:
                self._force_remove_container(container_name)

    def build_dependency_fetch_argv(
        self,
        container_name: str,
        container_cmd: str,
        workspace_root: Path,
    ) -> list[str]:
        """Builds hardened docker run argv for isolated dependency fetching into a staging workspace."""
        resolved_ws = workspace_root.resolve()
        return [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=128m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            CONTAINER_UID_GID,
            f"--cpus={float(self.resource_limits['cpus'])}",
            f"--memory={int(self.resource_limits['memory_mb'])}m",
            f"--memory-swap={int(self.resource_limits['memory_mb'])}m",
            f"--pids-limit={int(self.resource_limits['pids_limit'])}",
            "-v",
            f"{resolved_ws}:{CONTAINER_WORKSPACE}:rw",
            "-w",
            CONTAINER_WORKSPACE,
            "-e",
            "HOME=/tmp",
            "-e",
            "CI=true",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "npm_config_cache=/tmp/.npm",
            "-e",
            "npm_config_ignore_scripts=true",
            "-e",
            "PIP_NO_CACHE_DIR=1",
            self.image,
            "sh",
            "-c",
            container_cmd,
        ]

    def run_dependency_fetch(
        self,
        container_cmd: str,
        workspace_root: Path,
        timeout: int = 180,
    ) -> ExecutionResult:
        """Executes validated npm ci / pip wheel fetch inside an ephemeral container with zero secrets."""
        self.ensure_available()
        container_name = f"patchpr-dep-{uuid.uuid4().hex}"
        argv = self.build_dependency_fetch_argv(
            container_name=container_name,
            container_cmd=container_cmd,
            workspace_root=workspace_root,
        )
        host_env = build_dep_fetch_host_env()

        cleanup_required = True
        try:
            returncode, output, timed_out, limit_exceeded = _stream_popen_process(
                argv,
                shell=False,
                env=host_env,
                timeout=timeout,
                max_captured_bytes=self.max_captured_bytes,
                max_total_output_bytes=self.max_total_output_bytes,
                on_abort=lambda: self._force_remove_container(container_name),
            )
            cleanup_required = timed_out or limit_exceeded or (returncode == 125)
            if returncode == 125 and not timed_out and not limit_exceeded:
                raise RuntimeError(
                    f"Docker dependency fetch failed to run container ({self.image}, exit 125): {output.strip()}"
                )
            return ExecutionResult(
                returncode=returncode,
                output=output,
                timed_out=timed_out,
            )
        except OSError as exc:
            raise RuntimeError(
                f"Docker dependency fetch execution error: {_redact_secrets(str(exc))}"
            ) from exc
        finally:
            if cleanup_required:
                self._force_remove_container(container_name)


def create_executor(sandbox_mode: Optional[str] = None) -> SandboxExecutor:
    """Creates and validates the configured SandboxExecutor without silent downgrades."""
    mode = resolve_sandbox_mode(sandbox_mode)
    if mode == "docker":
        executor = DockerSandboxExecutor()
        executor.ensure_available()
        return executor
    return LocalSubprocessExecutor()
