"""Live Docker daemon integration tests (opt-in via `pytest -m docker_live`)."""

from pathlib import Path
import shutil
import subprocess
import tempfile

import pytest

from patchpr.models import MigrationOutcome, PatchEdit
from patchpr.sandbox.executor import DEFAULT_DOCKER_IMAGE, DockerSandboxExecutor
from patchpr.verifier import verify_in_sandbox

pytestmark = pytest.mark.docker_live


@pytest.fixture(scope="module", autouse=True)
def _require_live_docker_image() -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker binary not found in PATH")
    info = subprocess.run(
        ["docker", "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if info.returncode != 0:
        pytest.skip("Docker daemon is unavailable for docker_live tests")
    img = subprocess.run(
        ["docker", "image", "inspect", DEFAULT_DOCKER_IMAGE],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if img.returncode != 0:
        pytest.skip(f"Docker sandbox image {DEFAULT_DOCKER_IMAGE!r} is not built")


def test_docker_live_python_verification_and_security_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Runs real patchpr-sandbox:latest checks: Python pytest, UID 10001, no network, read-only rootfs, zero leaked secrets."""
    repo = tmp_path / "py_repo"
    repo.mkdir()
    (repo / "client.py").write_text("def version(): return 'v1'\n", encoding="utf-8")
    (repo / "test_client.py").write_text(
        "from client import version\n\n"
        "def test_version():\n"
        "    assert version() == 'v2'\n",
        encoding="utf-8",
    )

    edit = PatchEdit(
        file_path="client.py",
        search_block="def version(): return 'v1'",
        replace_block="def version(): return 'v2'",
    )
    res = verify_in_sandbox(
        repo_path=repo,
        edits=[edit],
        sandbox_mode="docker",
        apply_to_repo=False,
        max_retries=0,
    )
    assert res.verification_passed is True
    assert res.outcome == MigrationOutcome.VERIFIED
    assert len(res.checks) == 1
    assert res.checks[0].status == "passed"
    assert (repo / "client.py").read_text(encoding="utf-8") == "def version(): return 'v1'\n"

    # Plant host secrets that must never enter container environment
    secrets = {
        "GROQ_API_KEY": "gsk_live_docker_probe_secret_12345",
        "GEMINI_API_KEY": "AIzaSyLiveDockerProbeSecret1234567",
        "GITHUB_TOKEN": "ghp_live_docker_probe_secret_123456",
        "OPENAI_API_KEY": "sk-proj-live-docker-probe-secret-12",
        "DATABASE_URL": "postgresql://u:secretpass@db.example.com/prod",
    }
    for k, v in secrets.items():
        monkeypatch.setenv(k, v)

    probe_script = (
        "import os, socket\n"
        "assert os.geteuid() == 10001, f'Expected UID 10001, got {os.geteuid()}'\n"
        "assert os.getegid() == 10001, f'Expected GID 10001, got {os.getegid()}'\n"
        "for k in ('GROQ_API_KEY', 'GEMINI_API_KEY', 'GITHUB_TOKEN', 'OPENAI_API_KEY', 'DATABASE_URL', 'GITHUB_APP_PRIVATE_KEY'):\n"
        "    assert k not in os.environ, f'Leaked secret env var: {k}'\n"
        "try:\n"
        "    with open('/etc/patchpr_ro_test', 'w') as f:\n"
        "        f.write('escape')\n"
        "    raise AssertionError('Expected read-only rootfs failure')\n"
        "except OSError:\n"
        "    pass\n"
        "try:\n"
        "    s = socket.create_connection(('1.1.1.1', 80), timeout=2)\n"
        "    s.close()\n"
        "    raise AssertionError('Expected outbound network to be blocked')\n"
        "except OSError:\n"
        "    pass\n"
        "print('DOCKER_SECURITY_OK')\n"
    )
    executor = DockerSandboxExecutor(image=DEFAULT_DOCKER_IMAGE)
    probe_res = executor.execute(
        f'python -c "{probe_script}"',
        working_dir=repo,
        sandbox_path=repo,
        timeout=30,
    )
    assert probe_res.returncode == 0, probe_res.output
    assert probe_res.timed_out is False
    assert "DOCKER_SECURITY_OK" in probe_res.output


def test_docker_live_timeout_kills_container_and_cleans_workspace_on_failure(
    tmp_path: Path,
):
    """Verifies timeout removes container cleanly and failing UID-10001 writes leave zero leftover temp dirs."""
    repo = tmp_path / "timeout_fail_repo"
    repo.mkdir()
    (repo / "test_fail.py").write_text(
        "from pathlib import Path\n\n"
        "def test_create_dir_and_fail():\n"
        "    d = Path('uid10001_dir')\n"
        "    d.mkdir(mode=0o755, exist_ok=True)\n"
        "    (d / 'artifact.txt').write_text('owned by 10001', encoding='utf-8')\n"
        "    assert False, 'deliberate failure'\n",
        encoding="utf-8",
    )

    executor = DockerSandboxExecutor(image=DEFAULT_DOCKER_IMAGE)
    timeout_res = executor.execute(
        "sleep 30",
        working_dir=repo,
        sandbox_path=repo,
        timeout=2,
    )
    assert timeout_res.timed_out is True
    assert timeout_res.returncode != 0

    ps_out = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=patchpr-sbx-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    ).stdout.strip()
    assert ps_out == "", f"Lingering sandbox containers found: {ps_out}"

    temp_root = Path(tempfile.gettempdir())
    before_dirs = {p.name for p in temp_root.glob("patchpr-sbx-*")}

    fail_res = verify_in_sandbox(
        repo_path=repo,
        edits=[],
        sandbox_mode="docker",
        max_retries=0,
    )
    assert fail_res.verification_passed is False
    assert fail_res.outcome == MigrationOutcome.VERIFICATION_FAILED
    assert len(fail_res.checks) == 1
    assert fail_res.checks[0].status == "failed"

    after_dirs = {p.name for p in temp_root.glob("patchpr-sbx-*")}
    assert after_dirs - before_dirs == set()
