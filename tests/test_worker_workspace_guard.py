"""A containerized Docker-mode worker must not silently put workspaces where the daemon can't see.

Found while verifying deploy/compose.yaml: with TMPDIR on a host directory the worker user could
not write, Python's tempfile fell back to the container's private /tmp, the daemon bind-mounted
the (empty) host path of the same name, and every sandbox run failed while the worker looked
healthy. The worker now refuses to start instead.
"""

import os
from pathlib import Path

import pytest

from patchpr.jobs import worker


def test_local_mode_is_not_checked(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TMPDIR", "/nonexistent/patchpr-work")
    assert worker.check_docker_workspace_dir("local") is None


def test_usable_tmpdir_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    assert worker.check_docker_workspace_dir("docker") is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_unwritable_tmpdir_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    locked = tmp_path / "work"
    locked.mkdir(mode=0o500)
    monkeypatch.setenv("TMPDIR", str(locked))
    try:
        error = worker.check_docker_workspace_dir("docker")
        assert error is not None and "not usable" in error and str(locked) in error
    finally:
        locked.chmod(0o700)


def test_container_without_tmpdir_is_refused(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("TMPDIR", raising=False)
    real_exists = Path.exists
    monkeypatch.setattr(Path, "exists", lambda self: True if str(self) == "/.dockerenv" else real_exists(self))
    error = worker.check_docker_workspace_dir("docker")
    assert error is not None and "TMPDIR is unset" in error


def test_main_exits_2_when_workspace_is_unusable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]):
    monkeypatch.setattr(worker, "check_docker_workspace_dir", lambda mode: "TMPDIR is broken")
    assert worker.main(["--db-path", str(tmp_path / "w.db"), "--sandbox", "docker", "--once"]) == 2
    assert "TMPDIR is broken" in capsys.readouterr().err
