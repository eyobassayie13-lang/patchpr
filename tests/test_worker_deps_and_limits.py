"""Phase 5 regression tests: worker dependency policy and sandbox resource limits (findings 10, 12).

On 5c4c198 the worker never passed allow_dependency_install (it silently relied on the runner's
default), jobs needing third-party packages ended NEEDS_REVIEW with no explanation, the
per-command verification timeout was hard-coded to 60s, and Docker memory/CPU/PID limits were
hard-coded. Dependency installation stays DISABLED for worker jobs (not enabled by this phase).
"""

from pathlib import Path

import pytest

from patchpr import verifier
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import WORKER_DEPENDENCY_INSTALL_DISABLED_NOTE, MigrationWorker
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CodeTarget,
    GitHubMigrationResult,
    GitHubRunStatus,
    JobStatus,
    PatchEdit,
)
from patchpr.sandbox.executor import (
    DockerSandboxExecutor,
    ExecutionResult,
    get_docker_resource_limits,
    get_verify_command_timeout,
)
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository


def _worker(tmp_path: Path, runner) -> tuple[Database, JobManager, MigrationWorker]:
    db = Database(db_path=tmp_path / "w.db")
    repo = JobRepository(db)
    repo.init_schema()
    queue, manager = JobQueue(repo), JobManager(repo)
    queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://e/v1", new_spec_source="https://e/v2")
    return db, manager, MigrationWorker(queue=queue, manager=manager, runner=runner, worker_id="w", sandbox_mode="local")


def test_worker_explicitly_disables_dependency_install(tmp_path: Path):
    seen: dict = {}

    def runner(**kwargs):
        seen.update(kwargs)
        return GitHubMigrationResult(repo_slug="acme/r", base_branch="main", status=GitHubRunStatus.NO_CHANGES)

    db, _, worker = _worker(tmp_path, runner)
    try:
        worker.process_once()
    finally:
        db.close()
    assert "allow_dependency_install" in seen
    assert seen["allow_dependency_install"] is False


def test_dependency_review_reason_explains_disabled_install(tmp_path: Path):
    result = GitHubMigrationResult(
        repo_slug="acme/r", base_branch="main", status=GitHubRunStatus.NEEDS_REVIEW,
        error_stage="dependency_preparation",
        error_message="Verification check '.' failed due to missing third-party package 'httpx'.",
    )
    db, manager, worker = _worker(tmp_path, lambda **kw: result)
    try:
        done = worker.process_once()
        assert done is not None and done.status == JobStatus.NEEDS_REVIEW
        assert done.error_message.endswith(WORKER_DEPENDENCY_INSTALL_DISABLED_NOTE.strip())
        assert manager.get_job_events(done.id)[-1].details["dependency_install"] == "disabled"
    finally:
        db.close()


# --- limits ---------------------------------------------------------------------------------------
def test_verify_command_timeout_is_configurable_and_validated(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS", raising=False)
    assert get_verify_command_timeout() == 60
    monkeypatch.setenv("PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS", "300")
    assert get_verify_command_timeout() == 300
    for bad in ("0", "-5", "abc", "1.5", "3601"):
        monkeypatch.setenv("PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS", bad)
        with pytest.raises(ValueError, match="PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS"):
            get_verify_command_timeout()


def test_verifier_uses_configured_command_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS", "120")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    (repo / "test_mod.py").write_text("from mod import f\n\ndef test_f():\n    assert f()\n", encoding="utf-8")
    timeouts: list[int] = []

    class RecordingExecutor:
        def execute(self, cmd, working_dir, sandbox_path=None, timeout=60, **kw):
            timeouts.append(timeout)
            return ExecutionResult(returncode=0, output="1 passed", timed_out=False)

    monkeypatch.setattr(verifier, "create_executor", lambda mode: RecordingExecutor())
    change = BreakingChange(change_type=ChangeType.RESPONSE_FIELD_REMOVED, method="GET", path="/x", summary="s")
    target = CodeTarget(file_path="mod.py", language="python", symbol_name="f", start_line=1, end_line=2,
                        imports_header="", snippet="", matched_changes=[change])
    verifier.verify_in_sandbox(
        repo_path=repo,
        edits=[PatchEdit(file_path="mod.py", search_block="    return 1", replace_block="    return 2")],
        changes=[change], targets=[target], max_retries=0, sandbox_mode="local",
    )
    assert timeouts and all(t == 120 for t in timeouts)


def test_docker_limits_default_configurable_and_fail_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    for var in ("PATCHPR_DOCKER_MEMORY_MB", "PATCHPR_DOCKER_CPUS", "PATCHPR_DOCKER_PIDS_LIMIT"):
        monkeypatch.delenv(var, raising=False)
    default_argv = DockerSandboxExecutor(check_daemon=False).build_dependency_fetch_argv("c", "true", tmp_path)
    assert {"--cpus=1.0", "--memory=512m", "--memory-swap=512m", "--pids-limit=128"} <= set(default_argv)

    monkeypatch.setenv("PATCHPR_DOCKER_MEMORY_MB", "2048")
    monkeypatch.setenv("PATCHPR_DOCKER_CPUS", "2.5")
    monkeypatch.setenv("PATCHPR_DOCKER_PIDS_LIMIT", "256")
    argv = DockerSandboxExecutor(check_daemon=False).build_dependency_fetch_argv("c", "true", tmp_path)
    assert {"--cpus=2.5", "--memory=2048m", "--memory-swap=2048m", "--pids-limit=256"} <= set(argv)
    # Hardening flags are never affected by the limits.
    assert {"--cap-drop=ALL", "--read-only", "--security-opt=no-new-privileges:true"} <= set(argv)

    for var, bad in (("PATCHPR_DOCKER_MEMORY_MB", "8"), ("PATCHPR_DOCKER_CPUS", "64"), ("PATCHPR_DOCKER_PIDS_LIMIT", "x")):
        monkeypatch.setenv(var, bad)
        with pytest.raises(ValueError, match=var):
            get_docker_resource_limits()
        with pytest.raises(ValueError):
            DockerSandboxExecutor(check_daemon=False)
        monkeypatch.delenv(var)


def test_invalid_limit_fails_runner_preflight(monkeypatch: pytest.MonkeyPatch):
    from pathlib import Path as _P

    stripe = _P(__file__).resolve().parent.parent / "examples" / "stripe_demo"
    specs = {"v1": (stripe / "openapi_v1.json").read_text(), "v2": (stripe / "openapi_v2.json").read_text()}
    monkeypatch.setattr("patchpr.integrations.github.client.GitHubClient.fetch_spec",
                        lambda self, source, allow_local_files=False: specs[source.rsplit("/", 1)[-1]])
    monkeypatch.setattr("patchpr.integrations.github.runner.clone_workspace",
                        lambda **kw: pytest.fail("must fail before cloning"))
    monkeypatch.setenv("PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS", "0")
    res = run_github_pr_migration(old_spec_source="https://e/v1", new_spec_source="https://e/v2",
                                  repo_slug="acme/r", token="ghs_t", sandbox_mode="local")
    assert (res.status, res.error_stage) == (GitHubRunStatus.FAILED, "sandbox")
    assert "PATCHPR_VERIFY_COMMAND_TIMEOUT_SECONDS" in (res.error_message or "")
