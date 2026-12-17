"""Fixes for bugs found in live Docker testing: the locator scanning installed dependencies,
clone cleanup failing on files owned by the sandbox UID, Groq 429 rate limits surfacing as raw
HTTP errors, and the worker's dependency-install switch. No network, Docker or real keys."""

import dataclasses
import shutil
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import httpx
import pytest

from patchpr.budget import TokenBudget, TokenBudgetExceededError
from patchpr.integrations.github.clone import _CloneTempDir, clone_workspace
from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue
from patchpr.jobs.worker import (
    WORKER_DEPENDENCY_INSTALL_DISABLED_NOTE,
    MigrationWorker,
    worker_allows_dependency_install,
)
from patchpr.locator import locate_affected_targets
from patchpr.models import (
    BreakingChange,
    ChangeType,
    GitHubMigrationResult,
    GitHubRunStatus,
    ProviderCredentials,
)
from patchpr.patcher import _invoke_groq, _retry_after_header
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository
from tests.test_verification_profiles_and_deps import _init_bare_repo

FAKE_KEY = "gsk_" + "liveDockerFake" + "0123456789abcdef"
CLIENT = 'import requests\n\ndef create_charge(p):\n    return requests.post("https://api.example.com/v1/charges", json=p)\n'
CHARGES = [BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method="POST", path="/v1/charges", summary="removed")]


# --- 1. locator skips installed dependencies ------------------------------------------------------
def test_locator_skips_dependency_and_hidden_dirs(tmp_path: Path):
    repo = tmp_path / "build" / "repo"  # an ignored name *above* the repo must not hide it
    for rel in ("client.py", ".patchpr_pydeps/requests/api.py", ".venv/lib/x.py", "lib/site-packages/y.py",
                ".tox/py312/z.py", "node_modules/pkg/index.ts", "src/.hidden/w.py"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(CLIENT, encoding="utf-8")
    assert {t.file_path for t in locate_affected_targets(repo, CHARGES)} == {"client.py"}


# --- 2. clone cleanup with container-owned files --------------------------------------------------
def test_clone_cleanup_removes_container_owned_files_via_uid_10001_container(tmp_path: Path, monkeypatch):
    td = _CloneTempDir(prefix="patchpr-test-")
    repo = Path(td.name) / "repo"
    (repo / ".patchpr_pydeps" / "requests").mkdir(parents=True)
    (repo / ".patchpr_pydeps" / "requests" / "__init__.py").write_text("x = 1\n", encoding="utf-8")

    real_rmtree = shutil.rmtree
    state = {"owned_by_container": True}

    def rmtree(path, *args, **kwargs):  # the worker UID cannot unlink UID-10001 files
        if state["owned_by_container"] and Path(path) == Path(td.name):
            raise PermissionError(13, "Permission denied", str(repo / ".patchpr_pydeps" / "requests"))
        return real_rmtree(path, *args, **kwargs)

    docker_calls: list[list[str]] = []

    def fake_docker(argv, **kwargs):
        docker_calls.append(list(argv))
        state["owned_by_container"] = False  # the container (UID 10001) removed its files

    monkeypatch.setattr(shutil, "rmtree", rmtree)
    monkeypatch.setattr("patchpr.sandbox.workspace.subprocess.run", fake_docker)
    td.cleanup()

    assert not Path(td.name).exists()
    [argv] = docker_calls
    assert argv[:3] == ["docker", "run", "--rm"]
    for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true"):
        assert flag in argv
    assert argv[argv.index("--user") + 1] == "10001:10001"
    assert f"{repo.resolve()}:/workspace:rw" in argv


def test_clone_cleanup_reraises_when_container_cleanup_cannot_help(tmp_path: Path, monkeypatch):
    td = _CloneTempDir(prefix="patchpr-test-")
    (Path(td.name) / "repo").mkdir()
    real_rmtree = shutil.rmtree
    monkeypatch.setattr("patchpr.sandbox.workspace.subprocess.run", lambda *a, **k: None)
    monkeypatch.setattr(shutil, "rmtree", lambda p, *a, **k: (_ for _ in ()).throw(PermissionError(13, "denied")))
    with pytest.raises(PermissionError):
        td.cleanup()
    monkeypatch.setattr(shutil, "rmtree", real_rmtree)
    td.cleanup()


def test_read_only_files_owned_by_the_worker_are_removed_without_docker(tmp_path: Path, monkeypatch):
    td = _CloneTempDir(prefix="patchpr-test-")
    locked = Path(td.name) / "repo" / "node_modules" / "pkg"
    locked.mkdir(parents=True)
    (locked / "index.js").write_text("x", encoding="utf-8")
    (locked / "index.js").chmod(0o400)
    locked.chmod(0o500)
    monkeypatch.setattr("patchpr.sandbox.workspace.subprocess.run", lambda *a, **k: pytest.fail("docker not needed"))
    td.cleanup()
    assert not Path(td.name).exists()


def test_clone_workspace_returns_the_container_aware_temp_dir(tmp_path: Path):
    bare = _init_bare_repo(tmp_path / "seed", {"client.py": "X = 1\n"})
    td, _, _ = clone_workspace("acme/r", clone_url_override=str(bare))
    try:
        assert isinstance(td, _CloneTempDir)
    finally:
        td.cleanup()


# --- 3. Groq 429 Retry-After -----------------------------------------------------------------------
def _response(status: int, text: str = "", headers: dict | None = None) -> httpx.Response:
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    if status == 200:
        return httpx.Response(200, request=req, json={"choices": [{"message": {"content": '{"edits": []}'}}]})
    return httpx.Response(status, request=req, text=text, headers=headers or {})


def _groq(monkeypatch, responses: list[httpx.Response], *, model: str | None = "openai/gpt-oss-120b", budget=None):
    monkeypatch.setenv("GROQ_API_KEY", FAKE_KEY)
    monkeypatch.delenv("PATCHPR_PROVIDER", raising=False)
    if model:
        monkeypatch.setenv("PATCHPR_MODEL", model)
    else:
        monkeypatch.delenv("PATCHPR_MODEL", raising=False)
    sleeps: list[float] = []
    calls: list[str] = []
    monkeypatch.setattr("time.sleep", sleeps.append)

    def post(self, url, headers=None, json=None, **kwargs):
        calls.append(json["model"])
        return responses.pop(0)

    monkeypatch.setattr(httpx.Client, "post", post)
    creds = ProviderCredentials.from_env()
    if budget is not None:
        creds = dataclasses.replace(creds, token_budget=budget)
    return creds, sleeps, calls


def test_retry_after_header_seconds_and_http_date():
    assert _retry_after_header(_response(429, headers={"retry-after": "7"})) == 7.0
    future = format_datetime(datetime.now(UTC) + timedelta(seconds=30), usegmt=True)
    assert 25 <= _retry_after_header(_response(429, headers={"retry-after": future})) <= 30
    assert _retry_after_header(_response(429, headers={"retry-after": "soon"})) is None
    assert _retry_after_header(_response(429)) is None


def test_429_retry_after_header_is_honoured_then_succeeds(monkeypatch):
    creds, sleeps, calls = _groq(monkeypatch, [
        _response(429, "rate limited", {"retry-after": "30"}),  # no fallback model: waits up to the 35s cap
        _response(429, "Please try again in 4.5s"),
        _response(200),
    ])
    assert _invoke_groq("prompt", creds=creds).edits == []
    assert calls == ["openai/gpt-oss-120b"] * 3
    assert sleeps == [30.5, 5.0]


def test_429_fails_cleanly_after_max_retries_without_leaking_the_key(monkeypatch, capsys):
    creds, sleeps, calls = _groq(monkeypatch, [_response(429, f"slow down {FAKE_KEY}", {"retry-after": "3"})] * 3)
    with pytest.raises(RuntimeError, match=r"Groq rate limit \(HTTP 429\) on openai/gpt-oss-120b persisted after 2 retries") as exc:
        _invoke_groq("prompt", creds=creds)
    assert len(calls) == 3 and sleeps == [3.5, 3.5]
    assert not isinstance(exc.value, httpx.HTTPStatusError)
    out = capsys.readouterr()
    assert FAKE_KEY not in str(exc.value) and FAKE_KEY not in out.out + out.err


def test_429_wait_beyond_cap_fails_cleanly_without_sleeping(monkeypatch):
    creds, sleeps, calls = _groq(monkeypatch, [_response(429, "", {"retry-after": "60"})])
    with pytest.raises(RuntimeError, match="provider asked to wait 60s"):
        _invoke_groq("prompt", creds=creds)
    assert sleeps == [] and len(calls) == 1


def test_429_long_wait_still_prefers_the_fallback_model(monkeypatch):
    creds, sleeps, calls = _groq(monkeypatch, [_response(429, "", {"retry-after": "30"}), _response(200)], model=None)
    assert _invoke_groq("prompt", creds=creds).edits == []
    assert calls == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"] and sleeps == [1.0]


class _SpentElsewhere(TokenBudget):
    """A job budget that other files of the same job use up while this request is rate-limited."""

    drained = False

    @property
    def remaining(self) -> int:
        return 0 if self.drained else super().remaining


def test_429_retry_stops_when_the_token_budget_cannot_afford_it(monkeypatch):
    budget = _SpentElsewhere(limit=50_000)

    def rate_limited() -> httpx.Response:
        budget.drained = True
        return _response(429, "", {"retry-after": "5"})

    creds, sleeps, calls = _groq(monkeypatch, [], budget=budget)
    monkeypatch.setattr(httpx.Client, "post", lambda self, url, headers=None, json=None, **k: (calls.append(json["model"]), rate_limited())[1])
    with pytest.raises(TokenBudgetExceededError):
        _invoke_groq("prompt", creds=creds)
    assert sleeps == [] and len(calls) == 1  # stopped before sleeping, not after


# --- 4. worker dependency-install switch ----------------------------------------------------------
@pytest.mark.parametrize(("value", "mode", "expected"), [
    (None, "docker", False), ("false", "docker", False), ("true", "docker", True), ("YES", "docker", True),
    ("1", "docker", True), ("true", "local", False), ("maybe", "docker", False),
])
def test_dependency_install_flag(monkeypatch, value, mode, expected):
    if value is None:
        monkeypatch.delenv("PATCHPR_ALLOW_DEPENDENCY_INSTALL", raising=False)
    else:
        monkeypatch.setenv("PATCHPR_ALLOW_DEPENDENCY_INSTALL", value)
    assert worker_allows_dependency_install(mode) is expected


def _docker_worker(tmp_path: Path, runner):
    db = Database(db_path=tmp_path / "w.db")
    repo = JobRepository(db)
    repo.init_schema()
    queue, manager = JobQueue(repo), JobManager(repo)
    queue.enqueue_job(repo_slug="acme/r", old_spec_source="https://e/v1", new_spec_source="https://e/v2")
    return db, manager, MigrationWorker(queue=queue, manager=manager, runner=runner, worker_id="w", sandbox_mode="docker")


def test_worker_passes_the_flag_and_does_not_claim_install_is_disabled(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PATCHPR_ALLOW_DEPENDENCY_INSTALL", "true")
    seen: dict = {}
    result = GitHubMigrationResult(
        repo_slug="acme/r", base_branch="main", status=GitHubRunStatus.NEEDS_REVIEW,
        error_stage="dependency_preparation", error_message="Containerized dependency preparation failed.",
    )

    def runner(**kwargs):
        seen.update(kwargs)
        return result

    db, manager, worker = _docker_worker(tmp_path, runner)
    try:
        done = worker.process_once()
        assert seen["allow_dependency_install"] is True
        assert WORKER_DEPENDENCY_INSTALL_DISABLED_NOTE.strip() not in (done.error_message or "")
        assert manager.get_job_events(done.id)[-1].details["dependency_install"] == "enabled"
    finally:
        db.close()
