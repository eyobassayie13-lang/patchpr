"""Fixes for the live twilio-python Docker run: clone cleanup locked out of `.patchpr_pydeps`, retry
mega-prompts rejected with HTTP 413, and test requirement files never installed. No network,
Docker or real keys: the container, pip and Groq are faked."""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import httpx
import pytest

from patchpr.integrations.github.clone import (
    _CloneTempDir,
    _install_controlled_dependencies,
)
from patchpr.models import BreakingChange, ChangeType, CodeTarget, PatchBatch, PatchEdit
from patchpr.patcher import _build_prompt_for_file, _invoke_groq
from patchpr.sandbox.executor import DockerSandboxExecutor, ExecutionResult
from patchpr.sandbox.workspace import python_test_dependency_specs
from patchpr.verifier import verify_in_sandbox
from tests.test_live_docker_fixes import FAKE_KEY, _groq, _response


# --- 1. cleanup of .patchpr_pydeps ----------------------------------------------------------------
def _other_uid_can_enter(path: Path) -> bool:
    return stat.S_IMODE(path.stat().st_mode) & 0o007 == 0o007


def test_cleanup_reopens_pydeps_locked_by_the_first_rmtree_pass(tmp_path: Path, monkeypatch):
    """Live failure: tempfile's error handler chmods the worker-owned .patchpr_pydeps to 0700, so the
    UID-10001 cleanup container could not enter it and the second pass raised EPERM again."""
    td = _CloneTempDir(prefix="patchpr-test-")
    repo = Path(td.name) / "repo"
    pydeps = repo / ".patchpr_pydeps"
    for pkg in ("pyjwt-2.13.0.dist-info", "jwt/algorithms"):
        (pydeps / pkg).mkdir(parents=True)
        (pydeps / pkg / "METADATA").write_text("x\n", encoding="utf-8")
    (repo / "twilio").mkdir()
    (repo / "twilio" / "rest.py").write_text("X = 1\n", encoding="utf-8")
    for d in (repo, pydeps):
        d.chmod(0o777)  # as _ensure_container_rw_permissions left them before the install
    for d in (pydeps / "jwt", pydeps / "jwt" / "algorithms", pydeps / "pyjwt-2.13.0.dist-info"):
        d.chmod(0o555)  # container-owned 0755 dirs: the worker UID cannot unlink inside them

    real_rmtree = shutil.rmtree
    state = {"container_files": True}

    def rmtree(path, *args, **kwargs):
        if state["container_files"] and Path(path) == Path(td.name):
            pydeps.chmod(0o700)  # tempfile._resetperms on the worker-owned parent, then EPERM
            raise PermissionError(1, "Operation not permitted", str(pydeps / "pyjwt-2.13.0.dist-info"))
        return real_rmtree(path, *args, **kwargs)

    def fake_container(argv, **kwargs):  # UID 10001: only "other" permission bits apply to it
        assert argv[argv.index("--user") + 1] == "10001:10001" and "--network=none" in argv
        if _other_uid_can_enter(repo) and _other_uid_can_enter(pydeps):
            for d, _, _ in os.walk(repo):
                Path(d).chmod(0o777)
            for child in repo.iterdir():
                real_rmtree(child) if child.is_dir() else child.unlink()
            state["container_files"] = False
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(shutil, "rmtree", rmtree)
    monkeypatch.setattr("patchpr.sandbox.workspace.subprocess.run", fake_container)
    td.cleanup()

    assert not Path(td.name).exists()


# --- 2. 413 and per-file retry ---------------------------------------------------------------------
def test_413_without_fallback_fails_cleanly_and_is_not_mistaken_for_a_429(monkeypatch, capsys):
    body = f"Request too large for model: Limit 8000, Requested 14290 {FAKE_KEY}"
    creds, sleeps, calls = _groq(monkeypatch, [_response(413, body, {"retry-after": "2"})])
    with pytest.raises(RuntimeError, match=r"too large \(HTTP 413\) on openai/gpt-oss-120b") as exc:
        _invoke_groq("prompt", creds=creds)
    assert not isinstance(exc.value, httpx.HTTPStatusError)
    assert calls == ["openai/gpt-oss-120b"] and sleeps == []  # never retried the same prompt
    out = capsys.readouterr()
    assert FAKE_KEY not in str(exc.value) and FAKE_KEY not in out.out + out.err


def test_413_falls_back_to_the_next_groq_model(monkeypatch):
    creds, _sleeps, calls = _groq(monkeypatch, [_response(413, "Request too large"), _response(200)], model=None)
    assert _invoke_groq("prompt", creds=creds).edits == []
    assert calls == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]


def test_retry_failure_context_is_capped_in_the_prompt():
    change = BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method="GET", path="/x", summary="gone")
    target = CodeTarget(file_path="a.py", language="python", start_line=1, end_line=1, imports_header="", snippet="x = 1\n")
    context = "HEAD-OF-FAILURE\n" + "log line\n" * 20_000 + "TAIL-OF-FAILURE"
    prompt = _build_prompt_for_file("a.py", [target], [change], error_context=context)
    assert len(prompt) < 15_000
    assert "HEAD-OF-FAILURE" in prompt and "TAIL-OF-FAILURE" in prompt and "chars truncated" in prompt


def test_unapplied_edits_are_retried_per_file_with_only_their_own_errors(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "a.py").write_text("def a():\n    return 1\n", encoding="utf-8")
    (repo / "b.py").write_text("def b():\n    return 2\n", encoding="utf-8")
    (repo / "c.py").write_text("def c():\n    return 3\n", encoding="utf-8")
    (repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    change = BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method="GET", path="/x", summary="gone")
    targets = [
        CodeTarget(file_path=f"{n}.py", language="python", symbol_name=n, start_line=1, end_line=2, imports_header="",
                   snippet=f"def {n}():\n    return {v}\n", matched_changes=[change])
        for n, v in (("a", 1), ("b", 2), ("c", 3))
    ]
    huge_block = ("return 2  # stale" + " " * 200 + "\n") * 300  # echoed back in the error: ~65k chars
    edits = [
        PatchEdit(file_path="a.py", search_block="    return 1", replace_block="    return 10"),
        PatchEdit(file_path="b.py", search_block=huge_block, replace_block="    return 20"),
        PatchEdit(file_path="c.py", search_block="    return 99", replace_block="    return 30"),
    ]
    prompts: list[str] = []

    def generator(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        name = "b" if "'b.py'" in prompt else "c"
        value = 2 if name == "b" else 3
        return PatchBatch(edits=[PatchEdit(file_path=f"{name}.py", search_block=f"    return {value}",
                                           replace_block=f"    return {value}0")])

    result = verify_in_sandbox(repo_path=repo, edits=edits, client=generator, changes=[change],
                               targets=targets, max_retries=1, sandbox_mode="local")

    assert len(prompts) == 2  # b.py and c.py, one call each; a.py applied and is not regenerated
    b_prompt = next(p for p in prompts if "'b.py'" in p)
    c_prompt = next(p for p in prompts if "'c.py'" in p)
    assert "in c.py" not in b_prompt and "in b.py" not in c_prompt  # each sees only its own errors
    assert "test_ok" not in b_prompt  # passing test output is not sent
    assert len(b_prompt) < 10_000 and "chars truncated" in b_prompt
    assert result.unapplied_errors == []
    assert {e.file_path for e in result.edits_applied} == {"a.py", "b.py", "c.py"}


# --- 3. test requirement files ---------------------------------------------------------------------
def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body, encoding="utf-8")
    return tmp_path


def test_test_requirements_are_validated_and_unsafe_lines_reported_not_fatal(tmp_path: Path):
    repo = _repo(tmp_path, {
        "requirements.txt": "requests>=2\n",
        "tests/requirements.txt": "pytest\nmock  # unittest\n-e .\ngit+https://example.com/x.git\n",
        "requirements-dev.txt": "-r requirements.txt\nblack\n--index-url https://evil.example.com/simple\n",
    })
    specs, skipped, sources = python_test_dependency_specs(repo)
    assert specs == ["black", "pytest", "mock"]
    assert skipped == [
        "requirements-dev.txt: -r requirements.txt",
        "requirements-dev.txt: --index-url https://evil.example.com/simple",
        "tests/requirements.txt: -e .",
        "tests/requirements.txt: git+https://example.com/x.git",
    ]
    assert sources == ["requirements-dev.txt", "tests/requirements.txt"]


def test_test_requirements_need_a_runtime_manifest_and_are_optional(tmp_path: Path):
    assert python_test_dependency_specs(_repo(tmp_path / "a", {"tests/requirements.txt": "pytest\n"})) == ([], [], [])
    assert python_test_dependency_specs(_repo(tmp_path / "b", {"requirements.txt": "requests\n"})) == ([], [], [])


def test_symlinked_test_requirements_are_never_read(tmp_path: Path):
    outside = _repo(tmp_path / "outside", {"requirements.txt": "SECRET_TOKEN_VALUE\n"})
    repo = _repo(tmp_path / "repo", {"requirements.txt": "requests\n"})
    (repo / "tests").symlink_to(outside, target_is_directory=True)
    (repo / "requirements-dev.txt").symlink_to(outside / "requirements.txt")
    specs, skipped, _ = python_test_dependency_specs(repo)
    assert specs == [] and "SECRET_TOKEN_VALUE" not in " ".join(skipped)
    assert skipped == ["requirements-dev.txt (symlink, not read)", "tests/requirements.txt (symlink, not read)"]


def test_docker_prep_installs_test_requirements_with_a_runtime_only_fallback(tmp_path: Path, monkeypatch):
    repo = _repo(tmp_path, {"requirements.txt": "requests>=2\n", "tests/requirements.txt": "pytest\nrequests>=2\n-e .\n"})
    seen: list[str] = []

    def fake_fetch(self, container_cmd, workspace_root, timeout=180):
        seen.append(container_cmd)
        return ExecutionResult(returncode=0, output="PATCHPR_TEST_REQS_FAILED\nok")

    monkeypatch.setattr(DockerSandboxExecutor, "run_dependency_fetch", fake_fetch)
    result = _install_controlled_dependencies(repo, sandbox_mode="docker")

    pip = ("python -m pip install --no-input --disable-pip-version-check --only-binary=:all: "
           "--target /workspace/.patchpr_pydeps -r /workspace/.patchpr_pydeps/patchpr-requirements.txt")
    assert seen == [(
        f"{{ {pip} -r /workspace/.patchpr_pydeps/patchpr-test-requirements.txt || "
        f"{{ echo PATCHPR_TEST_REQS_FAILED; {pip}; }}; }}"
    )]
    assert (repo / ".patchpr_pydeps/patchpr-test-requirements.txt").read_text() == "pytest\n"
    assert result.complete and result.detected_format == "requirements.txt+tests/requirements.txt"
    assert "tests/requirements.txt: -e ." in result.summary
    assert "installed runtime requirements only" in result.summary


def test_local_prep_falls_back_to_runtime_only_when_test_requirements_fail(tmp_path: Path, monkeypatch):
    repo = _repo(tmp_path, {"requirements.txt": "requests\n", "requirements-dev.txt": "nowheel-pkg\n"})
    calls: list[list[str]] = []

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        failed = "patchpr-test-requirements.txt" in " ".join(cmd)
        return subprocess.CompletedProcess(cmd, 1 if failed else 0, "", "no wheel" if failed else "")

    monkeypatch.setattr("patchpr.integrations.github.clone.subprocess.run", run)
    result = _install_controlled_dependencies(repo, sandbox_mode="local")

    assert len(calls) == 2
    assert calls[0][-2:] == ["-r", str(repo / ".patchpr_pydeps/patchpr-test-requirements.txt")]
    assert calls[1][-2:] == ["-r", str(repo / ".patchpr_pydeps/patchpr-requirements.txt")]
    assert all("--only-binary=:all:" in c for c in calls)
    assert result.complete and "installed runtime requirements only" in result.summary


def test_test_only_specs_failing_install_nothing_and_do_not_fail(tmp_path: Path, monkeypatch):
    repo = _repo(tmp_path, {"pyproject.toml": "[project]\nname = 'x'\n", "tests/requirements.txt": "nowheel\n"})
    monkeypatch.setattr("patchpr.integrations.github.clone.subprocess.run",
                        lambda cmd, **k: subprocess.CompletedProcess(cmd, 1, "", "no wheel"))
    result = _install_controlled_dependencies(repo, sandbox_mode="local")
    assert result.complete and "installed runtime requirements only" in result.summary
