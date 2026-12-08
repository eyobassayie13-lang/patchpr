"""Phase 1 regression tests for .env loading (finding 11).

On 5c4c198, importing patchpr.api.app loaded the cwd .env at import time, resolve_github_token
loaded it on every call, and generate_patches read the .env next to the installed package
(the developer's real credentials file in an editable install), ignoring PYTHON_DOTENV_DISABLED.
Now only entry points (CLI main, worker main, API server app) load the cwd .env.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import textwrap

import pytest

import patchpr

SENTINEL = "PATCHPR_P1_DOTENV_SENTINEL"
_CLEARED = (SENTINEL, "PYTHON_DOTENV_DISABLED", "GROQ_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN")


def _child_env(pythonpath: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _CLEARED and k != "DATABASE_URL"}
    env["PYTHONPATH"] = str(pythonpath)
    return env


def _run(code: str, cwd: Path, pythonpath: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        cwd=cwd,
        env=_child_env(pythonpath),
        capture_output=True,
        text=True,
        timeout=120,
    )


REPO_ROOT = Path(patchpr.__file__).resolve().parent.parent


def test_importing_library_modules_does_not_load_dotenv(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env").write_text(f"{SENTINEL}=leaked\nGITHUB_TOKEN=ghp_from_cwd_dotenv_000000000000\n", encoding="utf-8")
    proc = _run(
        f"""
        import os
        import patchpr.api.app, patchpr.api, patchpr.cli, patchpr.jobs.worker
        import patchpr.integrations.github.client, patchpr.pipeline, patchpr.patcher
        from patchpr.api.app import create_app
        print("SENTINEL=" + str(os.environ.get("{SENTINEL}")))
        print("GITHUB_TOKEN=" + str(os.environ.get("GITHUB_TOKEN")))
        """,
        cwd=work,
        pythonpath=REPO_ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    assert "SENTINEL=None" in proc.stdout
    assert "GITHUB_TOKEN=None" in proc.stdout


def test_generate_patches_does_not_read_package_dir_dotenv(tmp_path: Path):
    """Copies the package to a temp root with a .env beside it (like the editable-install layout)."""
    root = tmp_path / "install"
    shutil.copytree(REPO_ROOT / "patchpr", root / "patchpr", ignore=shutil.ignore_patterns("__pycache__"))
    (root / ".env").write_text(
        f"{SENTINEL}=leaked\nGROQ_API_KEY=gsk_from_package_dir_dotenv_0000000000\n", encoding="utf-8"
    )
    work = tmp_path / "elsewhere"
    work.mkdir()
    proc = _run(
        f"""
        import os
        from patchpr.models import BreakingChange, ChangeType, CodeTarget
        from patchpr.patcher import generate_patches
        change = BreakingChange(change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/x", summary="s")
        target = CodeTarget(file_path="a.py", language="python", symbol_name="f", start_line=1, end_line=1,
                            imports_header="", snippet="def f(): pass\\n", matched_changes=[change])
        try:
            generate_patches([change], [target])
        except Exception:
            pass
        print("SENTINEL=" + str(os.environ.get("{SENTINEL}")))
        print("GROQ=" + str(os.environ.get("GROQ_API_KEY")))
        """,
        cwd=work,
        pythonpath=root,
    )
    assert proc.returncode == 0, proc.stderr
    assert "SENTINEL=None" in proc.stdout
    assert "GROQ=None" in proc.stdout


def test_resolve_github_token_does_not_load_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from patchpr.integrations.github.client import resolve_github_token

    for var in ("GITHUB_TOKEN", "GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY",
                "GITHUB_APP_PRIVATE_KEY_PATH", "PYTHON_DOTENV_DISABLED"):
        monkeypatch.delenv(var, raising=False)
    (tmp_path / ".env").write_text("GITHUB_TOKEN=ghp_from_cwd_dotenv_000000000000\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert resolve_github_token(allow_missing=True) == (None, "none")
    assert "GITHUB_TOKEN" not in os.environ


def test_entry_points_still_load_cwd_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from patchpr import cli

    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    monkeypatch.delenv(SENTINEL, raising=False)
    (tmp_path / ".env").write_text(f"{SENTINEL}=from_cli\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    try:
        with pytest.raises(SystemExit):
            cli.main(["--help"])
        assert os.environ.get(SENTINEL) == "from_cli"
    finally:
        os.environ.pop(SENTINEL, None)


def test_api_server_app_loads_dotenv_only_when_served(tmp_path: Path):
    (tmp_path / ".env").write_text(f"{SENTINEL}=from_server\n", encoding="utf-8")
    proc = _run(
        f"""
        import os
        import patchpr.api.app as m
        before = os.environ.get("{SENTINEL}")
        app = m.app   # what `uvicorn patchpr.api.app:app` does
        print("BEFORE=" + str(before))
        print("AFTER=" + str(os.environ.get("{SENTINEL}")))
        print("SAME=" + str(app is m.app))
        print("TYPE=" + type(app).__name__)
        """,
        cwd=tmp_path,
        pythonpath=REPO_ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    assert "BEFORE=None" in proc.stdout
    assert "AFTER=from_server" in proc.stdout
    assert "SAME=True" in proc.stdout and "TYPE=FastAPI" in proc.stdout


def test_dotenv_disabled_switch_is_honoured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from patchpr.env import load_entrypoint_dotenv

    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.delenv(SENTINEL, raising=False)
    (tmp_path / ".env").write_text(f"{SENTINEL}=should_not_load\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    load_entrypoint_dotenv()
    assert SENTINEL not in os.environ
