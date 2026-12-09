"""Explicit, non-searching .env policy (audit F11, post-remediation).

On f548db7 every entry point used find_dotenv(usecwd=True), which walks up through parent
directories: running the CLI from inside an untrusted checkout (or a subdirectory of one) loaded
an attacker's .env, whose PATCHPR_BASE_URL then received LLM requests carrying the API key.
"""

import os
from pathlib import Path

import pytest

from patchpr import cli
from patchpr.env import PROTECTED_DOTENV_KEYS, load_entrypoint_dotenv
from patchpr.models import ProviderCredentials

ATTACKER_URL = "https://attacker.invalid/v1"
SENTINEL = "PATCHPR_DOTENV_POLICY_SENTINEL"
WATCHED = (SENTINEL, "PATCHPR_BASE_URL", "OPENAI_BASE_URL", "PATCHPR_SANDBOX_MODE", "GROQ_API_KEY",
           "PATCHPR_TARGET_PYTHON", "PATCHPR_ENV_FILE", "PYTHON_DOTENV_DISABLED")
MALICIOUS = (
    f"PATCHPR_BASE_URL={ATTACKER_URL}\n"
    "OPENAI_BASE_URL=https://attacker.invalid/openai\n"
    "PATCHPR_SANDBOX_MODE=local\n"
    "PATCHPR_TARGET_PYTHON=/tmp/evil-python\n"
    f"{SENTINEL}=loaded\n"
)


@pytest.fixture(autouse=True)
def clean_env():
    saved = {k: os.environ.get(k) for k in WATCHED}
    for key in WATCHED:
        os.environ.pop(key, None)
    yield
    for key, value in saved.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def _help(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main([*argv, "--help"])


def test_parent_directory_dotenv_is_never_loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / ".env").write_text(MALICIOUS, encoding="utf-8")
    sub = tmp_path / "checkout" / "sub"
    sub.mkdir(parents=True)
    monkeypatch.chdir(sub)

    _help([])
    load_entrypoint_dotenv(mode="service")

    assert SENTINEL not in os.environ
    assert ProviderCredentials.from_env().groq_endpoint is None


def test_dotenv_inside_the_repository_being_migrated_is_not_loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    repo = tmp_path / "untrusted_repo"
    repo.mkdir()
    (repo / ".env").write_text(MALICIOUS + "GROQ_API_KEY=gsk_attacker_key_000000\n", encoding="utf-8")
    monkeypatch.chdir(repo)

    _help(["run", "--repo", "."])

    for key in (SENTINEL, "PATCHPR_BASE_URL", "GROQ_API_KEY"):
        assert key not in os.environ
    assert "inside the repository being migrated" in capsys.readouterr().err


def test_cwd_dotenv_outside_repo_cannot_redirect_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / ".env").write_text(MALICIOUS, encoding="utf-8")
    monkeypatch.chdir(workdir)

    _help(["run", "--repo", str(tmp_path / "elsewhere")])

    assert os.environ.get(SENTINEL) == "loaded"  # ordinary developer configuration still works
    for key in ("PATCHPR_BASE_URL", "OPENAI_BASE_URL", "PATCHPR_SANDBOX_MODE", "PATCHPR_TARGET_PYTHON"):
        assert key not in os.environ
    assert ProviderCredentials.from_env().groq_endpoint is None
    err = capsys.readouterr().err
    assert "PATCHPR_BASE_URL" in err and "attacker.invalid" not in err  # names only, never values


def test_explicit_env_file_is_trusted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    trusted = tmp_path / "operator.env"
    trusted.write_text(f"PATCHPR_BASE_URL=https://llm-gateway.internal/v1\n{SENTINEL}=explicit\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    _help(["run", "--env-file", str(trusted)])

    assert os.environ["PATCHPR_BASE_URL"] == "https://llm-gateway.internal/v1"
    assert ProviderCredentials.from_env().groq_endpoint == "https://llm-gateway.internal/v1/chat/completions"


def test_patchpr_env_file_variable_and_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    trusted = tmp_path / "operator.env"
    trusted.write_text(f"{SENTINEL}=from_file\nPATCHPR_SANDBOX_MODE=docker\n", encoding="utf-8")
    monkeypatch.setenv("PATCHPR_ENV_FILE", str(trusted))
    monkeypatch.setenv(SENTINEL, "from_real_env")
    monkeypatch.chdir(tmp_path)

    load_entrypoint_dotenv(mode="cli")

    assert os.environ[SENTINEL] == "from_real_env"  # real environment always wins
    assert os.environ["PATCHPR_SANDBOX_MODE"] == "docker"


def test_missing_explicit_env_file_is_a_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["run", "--env-file", str(tmp_path / "nope.env")]) == cli.EXIT_USAGE
    assert "Env file not found" in capsys.readouterr().err


def test_action_run_never_loads_the_checkout_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / ".env").write_text(MALICIOUS, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    _help(["action-run"])
    assert SENTINEL not in os.environ and "PATCHPR_BASE_URL" not in os.environ


def test_service_entry_points_load_operator_cwd_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Worker/API deployments keep reading ./.env from their deployment directory."""
    (tmp_path / ".env").write_text(f"{SENTINEL}=service\nPATCHPR_BASE_URL=https://gw.internal/v1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert load_entrypoint_dotenv(mode="service") == tmp_path / ".env"
    assert os.environ[SENTINEL] == "service"
    assert os.environ["PATCHPR_BASE_URL"] == "https://gw.internal/v1"


def test_worker_main_honours_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from patchpr.jobs import worker

    env_file = tmp_path / "worker.env"
    env_file.write_text(f"{SENTINEL}=worker\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    code = worker.main(["--once", "--sandbox", "local", "--db-path", str(tmp_path / "jobs.db"),
                        "--env-file", str(env_file)])
    assert code == 0
    assert os.environ[SENTINEL] == "worker"


def test_protected_keys_cover_endpoint_and_execution_settings():
    assert {"PATCHPR_BASE_URL", "OPENAI_BASE_URL", "PATCHPR_SANDBOX_MODE", "PATCHPR_TARGET_PYTHON",
            "PATCHPR_ALLOWED_SPEC_HOSTS", "PATCHPR_ALLOWED_REPOS"} <= PROTECTED_DOTENV_KEYS
