"""Suite-wide safety settings.

PYTHON_DOTENV_DISABLED stops entry points (CLI/worker/API) from loading a developer's real
.env (database URL, LLM keys, GitHub App key) into the test process. Tests that exercise
.env loading delete this variable with monkeypatch for their own duration.
"""

import os

import pytest

os.environ["PYTHON_DOTENV_DISABLED"] = "1"

_ISOLATED_PREFIXES = ("GITHUB_", "GROQ_", "GEMINI_", "OPENAI_", "PATCHPR_", "DATABASE_URL", "PYTHON_DOTENV")


@pytest.fixture(autouse=True)
def _isolate_credential_and_config_env():
    """Restores credential/config environment variables after every test.

    A test that loads a .env (or otherwise mutates os.environ outside monkeypatch) must not
    leak credentials or limits into later tests.
    """
    snapshot = {k: v for k, v in os.environ.items() if k.startswith(_ISOLATED_PREFIXES)}
    yield
    for key in [k for k in os.environ if k.startswith(_ISOLATED_PREFIXES)]:
        if key not in snapshot:
            del os.environ[key]
    os.environ.update(snapshot)
