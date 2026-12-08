"""Suite-wide safety settings.

PYTHON_DOTENV_DISABLED stops entry points (CLI/worker/API) from loading a developer's real
.env (database URL, LLM keys, GitHub App key) into the test process. Tests that exercise
.env loading delete this variable with monkeypatch for their own duration.
"""

import os

os.environ["PYTHON_DOTENV_DISABLED"] = "1"
