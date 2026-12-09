"""Tests for version synchronization, packaging metadata, console entrypoints, and lazy optional imports."""

from pathlib import Path
import subprocess
import sys
import tomllib

import patchpr
from patchpr.api.app import create_app
from patchpr.cli import main as cli_main
from patchpr.jobs.worker import main as worker_main


def test_version_sync_and_console_entrypoints():
    """Verify patchpr.__version__, pyproject.toml version, and FastAPI app.version stay synchronized."""
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    project_meta = pyproject["project"]

    # Unreleased work after the v0.8.0 tag (5c4c198) carries a PEP 440 dev version so a build of it
    # is never mistaken for the published release.
    assert patchpr.__version__ == "0.9.0.dev0"
    assert project_meta["version"] == patchpr.__version__
    assert create_app().version == patchpr.__version__

    assert project_meta["scripts"]["patchpr"] == "patchpr.cli:main"
    assert project_meta["scripts"]["patchpr-worker"] == "patchpr.jobs.worker:main"
    assert callable(cli_main)
    assert callable(worker_main)

    extras = project_meta["optional-dependencies"]
    assert set(extras.keys()) >= {"gemini", "github", "server", "postgres", "all", "dev"}


def test_core_imports_do_not_eagerly_require_optional_dependencies():
    """Importing patchpr and CLI/worker entrypoints must not eagerly import optional extras."""
    code = (
        "import sys\n"
        "import patchpr\n"
        "import patchpr.cli\n"
        "import patchpr.jobs.worker\n"
        "import patchpr.integrations.github.client\n"
        "optional = ('google.genai', 'jwt', 'cryptography', 'fastapi', 'uvicorn', 'psycopg2')\n"
        "loaded = [m for m in optional if m in sys.modules]\n"
        "assert not loaded, f'Eagerly loaded optional modules: {loaded}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_optional_dependency_missing_raises_helpful_install_message():
    """When optional packages are unavailable, lazy helpers raise clear pip install extra instructions."""
    code = (
        "import builtins\n"
        "real_import = builtins.__import__\n"
        "blocked = {'google', 'google.genai', 'jwt', 'cryptography', 'psycopg2', 'fastapi'}\n"
        "def fake_import(name, globals=None, locals=None, fromlist=(), level=0):\n"
        "    if name in blocked or name.split('.')[0] in blocked:\n"
        "        raise ImportError(f'blocked {name}')\n"
        "    return real_import(name, globals, locals, fromlist, level)\n"
        "builtins.__import__ = fake_import\n"
        "from patchpr.patcher import _import_gemini\n"
        "from patchpr.integrations.github.client import _import_jwt\n"
        "from patchpr.storage.database import Database\n"
        "try:\n"
        "    _import_gemini()\n"
        "    raise AssertionError('Expected ImportError for gemini')\n"
        "except ImportError as exc:\n"
        "    assert 'patchpr[gemini]' in str(exc)\n"
        "try:\n"
        "    _import_jwt()\n"
        "    raise AssertionError('Expected ImportError for github')\n"
        "except ImportError as exc:\n"
        "    assert 'patchpr[github]' in str(exc)\n"
        "try:\n"
        "    Database(database_url='postgresql://user:pass@localhost/db').connect()\n"
        "    raise AssertionError('Expected ImportError for postgres')\n"
        "except ImportError as exc:\n"
        "    assert 'patchpr[postgres]' in str(exc)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
