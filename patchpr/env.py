"""Entry-point-only .env loading.

Library modules never read .env files: only process entry points (CLI, worker, API server)
call load_entrypoint_dotenv(), so importing PatchPR or calling run_pipeline() never pulls
credentials from the working directory or the package's install location.
Set PYTHON_DOTENV_DISABLED=1 to turn loading off entirely (the test suite does).
"""

from dotenv import find_dotenv, load_dotenv


def load_entrypoint_dotenv() -> None:
    """Loads the nearest .env from the current working directory upward, without overriding set vars."""
    cwd_dotenv = find_dotenv(usecwd=True)
    if cwd_dotenv:
        load_dotenv(cwd_dotenv)
