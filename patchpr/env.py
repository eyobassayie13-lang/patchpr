"""Entry-point-only, explicit .env loading.

Library modules never read .env files: only process entry points (CLI, worker, API server) call
load_entrypoint_dotenv(), so importing PatchPR or calling run_pipeline() never pulls credentials
from the working directory or the package's install location.

Policy (see README "Configuration" and docs/architecture/api_worker_architecture.md):

1. Parent directories are never searched. An untrusted checkout cannot plant a .env above the
   directory PatchPR is started from.
2. An explicitly designated file (``--env-file PATH`` or ``PATCHPR_ENV_FILE``) is the operator's
   own configuration and is trusted fully. A missing explicit file is an error.
3. ``service`` entry points (worker, API server) also load ``./.env`` from the working directory,
   which is the operator-controlled deployment directory.
4. The ``cli`` entry point loads ``./.env`` only when the working directory is not inside the
   repository being migrated, and never accepts PROTECTED_DOTENV_KEYS from it: settings that
   redirect provider requests, widen allowlists or change how code is executed must come from
   the real environment or an explicit env file.
5. The GitHub Action (``action-run`` / action_entrypoint) loads no implicit file: its working
   directory is the checked-out repository.

Variables already set in the process environment always win. PYTHON_DOTENV_DISABLED=1 turns all
loading off (the test suite sets it).
"""

import os
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from dotenv import dotenv_values

ENV_FILE_VAR = "PATCHPR_ENV_FILE"

# Settings an implicitly discovered .env must not provide: where requests (carrying API keys)
# are sent, which hosts/repos are allowed, and how verification code is executed.
PROTECTED_DOTENV_KEYS = frozenset({
    "PATCHPR_BASE_URL",
    "OPENAI_BASE_URL",
    "PATCHPR_ALLOWED_SPEC_HOSTS",
    "PATCHPR_ALLOWED_SPEC_PORTS",
    "PATCHPR_ALLOWED_REPOS",
    "PATCHPR_SANDBOX_MODE",
    "PATCHPR_SANDBOX_IMAGE",
    "PATCHPR_TARGET_PYTHON",
    ENV_FILE_VAR,
})

LoadMode = Literal["service", "cli", "none"]


class EnvFileError(RuntimeError):
    """Raised when an explicitly designated env file cannot be read."""


def _disabled() -> bool:
    return os.environ.get("PYTHON_DOTENV_DISABLED", "").strip().lower() in ("1", "true", "yes", "on")


def _apply(values: dict[str, str | None], *, skip: frozenset[str] = frozenset()) -> list[str]:
    """Sets unset variables from values; returns the names that were skipped as protected."""
    skipped: list[str] = []
    for key, value in values.items():
        if value is None:
            continue
        if key in skip:
            skipped.append(key)
            continue
        os.environ.setdefault(key, value)
    return skipped


def load_explicit_env_file(path: str | Path) -> Path:
    """Loads an operator-designated env file (fully trusted). Raises EnvFileError if unreadable."""
    env_path = Path(path).expanduser()
    if not env_path.is_file():
        raise EnvFileError(f"Env file not found: {env_path}")
    try:
        values = dotenv_values(env_path)
    except OSError as exc:
        raise EnvFileError(f"Env file could not be read: {env_path}: {exc}") from exc
    _apply(values)
    return env_path


def load_entrypoint_dotenv(
    *,
    mode: LoadMode = "service",
    env_file: str | Path | None = None,
    untrusted_roots: Iterable[str | Path] = (),
) -> Path | None:
    """Loads configuration for an entry point according to the module policy.

    Returns the file that was loaded, if any. Never searches parent directories.
    """
    if _disabled():
        return None

    explicit = env_file or os.environ.get(ENV_FILE_VAR, "").strip() or None
    if explicit:
        return load_explicit_env_file(explicit)
    if mode == "none":
        return None

    candidate = Path.cwd() / ".env"
    if not candidate.is_file():
        return None
    if mode == "service":
        _apply(dotenv_values(candidate))
        return candidate

    cwd = Path.cwd().resolve()
    for root in untrusted_roots:
        try:
            inside = cwd.is_relative_to(Path(root).resolve())
        except OSError:
            inside = True
        if inside:
            print(
                "PatchPR: not loading ./.env because the working directory is inside the repository "
                "being migrated; pass --env-file to use a trusted configuration file.",
                file=sys.stderr,
            )
            return None
    skipped = _apply(dotenv_values(candidate), skip=PROTECTED_DOTENV_KEYS)
    if skipped:
        print(
            "PatchPR: ignored security-sensitive setting(s) from ./.env: "
            + ", ".join(sorted(skipped))
            + ". Set them in the environment or pass --env-file to a trusted file.",
            file=sys.stderr,
        )
    return candidate
