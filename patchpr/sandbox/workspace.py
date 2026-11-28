"""Safe disposable workspace preparation and symlink containment (ADR-002)."""

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from typing import Optional

from patchpr.sandbox.executor import (
    CONTAINER_UID_GID,
    CONTAINER_WORKSPACE,
    DEFAULT_DOCKER_IMAGE,
)

IGNORED_WORKSPACE_NAMES = frozenset({
    ".git",
    "venv",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
})


def _is_contained_relative_symlink(link_path: Path, src_resolved: Path) -> bool:
    """Returns True only when a symlink is relative and resolves inside src_resolved."""
    try:
        raw_target = os.readlink(link_path)
    except OSError:
        return False

    # Absolute host paths are invalid/unsafe inside a container mount.
    if os.path.isabs(raw_target):
        return False

    try:
        # Check both lexical relative resolution and full symlink-chain resolution.
        lexical_target = (link_path.parent / raw_target).resolve()
        chained_target = link_path.resolve()
    except OSError:
        return False

    return lexical_target.is_relative_to(src_resolved) and chained_target.is_relative_to(
        src_resolved
    )


def _ensure_container_rw_permissions(workspace_root: Path) -> None:
    """Grants read/write permissions so non-root container UID 10001 can read/write /workspace."""
    try:
        os.chmod(workspace_root, 0o777)
    except OSError:
        pass

    for dirpath, dirnames, filenames in os.walk(workspace_root, followlinks=False):
        current_dir = Path(dirpath)
        for dname in dirnames:
            dpath = current_dir / dname
            if not dpath.is_symlink():
                try:
                    os.chmod(dpath, 0o777)
                except OSError:
                    pass
        for fname in filenames:
            fpath = current_dir / fname
            if not fpath.is_symlink():
                try:
                    mode = fpath.stat().st_mode
                    extra = 0o777 if (mode & 0o111) else 0o666
                    os.chmod(fpath, stat.S_IMODE(mode) | extra)
                except OSError:
                    pass


def copy_repo_to_sandbox(src: Path, dst: Path, mode: str = "local") -> None:
    """Copies repository files into sandbox workspace with mode-appropriate symlink policy.

    In ``local`` mode, ignores VCS/caches/heavy dirs and symlinks host ``node_modules`` so
    existing local TS tooling works without duplicating packages.
    In ``docker`` mode, preserves controlled workspace-local dependencies (``node_modules``
    and ``.patchpr_pydeps``) inside ``/workspace`` while stripping any symlinks that escape
    the repository root.
    """
    normalized_mode = mode.strip().lower()
    if normalized_mode not in ("local", "docker"):
        raise ValueError(
            f"Invalid sandbox mode {mode!r}; expected 'local' or 'docker'."
        )

    src_resolved = Path(src).resolve()
    dst_resolved = Path(dst).resolve()

    def _ignore(directory: str, names: list[str]) -> set[str]:
        if normalized_mode == "docker":
            ignored_names = IGNORED_WORKSPACE_NAMES - {"node_modules"}
        else:
            ignored_names = IGNORED_WORKSPACE_NAMES
        ignored: set[str] = {n for n in names if n in ignored_names}
        if normalized_mode == "docker":
            dir_path = Path(directory)
            for name in names:
                if name in ignored:
                    continue
                entry = dir_path / name
                if entry.is_symlink() and not _is_contained_relative_symlink(
                    entry, src_resolved
                ):
                    ignored.add(name)
        return ignored

    shutil.copytree(
        src_resolved,
        dst_resolved,
        ignore=_ignore,
        symlinks=True,
        dirs_exist_ok=True,
    )

    if normalized_mode == "local":
        # Local dev/test mode symlinks node_modules so TypeScript checks avoid copying packages.
        node_modules_candidates = (
            list(src_resolved.glob("node_modules"))
            + list(src_resolved.glob("*/node_modules"))
            + list(src_resolved.glob("*/*/node_modules"))
        )
        for node_mod in node_modules_candidates:
            if node_mod.is_dir():
                rel = node_mod.relative_to(src_resolved)
                target = dst_resolved / rel
                if target.is_symlink() or target.exists():
                    try:
                        target.unlink()
                    except OSError:
                        pass
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(node_mod.resolve(), target)
                except OSError:
                    pass
    else:
        _ensure_container_rw_permissions(dst_resolved)


class SandboxWorkspace:
    """Context manager creating and cleaning up an isolated disposable repository workspace."""

    def __init__(
        self,
        repo_path: Path,
        mode: str = "local",
        image: Optional[str] = None,
    ) -> None:
        self.repo_path = Path(repo_path).resolve()
        self.mode = mode.strip().lower()
        if self.mode not in ("local", "docker"):
            raise ValueError(
                f"Invalid sandbox mode {mode!r}; expected 'local' or 'docker'."
            )
        env_image = os.environ.get("PATCHPR_SANDBOX_IMAGE", "").strip()
        self.image = (image or env_image or DEFAULT_DOCKER_IMAGE).strip()
        self._root_dir: Optional[Path] = None
        self.workspace_path: Optional[Path] = None

    def __enter__(self) -> Path:
        # Keep outer temp dir 0o700; in docker mode inner workspace dir is chmodded 0o777 for UID 10001.
        self._root_dir = Path(tempfile.mkdtemp(prefix="patchpr-sbx-"))
        try:
            workspace = (
                self._root_dir / "workspace" if self.mode == "docker" else self._root_dir
            )
            workspace.mkdir(parents=True, exist_ok=True)
            copy_repo_to_sandbox(self.repo_path, workspace, mode=self.mode)
            self.workspace_path = workspace
            return workspace
        except Exception:
            self.cleanup()
            raise

    def _cleanup_container_owned_files(self, workspace_dir: Path) -> None:
        """Uses an isolated UID-10001 container to delete files created by container UID 10001."""
        workspace_abs = workspace_dir.resolve()
        argv = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            CONTAINER_UID_GID,
            "-v",
            f"{workspace_abs}:{CONTAINER_WORKSPACE}:rw",
            self.image,
            "sh",
            "-c",
            "rm -rf /workspace/* /workspace/.[!.]* /workspace/..?*",
        ]
        try:
            subprocess.run(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    def cleanup(self) -> None:
        root_dir = self._root_dir
        workspace_dir = self.workspace_path or root_dir
        self._root_dir = None
        self.workspace_path = None
        if root_dir is None or not root_dir.exists():
            return

        try:
            shutil.rmtree(root_dir)
        except PermissionError:
            if self.mode != "docker" or workspace_dir is None or not workspace_dir.exists():
                raise
            # Container UID 10001 may have created 0o755 subdirs that host user cannot unlink directly.
            self._cleanup_container_owned_files(workspace_dir)
            shutil.rmtree(root_dir)

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()
