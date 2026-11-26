"""Job lifecycle manager, DB-backed queue, and worker for PatchPR (Milestone 2C)."""

from typing import TYPE_CHECKING, Any

from patchpr.jobs.manager import JobManager
from patchpr.jobs.queue import JobQueue

if TYPE_CHECKING:
    from patchpr.jobs.worker import MigrationWorker

__all__ = [
    "JobManager",
    "JobQueue",
    "MigrationWorker",
]


def __getattr__(name: str) -> Any:
    if name == "MigrationWorker":
        from patchpr.jobs.worker import MigrationWorker

        return MigrationWorker
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
