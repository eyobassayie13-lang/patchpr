"""FastAPI route modules and shared request-state helpers."""

from fastapi import Request

from patchpr.jobs.manager import JobManager
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository


def resolve_job_manager(request: Request) -> JobManager:
    """Returns the app-scoped JobManager, initializing schema lazily if needed."""
    manager = getattr(request.app.state, "job_manager", None)
    if manager is not None:
        return manager

    db = getattr(request.app.state, "db", None)
    if db is None:
        db = Database.from_env()
        request.app.state.db = db

    repo = JobRepository(db)
    if not getattr(request.app.state, "schema_initialized", False):
        repo.init_schema()
        request.app.state.schema_initialized = True

    manager = JobManager(repo)
    request.app.state.job_manager = manager
    return manager


__all__ = ["resolve_job_manager"]
