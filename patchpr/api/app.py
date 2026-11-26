"""FastAPI application factory for the PatchPR Webhook Gateway (Milestone 2C-2)."""

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Optional

from dotenv import find_dotenv, load_dotenv
from fastapi import FastAPI

from patchpr.api.routes.jobs import router as jobs_router
from patchpr.api.routes.webhooks import router as webhooks_router
from patchpr.jobs.manager import JobManager
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

_cwd_dotenv = find_dotenv(usecwd=True)
if _cwd_dotenv:
    load_dotenv(_cwd_dotenv)
else:
    load_dotenv()


def create_app(
    db: Optional[Database] = None,
    webhook_secret: Optional[str] = None,
    webhook_routes: Optional[dict[str, dict[str, Any]]] = None,
) -> FastAPI:
    """Creates a configured FastAPI instance with isolated DB and secret injection."""
    owns_db = db is None

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        active_db = db if db is not None else Database.from_env()
        repo = JobRepository(active_db)
        repo.init_schema()
        fastapi_app.state.db = active_db
        fastapi_app.state.repository = repo
        fastapi_app.state.job_manager = JobManager(repo)
        fastapi_app.state.schema_initialized = True
        try:
            yield
        finally:
            if owns_db:
                active_db.close()

    fastapi_app = FastAPI(
        title="PatchPR Webhook Gateway",
        version="0.2.0",
        lifespan=lifespan,
    )
    fastapi_app.state.db = db
    fastapi_app.state.webhook_secret = webhook_secret
    fastapi_app.state.webhook_routes = webhook_routes
    fastapi_app.state.schema_initialized = False

    @fastapi_app.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "patchpr-webhook-gateway"}

    fastapi_app.include_router(webhooks_router)
    fastapi_app.include_router(jobs_router)
    return fastapi_app


app = create_app()
