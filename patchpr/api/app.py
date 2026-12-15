"""FastAPI application factory for the PatchPR Webhook Gateway (Milestone 2C-2)."""

import logging
import os
import time
import urllib.parse
from collections.abc import Iterable
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable, Optional

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, Response
except ImportError as exc:
    raise ImportError(
        "FastAPI is required for the PatchPR API server. "
        "Install with: pip install 'patchpr[server]'"
    ) from exc

from patchpr import __version__
from patchpr.api.routes.api_sources import router as api_sources_router
from patchpr.api.routes.github_oauth import router as github_oauth_router
from patchpr.api.routes.jobs import router as jobs_router
from patchpr.api.routes.tenants import router as tenants_router
from patchpr.api.routes.webhooks import router as webhooks_router
from patchpr.env import load_entrypoint_dotenv
from patchpr.jobs.manager import JobManager
from patchpr.observability import (
    METRICS,
    configure_logging,
    disable_uvicorn_access_log,
    metrics_authorized,
    render_metrics,
)
from patchpr.storage.database import Database, DatabaseBusyError
from patchpr.storage.migrations import check_database_readiness
from patchpr.storage.repositories import JobRepository

MAX_JOBS_BODY_BYTES = 1 * 1024 * 1024
MAX_WEBHOOK_BODY_BYTES = 5 * 1024 * 1024


def _max_body_bytes_for_path(path: str) -> Optional[int]:
    if path == "/webhooks/github" or path.startswith("/webhooks/"):
        return MAX_WEBHOOK_BODY_BYTES
    if (
        path == "/jobs"
        or path.startswith("/jobs/")
        or path == "/tenants"
        or path.startswith("/tenants/")
    ):
        return MAX_JOBS_BODY_BYTES
    return None


async def _send_json_error(
    scope: Any,
    receive: Any,
    send: Any,
    status_code: int,
    detail: str,
) -> None:
    response = JSONResponse(status_code=status_code, content={"detail": detail})
    await response(scope, receive, send)


def docs_enabled_from_env() -> bool:
    """True only when PATCHPR_ENABLE_DOCS is explicitly 1/true/yes (F-5: off by default)."""
    return os.environ.get("PATCHPR_ENABLE_DOCS", "").strip().lower() in ("1", "true", "yes")


access_logger = logging.getLogger("patchpr.access")
_MAX_LOGGED_QUERY_PARAMS = 20
_MAX_LOGGED_PATH = 200


def _declared_query_params(app: Any) -> frozenset[str]:
    """Query parameter names the API declares (from its OpenAPI schema), cached on the app."""
    cached = getattr(getattr(app, "state", None), "declared_query_params", None)
    if cached is not None:
        return cached
    names: set[str] = set()
    try:
        for operations in app.openapi().get("paths", {}).values():
            for operation in operations.values():
                for param in operation.get("parameters", []) if isinstance(operation, dict) else []:
                    if param.get("in") == "query" and param.get("name"):
                        names.add(str(param["name"]))
    except Exception:  # noqa: BLE001 - logging must never break a request; fall back to "[other]"
        names = set()
    result = frozenset(names)
    if getattr(app, "state", None) is not None:
        app.state.declared_query_params = result
    return result


def _query_param_names(raw: bytes, declared: frozenset[str]) -> list[str]:
    """Names of the query parameters, never their values (F-2).

    Only names the API itself declares are written out; every other name becomes "[other]",
    because a name can itself be a credential (`?<token>`) or attacker-chosen text. Malformed
    encodings are tolerated.
    """
    names: list[str] = []
    for piece in raw.split(b"&"):
        if not piece:
            continue
        if len(names) >= _MAX_LOGGED_QUERY_PARAMS:
            names.append("[more]")
            break
        name = urllib.parse.unquote_plus(piece.split(b"=", 1)[0].decode("latin-1"), errors="replace")
        names.append(name if name in declared else "[other]")
    return names


def _log_access(scope: dict, status_code: int, duration_s: float, template: str | None) -> None:
    """One structured line per request: method, route template, status, duration, the path
    without any query string (matched routes only), and query parameter names (F-2)."""
    fields: dict[str, Any] = {
        "method": str(scope.get("method", "")),
        "route": template or "unmatched",
        "status": status_code,
        "duration_ms": round(duration_s * 1000, 2),
        "client": (scope.get("client") or ("",))[0],
        "query_params": _query_param_names(scope.get("query_string") or b"", _declared_query_params(scope.get("app"))),
    }
    path = str(scope.get("path", ""))
    if template:
        # The path is percent-decoded here; cut at any "?" that arrived encoded as %3F.
        fields["path"] = path.split("?", 1)[0][:_MAX_LOGGED_PATH]
    else:
        fields["path_length"] = len(path)  # fully caller-controlled: not logged
    access_logger.info("%s %s %s", fields["method"], fields["route"], status_code, extra=fields)


class MetricsMiddleware:
    """Records request count and latency per route template (never the raw path, which would
    let callers create unbounded label values) and writes the structured access log (F-2)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        started = time.monotonic()
        status_holder = {"status": 500}

        async def _send(message: dict) -> None:
            if message.get("type") == "http.response.start":
                status_holder["status"] = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, _send)
        finally:
            route = scope.get("route")
            matched = getattr(route, "path", None)
            template = matched or "unmatched"
            elapsed = time.monotonic() - started
            METRICS.http_requests.inc(
                method=str(scope.get("method", "")), route=template, status=str(status_holder["status"])
            )
            METRICS.http_duration.observe(elapsed, route=template)
            try:
                _log_access(scope, status_holder["status"], elapsed, matched)
            except Exception:  # noqa: BLE001, S110 - never fail a request because logging failed
                pass


class BodySizeLimitMiddleware:
    """ASGI middleware enforcing per-route request body size caps before full read."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        max_bytes = _max_body_bytes_for_path(scope.get("path", ""))
        if max_bytes is None:
            await self.app(scope, receive, send)
            return

        content_length: Optional[int] = None
        has_chunked = False
        for raw_name, raw_value in scope.get("headers", ()):
            name = raw_name.lower()
            if name == b"content-length":
                try:
                    content_length = int(raw_value.decode("ascii").strip())
                except (UnicodeDecodeError, ValueError):
                    await _send_json_error(scope, receive, send, 400, "Invalid Content-Length header")
                    return
                if content_length < 0:
                    await _send_json_error(scope, receive, send, 400, "Invalid Content-Length header")
                    return
                if content_length > max_bytes:
                    await _send_json_error(
                        scope,
                        receive,
                        send,
                        413,
                        f"Request payload exceeds maximum allowed size of {max_bytes} bytes",
                    )
                    return
            elif name == b"transfer-encoding" and b"chunked" in raw_value.lower():
                has_chunked = True

        method = scope.get("method", "GET").upper()
        if method in ("POST", "PUT", "PATCH") or has_chunked or (content_length or 0) > 0:
            chunks: list[bytes] = []
            total = 0
            while True:
                message = await receive()
                msg_type = message.get("type")
                if msg_type == "http.disconnect":
                    return
                if msg_type != "http.request":
                    continue
                chunk = message.get("body", b"")
                if chunk:
                    total += len(chunk)
                    if total > max_bytes:
                        await _send_json_error(
                            scope,
                            receive,
                            send,
                            413,
                            f"Request payload exceeds maximum allowed size of {max_bytes} bytes",
                        )
                        return
                    chunks.append(chunk)
                if not message.get("more_body", False):
                    break

            buffered = b"".join(chunks)
            sent_body = False

            async def replay_receive() -> dict[str, Any]:
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": buffered, "more_body": False}
                return await receive()

            await self.app(scope, replay_receive, send)
            return

        await self.app(scope, receive, send)


def create_app(
    db: Optional[Database] = None,
    webhook_secret: Optional[str] = None,
    webhook_routes: Optional[dict[str, dict[str, Any]]] = None,
    api_key: Optional[str] = None,
    rate_limit_per_min: Optional[int] = None,
    webhook_rate_limit_per_min: Optional[int] = None,
    allowed_repos: Optional[Iterable[str]] = None,
    key_validator: Optional[Callable[[str, str], bool]] = None,
    key_vault: Optional[Any] = None,
    github_oauth_client: Any | None = None,
    github_oauth_config: Any | None = None,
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

    docs_enabled = docs_enabled_from_env()
    fastapi_app = FastAPI(
        title="PatchPR Webhook Gateway",
        version=__version__,
        lifespan=lifespan,
        # Interactive docs and the schema are off unless PATCHPR_ENABLE_DOCS is set (F-5).
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    fastapi_app.state.db = db
    fastapi_app.state.webhook_secret = webhook_secret
    fastapi_app.state.webhook_routes = webhook_routes
    fastapi_app.state.api_key = api_key
    fastapi_app.state.allowed_repos = list(allowed_repos) if allowed_repos is not None else None
    fastapi_app.state.rate_limit_per_min = rate_limit_per_min
    fastapi_app.state.webhook_rate_limit_per_min = webhook_rate_limit_per_min
    fastapi_app.state.key_validator = key_validator
    fastapi_app.state.key_vault = key_vault
    # GitHub sign-in: both default to the environment (GITHUB_OAUTH_*), injected only by tests.
    fastapi_app.state.github_oauth_client = github_oauth_client
    fastapi_app.state.github_oauth_config = github_oauth_config
    # Limiters are created on first use (rate_limit.py) once the database is open: shared
    # database counters by default, in-memory with PATCHPR_RATE_LIMIT_BACKEND=memory.
    fastapi_app.state.rate_limiter = None
    fastapi_app.state.webhook_rate_limiter = None
    fastapi_app.state.schema_initialized = False

    fastapi_app.add_middleware(BodySizeLimitMiddleware)
    fastapi_app.add_middleware(MetricsMiddleware)
    disable_uvicorn_access_log()  # requests are logged by MetricsMiddleware, never with query strings (F-2)

    @fastapi_app.exception_handler(DatabaseBusyError)
    async def _database_busy(_request: Request, _exc: DatabaseBusyError) -> JSONResponse:
        # Every pooled connection stayed busy for PATCHPR_DB_POOL_TIMEOUT: a retryable overload,
        # not a server bug (N-1).
        METRICS.db_busy.inc()
        return JSONResponse(status_code=503, content={"error": "database_busy"}, headers={"Retry-After": "5"})

    @fastapi_app.get("/metrics", include_in_schema=False)
    def metrics(request: Request) -> Response:
        """Prometheus metrics; 404 unless PATCHPR_METRICS_TOKEN is set, then bearer-protected."""
        authorized = metrics_authorized(request.headers.get("Authorization"))
        if authorized is None:
            return JSONResponse(status_code=404, content={"detail": "Not Found"})
        if not authorized:
            return JSONResponse(status_code=401, content={"detail": "invalid_metrics_token"},
                                headers={"WWW-Authenticate": "Bearer"})
        return Response(render_metrics(), media_type="text/plain; version=0.0.4; charset=utf-8")

    @fastapi_app.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @fastapi_app.get("/health/ready", tags=["health"])
    def health_ready(request: Request) -> JSONResponse:
        active_db = getattr(request.app.state, "db", None)
        temp_db: Optional[Database] = None
        if active_db is None:
            temp_db = Database.from_env()
            active_db = temp_db
        try:
            readiness = check_database_readiness(active_db)
            if not readiness["ready"]:
                return JSONResponse(
                    status_code=503,
                    content={
                        "status": "not_ready",
                        "database": "ok",
                        "schema_version": readiness["schema_version"],
                        "pending_migrations": readiness["pending_migrations"],
                    },
                )
            return JSONResponse(
                status_code=200,
                content={
                    "status": "ready",
                    "database": "ok",
                    "schema_version": readiness["schema_version"],
                },
            )
        except Exception:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "database": "error",
                    "schema_version": None,
                },
            )
        finally:
            if temp_db is not None:
                temp_db.close()

    fastapi_app.include_router(webhooks_router)
    fastapi_app.include_router(jobs_router)
    fastapi_app.include_router(tenants_router)
    fastapi_app.include_router(api_sources_router)
    fastapi_app.include_router(github_oauth_router)
    return fastapi_app


_server_app: Optional[FastAPI] = None


def __getattr__(name: str) -> Any:
    """Builds the ASGI server app on first access (`uvicorn patchpr.api.app:app`).

    Lazy so that importing create_app (tests, embedding) never reads a .env file.
    """
    global _server_app
    if name == "app":
        if _server_app is None:
            load_entrypoint_dotenv(mode="service")
            configure_logging()
            _server_app = create_app()
        return _server_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
