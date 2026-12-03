"""GitHub webhook ingestion route (fast verification, deduplication, and enqueue)."""

import json
import os
from pathlib import PurePosixPath
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse

from patchpr.api.routes import resolve_job_manager
from patchpr.api.security.rate_limit import enforce_webhook_rate_limit
from patchpr.api.security.signatures import verify_github_signature
from patchpr.models import validate_repo_slug
from patchpr.storage.repositories import sanitize_text

router = APIRouter(prefix="/webhooks", tags=["webhooks"])

DEFAULT_OPENAPI_FILENAMES = frozenset({"openapi.json", "openapi.yaml", "openapi.yml"})
_ZERO_SHA = "0" * 40


def _resolve_webhook_secret(request: Request) -> str:
    configured = getattr(request.app.state, "webhook_secret", None)
    if configured is not None:
        return str(configured)
    return os.environ.get("GITHUB_WEBHOOK_SECRET", "")


def _resolve_webhook_routes(request: Request) -> dict[str, dict[str, Any]]:
    configured = getattr(request.app.state, "webhook_routes", None)
    if configured is not None:
        return configured

    raw_routes = os.environ.get("PATCHPR_WEBHOOK_ROUTES", "").strip()
    if not raw_routes:
        return {}
    try:
        parsed = json.loads(raw_routes)
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid PATCHPR_WEBHOOK_ROUTES JSON configuration",
        ) from exc
    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="PATCHPR_WEBHOOK_ROUTES must be a JSON object",
        )
    return parsed


def _collect_changed_files(payload: dict[str, Any]) -> list[str]:
    changed: list[str] = []
    seen: set[str] = set()
    commits = payload.get("commits")
    commit_list = commits if isinstance(commits, list) else []
    if not commit_list and isinstance(payload.get("head_commit"), dict):
        commit_list = [payload["head_commit"]]

    for commit in commit_list:
        if not isinstance(commit, dict):
            continue
        for key in ("added", "modified"):
            files = commit.get(key)
            if not isinstance(files, list):
                continue
            for file_path in files:
                if isinstance(file_path, str):
                    normalized = file_path.strip().lstrip("/")
                    if normalized and normalized not in seen:
                        seen.add(normalized)
                        changed.append(normalized)
    return changed


def _find_matching_spec(
    changed_files: list[str],
    configured_spec_path: Optional[str],
) -> Optional[str]:
    if configured_spec_path:
        target = configured_spec_path.strip().lstrip("/")
        for path in changed_files:
            if path == target:
                return path
        return None

    for path in changed_files:
        if PurePosixPath(path).name.lower() in DEFAULT_OPENAPI_FILENAMES:
            return path
    return None


@router.post("/github")
async def handle_github_webhook(request: Request) -> JSONResponse:
    """Receives GitHub webhooks, verifies HMAC-SHA256, rate-limits, deduplicates, and enqueues jobs."""
    raw_body = await request.body()

    secret = _resolve_webhook_secret(request)
    if not secret or not secret.strip():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="GITHUB_WEBHOOK_SECRET is not configured",
        )

    signature_header = request.headers.get("X-Hub-Signature-256")
    if not verify_github_signature(raw_body, signature_header, secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Hub-Signature-256 signature",
        )

    delivery_id = (request.headers.get("X-GitHub-Delivery") or "").strip()
    event_type = (request.headers.get("X-GitHub-Event") or "").strip()
    if not delivery_id or not event_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing required X-GitHub-Delivery or X-GitHub-Event header",
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook body must be valid UTF-8 JSON",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook JSON payload must be an object",
        )

    inst_obj = payload.get("installation")
    installation_id = (
        str(inst_obj.get("id") or "").strip()
        if isinstance(inst_obj, dict) and inst_obj.get("id") is not None
        else ""
    )
    repository = payload.get("repository")
    raw_repo_name = (
        str(repository.get("full_name", "")).strip()
        if isinstance(repository, dict)
        else ""
    )
    client_host = request.client.host if request.client and request.client.host else "unknown"
    if installation_id:
        rl_key = f"inst:{installation_id}"
    elif raw_repo_name:
        rl_key = f"repo:{raw_repo_name.lower()}"
    else:
        rl_key = f"ip:{client_host}"
    enforce_webhook_rate_limit(request, rl_key)

    if event_type == "ping":
        return JSONResponse(status_code=status.HTTP_200_OK, content={"status": "pong"})

    if event_type in ("installation", "installation_repositories"):
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "acknowledged", "event": event_type},
        )

    if event_type != "push":
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "event": event_type},
        )

    provider_repo = raw_repo_name
    if not provider_repo:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Push payload missing repository.full_name",
        )
    try:
        provider_repo = validate_repo_slug(provider_repo)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sanitize_text(str(exc)) or "Invalid repository.full_name",
        ) from exc

    manager = resolve_job_manager(request)
    tenant = (
        manager.repository.get_tenant_by_installation_id(installation_id)
        if installation_id
        else None
    )

    if tenant is not None:
        tenant_repo = manager.repository.find_tenant_repository(
            str(tenant["id"]), provider_repo
        )
        if tenant_repo is None:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "ignored", "reason": "repo_not_registered_for_tenant"},
            )
        route_cfg: dict[str, Any] = {
            "spec_path": tenant_repo.get("spec_path"),
            "target_repo": tenant_repo.get("target_repo"),
            "base_branch": tenant_repo.get("base_branch"),
        }
    else:
        routes = _resolve_webhook_routes(request)
        raw_cfg = routes.get(provider_repo) or {}
        route_cfg = raw_cfg if isinstance(raw_cfg, dict) else {}

    changed_files = _collect_changed_files(payload)
    configured_spec_path = route_cfg.get("spec_path")
    matched_spec = _find_matching_spec(
        changed_files,
        str(configured_spec_path) if configured_spec_path else None,
    )
    if matched_spec is None:
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": "no_openapi_spec_changed"},
        )
    if ".." in PurePosixPath(matched_spec).parts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OpenAPI spec path",
        )

    before_sha = str(payload.get("before") or "").strip()
    after_sha = str(payload.get("after") or "").strip()
    if (
        not before_sha
        or not after_sha
        or before_sha == _ZERO_SHA
        or after_sha == _ZERO_SHA
        or payload.get("deleted") is True
    ):
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "reason": "missing_commit_shas"},
        )

    if tenant is not None:
        existing_job = manager.get_job_by_delivery_id(delivery_id)
        if existing_job is not None:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "duplicate",
                    "delivery_id": delivery_id,
                    "job_id": existing_job.id,
                },
            )
        used_24h = manager.repository.count_tenant_jobs_last_24h(str(tenant["id"]))
        if used_24h >= int(tenant["daily_job_limit"]):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Tenant daily job limit exceeded",
            )

    target_repo = str(route_cfg.get("target_repo") or provider_repo).strip()
    try:
        target_repo = validate_repo_slug(target_repo)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sanitize_text(str(exc)) or "Invalid target_repo",
        ) from exc
    ref = str(payload.get("ref") or "").strip()
    ref_branch = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else None
    default_branch = (
        str(repository.get("default_branch")).strip()
        if isinstance(repository, dict) and repository.get("default_branch")
        else None
    )
    base_branch = (
        str(route_cfg["base_branch"]).strip()
        if route_cfg.get("base_branch")
        else (ref_branch or default_branch)
    )

    old_spec_source = (
        f"https://raw.githubusercontent.com/{provider_repo}/{before_sha}/{matched_spec}"
    )
    new_spec_source = (
        f"https://raw.githubusercontent.com/{provider_repo}/{after_sha}/{matched_spec}"
    )

    payload_summary = {
        "event": event_type,
        "provider_repo": provider_repo,
        "target_repo": target_repo,
        "ref": ref,
        "before": before_sha,
        "after": after_sha,
        "spec_path": matched_spec,
    }

    try:
        job, is_duplicate = manager.enqueue_job(
            repo_slug=target_repo,
            old_spec_source=old_spec_source,
            new_spec_source=new_spec_source,
            base_branch=base_branch,
            commit_sha=after_sha,
            old_commit_sha=before_sha,
            delivery_id=delivery_id,
            event_type=event_type,
            payload_summary=payload_summary,
            outcome="accepted",
            tenant_id=str(tenant["id"]) if tenant is not None else None,
            installation_id=installation_id or None,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sanitize_text(str(exc)) or "Invalid webhook job request",
        ) from exc

    if is_duplicate:
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "duplicate",
                "delivery_id": delivery_id,
                "job_id": job.id,
            },
        )

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "status": "queued",
            "delivery_id": delivery_id,
            "job_id": job.id,
        },
    )
