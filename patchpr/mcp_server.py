"""PatchPR as an MCP server: JSON-RPC 2.0 over newline-delimited stdio (no extra dependencies).

Tools: patchpr_diff, patchpr_locate, patchpr_patch (dry run by default) and patchpr_verify.
Specs are local files or HTTPS URLs; URLs go through the same SSRF-protected fetch as hosted
spec polling (HTTPS only, public IPs pinned on every redirect hop, size cap, no credentials).
Every string in a tool result or error is passed through PatchPR's secret redaction.

stdout carries only JSON-RPC messages: tool code runs with sys.stdout redirected to stderr, and
main() also points file descriptor 1 at stderr so child processes cannot write to the protocol
stream.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from patchpr.cli import _scoped_sandbox_mode
from patchpr.differ import diff_openapi_specs, load_spec
from patchpr.jobs.hosted_poller import fetch_hosted_spec
from patchpr.locator import filter_low_confidence_targets, locate_affected_targets
from patchpr.models import (
    BreakingChange,
    CheckResult,
    MigrationResult,
    validate_verification_command,
)
from patchpr.pipeline import run_pipeline
from patchpr.redaction import is_secret_name, redact_for_llm, scan_repository_secrets
from patchpr.sandbox.executor import resolve_sandbox_mode

SERVER_NAME = "patchpr"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
_MAX_SPEC_SOURCE_LENGTH = 4096

_SPEC = {"type": "string", "description": "Local file path or HTTPS URL of an OpenAPI 3.x spec"}
_REPO = {"type": "string", "description": "Absolute path of a local repository checkout"}
TOOLS: list[dict[str, Any]] = [
    {
        "name": "patchpr_diff",
        "description": "Detect breaking changes between two OpenAPI specs (deterministic, no AI).",
        "inputSchema": {
            "type": "object",
            "properties": {"old_spec": _SPEC, "new_spec": _SPEC},
            "required": ["old_spec", "new_spec"],
        },
    },
    {
        "name": "patchpr_locate",
        "description": "Diff two specs and locate affected call sites and models in a local repo (AST, no AI).",
        "inputSchema": {
            "type": "object",
            "properties": {"repo_path": _REPO, "old_spec": _SPEC, "new_spec": _SPEC},
            "required": ["repo_path", "old_spec", "new_spec"],
        },
    },
    {
        "name": "patchpr_patch",
        "description": (
            "Generate a migration patch with the configured AI provider. dry_run=true (default) never "
            "writes to the repository; dry_run=false writes only edits that passed sandbox verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": _REPO,
                "old_spec": _SPEC,
                "new_spec": _SPEC,
                "dry_run": {"type": "boolean", "default": True},
            },
            "required": ["repo_path", "old_spec", "new_spec"],
        },
    },
    {
        "name": "patchpr_verify",
        "description": (
            "Patch and verify in a sandbox: runs test_cmd before (baseline) and after the patch. "
            "apply=false (default) never writes to the repository."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": _REPO,
                "old_spec": _SPEC,
                "new_spec": _SPEC,
                "test_cmd": {"type": "string", "description": "Allowlisted command, e.g. 'pytest -q' or 'npm test'"},
                "sandbox_mode": {"type": "string", "enum": ["docker", "local"], "default": "docker"},
                "apply": {"type": "boolean", "default": False},
            },
            "required": ["repo_path", "old_spec", "new_spec", "test_cmd"],
        },
    },
]


class ToolInputError(ValueError):
    """Invalid tool arguments; reported as an isError tool result."""


# --- argument validation ---------------------------------------------------------------------


def _str_arg(args: dict[str, Any], name: str) -> str:
    value = args.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ToolInputError(f"'{name}' must be a non-empty string")
    return value.strip()


def _bool_arg(args: dict[str, Any], name: str, default: bool) -> bool:
    value = args.get(name, default)
    if not isinstance(value, bool):  # "false" as a string must not count as true
        raise ToolInputError(f"'{name}' must be a boolean")
    return value


def _repo_arg(args: dict[str, Any]) -> Path:
    repo = Path(_str_arg(args, "repo_path")).expanduser()
    if not repo.is_dir():
        raise ToolInputError("'repo_path' must be an existing directory")
    return repo.resolve()


def _spec_text(args: dict[str, Any], name: str) -> str:
    """Spec contents from an HTTPS URL (SSRF-protected fetch) or an existing local file."""
    source = _str_arg(args, name)
    if len(source) > _MAX_SPEC_SOURCE_LENGTH or "\n" in source:
        raise ToolInputError(f"'{name}' must be a file path or an HTTPS URL, not inline spec text")
    if "://" in source or source.lower().startswith(("http:", "https:", "file:", "data:", "ftp:")):
        try:
            return fetch_hosted_spec(source)
        except Exception as exc:
            raise ToolInputError(f"'{name}' could not be fetched: {exc}") from exc
    path = Path(source).expanduser()
    if not path.is_file():
        raise ToolInputError(f"'{name}' must be an existing file or an HTTPS URL")
    return path.read_text(encoding="utf-8")


def _load_specs(args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Both specs parsed to dicts here, so no later step can mistake spec text for a file path."""
    specs = []
    for name in ("old_spec", "new_spec"):
        try:
            spec = load_spec(_spec_text(args, name), allow_local_files=False)
        except ToolInputError:
            raise
        except ValueError as exc:
            raise ToolInputError(f"'{name}' is not a valid OpenAPI document: {exc}") from exc
        if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
            raise ToolInputError(f"'{name}' is not an OpenAPI document")
        specs.append(spec)
    return specs[0], specs[1]


# --- result shaping --------------------------------------------------------------------------


def _change(change: BreakingChange) -> dict[str, Any]:
    return change.model_dump(mode="json")


def _summary(changes: list[BreakingChange]) -> dict[str, Any]:
    by_type: dict[str, int] = {}
    for change in changes:
        by_type[change.change_type.value] = by_type.get(change.change_type.value, 0) + 1
    return {
        "total": len(changes),
        "requires_review": sum(1 for c in changes if c.requires_review),
        "by_type": dict(sorted(by_type.items())),
    }


def _checks(checks: list[CheckResult]) -> list[dict[str, Any]]:
    return [c.model_dump(mode="json") for c in checks]


def _migration(result: MigrationResult, *, applied: bool) -> dict[str, Any]:
    return {
        "outcome": result.outcome.value,
        "verification_passed": result.verification_passed,
        "applied_to_repo": applied and result.verification_passed,
        "changes": [_change(c) for c in result.changes],
        "summary": _summary(result.changes),
        "targets_found": result.targets_found,
        "edits_applied": [{"file_path": e.file_path, "rationale": e.rationale} for e in result.edits_applied],
        "unapplied_errors": result.unapplied_errors,
        "unified_diff": result.unified_diff,
        "checks": _checks(result.checks),
        "baseline_checks": _checks(result.baseline_checks),
        "baseline_verdict": result.baseline_verdict,
        "baseline_summary": result.baseline_summary,
        "verification_output": result.verification_output,
    }


# --- tools -----------------------------------------------------------------------------------


def tool_diff(args: dict[str, Any]) -> dict[str, Any]:
    old_spec, new_spec = _load_specs(args)
    changes = diff_openapi_specs(old_spec, new_spec)
    return {"changes": [_change(c) for c in changes], "summary": _summary(changes)}


def tool_locate(args: dict[str, Any]) -> dict[str, Any]:
    repo = _repo_arg(args)
    old_spec, new_spec = _load_specs(args)
    changes = diff_openapi_specs(old_spec, new_spec)
    targets, filtered = filter_low_confidence_targets(locate_affected_targets(repo, changes))
    return {
        "summary": _summary(changes),
        "noise_filtered": filtered,
        "targets": [
            {
                "file_path": t.file_path,
                "symbol": t.symbol_name,
                "start_line": t.start_line,
                "end_line": t.end_line,
                "is_caller_reference": t.is_caller_reference,
                "is_type_definition": t.is_type_definition,
                "matched_changes": [_change(c) for c in t.matched_changes],
            }
            for t in targets
        ],
    }


def tool_patch(args: dict[str, Any]) -> dict[str, Any]:
    repo = _repo_arg(args)
    dry_run = _bool_arg(args, "dry_run", True)
    old_spec, new_spec = _load_specs(args)
    result = run_pipeline(old_spec, new_spec, repo, test_cmd=None, apply=not dry_run)
    return {"dry_run": dry_run, **_migration(result, applied=not dry_run)}


def tool_verify(args: dict[str, Any]) -> dict[str, Any]:
    repo = _repo_arg(args)
    mode = args.get("sandbox_mode", "docker")
    if mode not in ("docker", "local"):
        raise ToolInputError("'sandbox_mode' must be 'docker' or 'local'")
    try:
        test_cmd = validate_verification_command(_str_arg(args, "test_cmd"))
        sandbox_mode = resolve_sandbox_mode(mode)
    except ValueError as exc:
        raise ToolInputError(str(exc)) from exc
    apply = _bool_arg(args, "apply", False)
    old_spec, new_spec = _load_specs(args)
    with _scoped_sandbox_mode(sandbox_mode):
        result = run_pipeline(old_spec, new_spec, repo, test_cmd=test_cmd, apply=apply, sandbox_mode=sandbox_mode)
    return {"sandbox_mode": sandbox_mode, "test_cmd": test_cmd, **_migration(result, applied=apply)}


TOOL_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "patchpr_diff": tool_diff,
    "patchpr_locate": tool_locate,
    "patchpr_patch": tool_patch,
    "patchpr_verify": tool_verify,
}


# --- redaction -------------------------------------------------------------------------------


def _known_secrets(args: dict[str, Any]) -> set[str]:
    """Secret values from the environment and (bounded scan) the target repository."""
    known = {v for k, v in os.environ.items() if is_secret_name(k) and len(v) >= 8}
    repo = args.get("repo_path")
    if isinstance(repo, str) and repo.strip() and Path(repo.strip()).expanduser().is_dir():
        known |= scan_repository_secrets(Path(repo.strip()).expanduser()).values
    return known


def _redact(value: Any, known: set[str]) -> Any:
    if isinstance(value, str):
        return redact_for_llm(value, known)
    if isinstance(value, dict):
        return {k: _redact(v, known) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v, known) for v in value]
    return value


def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Runs a tool and returns an MCP tool result (isError for bad input or a failed run)."""
    handler = TOOL_HANDLERS.get(name)
    if handler is None:
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    with contextlib.redirect_stdout(sys.stderr):  # tool logs must never reach the protocol stream
        known: set[str] = set()
        try:
            known = _known_secrets(args)
            payload = _redact(handler(args), known)
        except ToolInputError as exc:
            message = f"Invalid input: {exc}"
        except Exception as exc:  # noqa: BLE001 - every failure becomes a clean, redacted tool error
            message = f"{type(exc).__name__}: {exc}"
        else:
            return {"content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload}
    return {"content": [{"type": "text", "text": _redact(message, known)}], "isError": True}


# --- JSON-RPC --------------------------------------------------------------------------------


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("patchpr")
    except Exception:  # noqa: BLE001 - running from a source checkout
        return "0.0.0"


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle_message(message: Any) -> dict[str, Any] | None:
    """Handles one JSON-RPC message; returns the response, or None for notifications."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return _error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")
    method, msg_id = message["method"], message.get("id")
    if "id" not in message:
        return None  # notifications (notifications/initialized, cancellations) need no answer
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return _error(msg_id, -32602, "params must be an object")
    if method == "initialize":
        requested = params.get("protocolVersion")
        result: dict[str, Any] = {
            "protocolVersion": requested if requested in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": _version()},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        arguments = params.get("arguments") or {}
        if not isinstance(params.get("name"), str) or not isinstance(arguments, dict):
            return _error(msg_id, -32602, "tools/call needs a tool name and an arguments object")
        result = call_tool(params["name"], arguments)
    else:
        return _error(msg_id, -32601, f"Method not found: {method}")
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def serve(stdin: TextIO, stdout: TextIO) -> None:
    """Reads newline-delimited JSON-RPC messages from stdin and writes responses to stdout."""
    for line in stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response: dict[str, Any] | None = _error(None, -32700, "Parse error")
        else:
            response = handle_message(message)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()


def main() -> int:
    # Keep a private handle on the real stdout for protocol messages, then point fd 1 at stderr so
    # nothing else (including child processes) can write into the JSON-RPC stream.
    protocol_out = os.fdopen(os.dup(sys.stdout.fileno()), "w", encoding="utf-8")
    sys.stdout.flush()
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    try:
        serve(sys.stdin, protocol_out)
    finally:
        protocol_out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
