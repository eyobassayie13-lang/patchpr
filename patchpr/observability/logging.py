"""JSON log formatting for the API and worker.

PATCHPR_LOG_FORMAT=json (default for service entry points) writes one JSON object per line with
timestamp, level, logger, message and any `extra=` fields; PATCHPR_LOG_FORMAT=text keeps the
human-readable format. Every message and string field passes through content redaction, so a
secret that reaches a log call by mistake is masked before it is written.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import UTC, datetime
from typing import Any

_RESERVED = set(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "taskName", "color_message"}


# scheme://host/path?query#fragment -> keep scheme, host and path; drop query and fragment (F-2).
_URL_QUERY_RE = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s?#\"'<>]+)[?#][^\s\"'<>]*")


def _redact(text: str) -> str:
    from patchpr.integrations.github.client import (
        redact_secret,  # lazy: heavy import graph
    )

    return redact_secret(_URL_QUERY_RE.sub(r"\1?[query removed]", text))


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": _redact(record.getMessage()),
        }
        for key, value in vars(record).items():
            if key in _RESERVED or key.startswith("_"):
                continue
            payload[key] = _redact(value) if isinstance(value, str) else value
        if record.exc_info:
            payload["exception"] = _redact(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


class RedactingTextFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return _redact(super().format(record))


def disable_uvicorn_access_log() -> None:
    """Turns off uvicorn's access log, which writes the full request target (query string
    included) without redaction. PatchPR logs requests itself on `patchpr.access` (F-2)."""
    access = logging.getLogger("uvicorn.access")
    access.handlers = []
    access.propagate = False
    access.disabled = True


def configure_logging(default_format: str = "json") -> None:
    """Configures the root logger for a service entry point (idempotent)."""
    fmt = (os.environ.get("PATCHPR_LOG_FORMAT") or default_format).strip().lower()
    level_name = (os.environ.get("PATCHPR_LOG_LEVEL") or "INFO").strip().upper()
    level = getattr(logging, level_name, logging.INFO)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        JsonFormatter() if fmt == "json"
        else RedactingTextFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    handler.set_name("patchpr")
    root = logging.getLogger()
    root.handlers = [h for h in root.handlers if h.get_name() != "patchpr"] + [handler]
    root.setLevel(level)
    # uvicorn installs its own plain-text handlers before it imports the app; route its server
    # messages through the same redacting formatter instead (F-2).
    for name in ("uvicorn", "uvicorn.error"):
        server_logger = logging.getLogger(name)
        server_logger.handlers = []
        server_logger.propagate = True
    disable_uvicorn_access_log()
    # httpx/httpcore log every outbound request URL at INFO (spec URLs may carry signed tokens).
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
