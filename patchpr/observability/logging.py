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
import sys
from datetime import UTC, datetime
from typing import Any

_RESERVED = set(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "taskName"}


def _redact(text: str) -> str:
    from patchpr.integrations.github.client import (
        redact_secret,  # lazy: heavy import graph
    )

    return redact_secret(text)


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
