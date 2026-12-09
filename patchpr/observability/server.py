"""Tiny /metrics HTTP server for the worker process (stdlib only)."""

from __future__ import annotations

import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from patchpr.observability.metrics import metrics_authorized, render_metrics

logger = logging.getLogger(__name__)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] != "/metrics":
            self.send_error(404)
            return
        if metrics_authorized(self.headers.get("Authorization")) is not True:
            self.send_error(401)
            return
        body = render_metrics().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def start_metrics_server(port: int, host: str = "0.0.0.0") -> ThreadingHTTPServer | None:
    """Starts the server in a daemon thread. Refuses (returns None) without PATCHPR_METRICS_TOKEN."""
    if metrics_authorized(None) is None:
        logger.warning("Worker metrics disabled: set PATCHPR_METRICS_TOKEN to expose /metrics")
        return None
    server = ThreadingHTTPServer((host, port), _Handler)
    threading.Thread(target=server.serve_forever, name="patchpr-metrics", daemon=True).start()
    logger.info("Worker metrics on port %s", server.server_address[1])
    return server
