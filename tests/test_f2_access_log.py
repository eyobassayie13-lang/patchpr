"""F-2: request logs must never contain query strings or credentials, and must be JSON.

Staging finding F-2 (docs/staging-readiness.md): uvicorn's access log wrote request targets
verbatim, so `?access_token=<secret>` reached the logs unredacted, and its lines were plain text.

These tests run the real `uvicorn patchpr.api.app:app` command (what the service image runs) and
inspect every line it writes.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.storage.database import Database

ADMIN = "admin_f2_" + "0" * 16
GH = "ghp_" + "F2Fake" + "A1b2C3d4E5f6G7h8I9j0K1l2"          # GitHub token format
OPAQUE = "opaque-" + "q9w8e7r6t5y4u3i2o1p0"                    # no recognisable format
TENANT = "ppr_tnt_" + "0123456789abcdef0123456789abcdef"       # PatchPR tenant key format


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _get(url: str, headers: dict | None = None) -> int:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def _raw_request(port: int, target: str) -> None:
    """Sends a request line exactly as given (malformed percent-encoding included)."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("latin-1"))
        s.settimeout(5)
        try:
            while s.recv(4096):
                pass
        except OSError:
            pass


@pytest.fixture(scope="module")
def served_logs(tmp_path_factory) -> list[str]:
    """Starts the real server command, sends credential-carrying requests, returns every log line."""
    workdir = tmp_path_factory.mktemp("f2")
    port = _free_port()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(workdir),
        "PATCHPR_API_KEY": ADMIN,
        "GITHUB_WEBHOOK_SECRET": "whsec_f2_" + "0" * 16,
        "PATCHPR_DB_PATH": str(workdir / "f2.db"),
        "PATCHPR_LOG_FORMAT": "json",
        "PATCHPR_RATE_LIMIT_BACKEND": "memory",
        "PYTHON_DOTENV_DISABLED": "1",
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "patchpr.api.app:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=workdir, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if _get(base + "/health") == 200:
                    break
            except OSError:
                time.sleep(0.1)
        auth = {"Authorization": f"Bearer {ADMIN}"}
        _get(f"{base}/health?access_token={GH}")
        _get(f"{base}/jobs?status=queued&limit=5&api_key={OPAQUE}", auth)
        _get(f"{base}/jobs?token={urllib.parse.quote(TENANT)}&cursor=abc", auth)
        _get(f"{base}/health?{urllib.parse.quote('access_token')}={urllib.parse.quote(GH, safe='')}")
        _get(f"{base}/jobs/{GH}", auth)                       # credential in the path
        _get(f"{base}/no/such/{TENANT}")                       # unmatched route, credential in path
        _get(f"{base}/jobs/{urllib.parse.quote(GH)}%3Fx%3D1", auth)  # encoded '?' inside the path
        _get(f"{base}/health?{OPAQUE}")                        # bare value with no '='
        _raw_request(port, f"/health?%zz%=&&={OPAQUE}&%E0%A4={GH}&;;{TENANT}")  # malformed query
    finally:
        proc.terminate()
        out, _ = proc.communicate(timeout=15)
    return [line for line in out.splitlines() if line.strip()]


def test_no_credential_reaches_any_log_line(served_logs):
    text = "\n".join(served_logs)
    for secret in (GH, OPAQUE, TENANT, urllib.parse.quote(GH, safe=""), urllib.parse.quote(TENANT)):
        assert secret not in text, f"{secret[:12]}... leaked"
    assert "access_token=" not in text and "api_key=" not in text


def test_every_log_line_is_json(served_logs):
    bad = []
    for line in served_logs:
        try:
            json.loads(line)
        except ValueError:
            bad.append(line[:100])
    assert served_logs and not bad, bad


def test_access_lines_keep_useful_diagnostics(served_logs):
    access = [json.loads(line) for line in served_logs if '"patchpr.access"' in line]
    assert len(access) >= 9, len(access)
    jobs = [a for a in access if a.get("route") == "/jobs" and a.get("status") == 200]
    assert jobs, access
    entry = jobs[0]
    assert entry["method"] == "GET" and entry["path"] == "/jobs" and isinstance(entry["duration_ms"], (int, float))
    # Declared API parameters are named; anything else is collapsed and values are never logged.
    assert set(entry["query_params"]) <= {"status", "limit", "cursor", "[other]"}
    assert "[other]" in entry["query_params"] and "status" in entry["query_params"]
    assert any(a.get("route") == "unmatched" and a.get("status") == 404 for a in access)


def test_server_startup_messages_are_structured(served_logs):
    assert any('"uvicorn' in line and "Uvicorn running" in line for line in served_logs), served_logs[:5]


# --- in-process: the middleware alone, whatever server runs the app -----------------------------

def test_access_record_has_no_query_even_without_service_logging_setup(tmp_path: Path, caplog):
    db = Database(db_path=tmp_path / "f2b.db")
    app = create_app(db=db, webhook_secret="w" * 20, api_key=ADMIN)
    try:
        with caplog.at_level(logging.INFO, logger="patchpr.access"), TestClient(app) as client:
            client.get(f"/health?access_token={OPAQUE}&%zz=1")
        records = [r for r in caplog.records if r.name == "patchpr.access"]
        # Only our server-side records: the test client's own httpx logger is client-side.
        assert records and not any(OPAQUE in r.getMessage() or OPAQUE in str(vars(r)) for r in records)
        rec = records[-1]
        assert rec.path == "/health" and rec.query_params == ["[other]", "[other]"]
        assert logging.getLogger("uvicorn.access").disabled is True
    finally:
        db.close()


def test_outbound_request_urls_are_not_logged_with_query_strings(capsys):
    """The worker fetches specs and calls GitHub/AI providers with httpx, which logs full URLs at
    INFO. Under service logging those lines must not carry query strings."""
    import httpx

    from patchpr.observability import configure_logging

    root = logging.getLogger()
    saved = (root.handlers[:], root.level, {n: logging.getLogger(n).level for n in ("httpx", "httpcore")})
    try:
        configure_logging()
        client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200)))
        client.get(f"https://specs.example/v2.yaml?token={OPAQUE}")
        logging.getLogger("patchpr.test").warning("fetch failed for https://specs.example/v2.yaml?sig=%s#frag", OPAQUE)
        err = capsys.readouterr().err
        assert OPAQUE not in err
        assert "https://specs.example/v2.yaml?[query removed]" in err  # still useful: host and path kept
    finally:
        root.handlers, root.level = saved[0], saved[1]
        for name, level in saved[2].items():
            logging.getLogger(name).setLevel(level)
