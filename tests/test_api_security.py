"""Focused security tests for Hardening Sprint H1 (Auth, Rate Limits, Body Caps, SSRF, Git Isolation)."""

import asyncio
import base64
import hashlib
import hmac
import json
from pathlib import Path
import socket
import stat
import subprocess
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
import pytest

from patchpr.api.app import create_app
from patchpr.integrations.github.branches import prepare_and_push_migration_branch
from patchpr.integrations.github.client import (
    MAX_SPEC_BYTES,
    GitHubClient,
    validate_external_https_url,
)
from patchpr.integrations.github.clone import clone_workspace
from patchpr.integrations.github.runner import run_github_pr_migration
from patchpr.models import GitHubRunStatus, PatchEdit
from patchpr.storage.database import Database

TEST_API_KEY = "h1_secret_api_key_abc123"
TEST_WEBHOOK_SECRET = "h1_webhook_secret_xyz789"


def _auth_headers(token: str = TEST_API_KEY) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _sign_webhook(raw_body: bytes, secret: str = TEST_WEBHOOK_SECRET) -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _mock_public_dns(monkeypatch: pytest.MonkeyPatch, ip: str = "93.184.216.34") -> None:
    monkeypatch.setattr(
        "patchpr.integrations.github.client.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))],
    )


def _create_bare_and_clone(tmp_path: Path) -> tuple[Path, Path, str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    bare_path = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare_path)], check=True, capture_output=True)

    seed_path = tmp_path / "seed"
    seed_path.mkdir()
    subprocess.run(["git", "init", str(seed_path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_path), "config", "user.name", "Seeder"], check=True)
    subprocess.run(["git", "-C", str(seed_path), "config", "user.email", "seed@example.com"], check=True)
    (seed_path / "client.py").write_text('URL = "/v1/users"\n', encoding="utf-8")
    (seed_path / "other.py").write_text("KEEP = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(seed_path), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_path), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "-C", str(seed_path), "remote", "add", "origin", str(bare_path)], check=True)
    subprocess.run(["git", "-C", str(seed_path), "push", "-u", "origin", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(bare_path), "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    head_sha = subprocess.run(
        ["git", "-C", str(seed_path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    ws_path = tmp_path / "ws"
    subprocess.run(["git", "clone", str(bare_path), str(ws_path)], check=True, capture_output=True)
    return bare_path, ws_path, head_sha


def test_jobs_auth_fail_closed_503_and_401(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """All /jobs routes fail closed with 503 when unconfigured, 401 when unauthenticated, while /health & webhook stay separate."""
    monkeypatch.delenv("PATCHPR_API_KEY", raising=False)
    db = Database(db_path=tmp_path / "auth.db")
    try:
        # 1. Fail-closed 503 when PATCHPR_API_KEY is unset
        app_unconfigured = create_app(db=db, webhook_secret=TEST_WEBHOOK_SECRET)
        with TestClient(app_unconfigured) as client:
            assert client.get("/health").status_code == 200
            assert client.get("/jobs", headers=_auth_headers()).status_code == 503
            assert client.get("/jobs/job-123", headers=_auth_headers()).status_code == 503
            r_post_503 = client.post(
                "/jobs",
                headers=_auth_headers(),
                json={
                    "repo_slug": "acme/repo",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                },
            )
            assert r_post_503.status_code == 503

        # 2. Fail-closed 401 for missing/wrong Bearer tokens when configured
        app_configured = create_app(
            db=db,
            webhook_secret=TEST_WEBHOOK_SECRET,
            api_key=TEST_API_KEY,
        )
        with TestClient(app_configured) as client:
            for method, url in (
                ("GET", "/jobs"),
                ("GET", "/jobs/non-existent"),
                ("POST", "/jobs"),
            ):
                payload = (
                    {
                        "repo_slug": "acme/repo",
                        "old_spec_source": "https://example.com/v1.yaml",
                        "new_spec_source": "https://example.com/v2.yaml",
                    }
                    if method == "POST"
                    else None
                )
                assert client.request(method, url, json=payload).status_code == 401
                assert client.request(method, url, json=payload, headers={"Authorization": "Basic abc"}).status_code == 401
                assert client.request(method, url, json=payload, headers={"Authorization": "Bearer "}).status_code == 401
                assert client.request(method, url, json=payload, headers=_auth_headers("wrong-key")).status_code == 401

            # Valid Bearer token works
            assert client.get("/jobs", headers=_auth_headers()).status_code == 200

            # /health stays public, /webhooks/github uses HMAC (no Bearer token needed)
            assert client.get("/health").status_code == 200
            ping_body = b'{"zen": "ok"}'
            wh_resp = client.post(
                "/webhooks/github",
                content=ping_body,
                headers={
                    "X-Hub-Signature-256": _sign_webhook(ping_body),
                    "X-GitHub-Delivery": "wh-auth-check-1",
                    "X-GitHub-Event": "ping",
                },
            )
            assert wh_resp.status_code == 200
    finally:
        db.close()


def test_jobs_strict_input_validation_and_repo_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Rejects bad repo_slug, local/non-HTTPS spec sources (422), and unauthorized repos (403)."""
    db = Database(db_path=tmp_path / "input.db")
    monkeypatch.setenv("PATCHPR_ALLOWED_REPOS", "acme/allowed-repo, org/second-repo")
    app = create_app(db=db, webhook_secret=TEST_WEBHOOK_SECRET, api_key=TEST_API_KEY)
    try:
        with TestClient(app) as client:
            bad_slugs = [
                "../evil",
                "acme/..",
                "http://github.com/acme/repo",
                "-flag/repo",
                "acme/-flag",
                "acme /repo",
                "acme/repo\n",
                "single-segment",
                "a/b/c",
            ]
            for slug in bad_slugs:
                resp = client.post(
                    "/jobs",
                    headers=_auth_headers(),
                    json={
                        "repo_slug": slug,
                        "old_spec_source": "https://example.com/v1.yaml",
                        "new_spec_source": "https://example.com/v2.yaml",
                    },
                )
                assert resp.status_code in (400, 422), f"Expected 400/422 for slug {slug!r}, got {resp.status_code}"

            bad_specs = [
                "/etc/passwd",
                "specs/v1.yaml",
                "file:///etc/passwd",
                "http://example.com/v1.yaml",
                "ftp://example.com/v1.yaml",
                "https://user:pass@example.com/v1.yaml",
                "https://127.0.0.1/v1.yaml",
                "https://169.254.169.254/latest/meta-data",
                "https://[::1]/v1.yaml",
                "https://localhost/v1.yaml",
            ]
            for bad_spec in bad_specs:
                resp = client.post(
                    "/jobs",
                    headers=_auth_headers(),
                    json={
                        "repo_slug": "acme/allowed-repo",
                        "old_spec_source": bad_spec,
                        "new_spec_source": "https://example.com/v2.yaml",
                    },
                )
                assert resp.status_code in (400, 422), f"Expected 400/422 for spec {bad_spec!r}, got {resp.status_code}"

            # Repo not in PATCHPR_ALLOWED_REPOS -> 403 Forbidden
            r_403 = client.post(
                "/jobs",
                headers=_auth_headers(),
                json={
                    "repo_slug": "acme/forbidden-repo",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                },
            )
            assert r_403.status_code == 403

            # Repo in allowlist with valid HTTPS URLs -> 202 Accepted
            r_202 = client.post(
                "/jobs",
                headers=_auth_headers(),
                json={
                    "repo_slug": "acme/allowed-repo",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                },
            )
            assert r_202.status_code == 202
    finally:
        db.close()


def test_request_body_size_limits_413_and_streaming_cutoff(tmp_path: Path):
    """Enforces 1 MB cap on /jobs and 5 MB cap on /webhooks/github before buffering full payloads."""
    db = Database(db_path=tmp_path / "limits.db")
    app = create_app(db=db, webhook_secret=TEST_WEBHOOK_SECRET, api_key=TEST_API_KEY)
    try:
        with TestClient(app) as client:
            # 1. /jobs > 1 MB rejected with 413
            oversized_job_body = json.dumps(
                {
                    "repo_slug": "acme/repo",
                    "old_spec_source": "https://example.com/v1.yaml",
                    "new_spec_source": "https://example.com/v2.yaml",
                    "delivery_id": "x" * (1024 * 1024 + 1024),
                }
            ).encode("utf-8")
            r_jobs_413 = client.post(
                "/jobs",
                headers={**_auth_headers(), "Content-Type": "application/json"},
                content=oversized_job_body,
            )
            assert r_jobs_413.status_code == 413

            # 2. /webhooks/github > 5 MB rejected with 413
            oversized_wh_body = (
                b'{"zen":"' + (b"a" * (5 * 1024 * 1024 + 1024)) + b'"}'
            )
            r_wh_413 = client.post(
                "/webhooks/github",
                headers={
                    "X-Hub-Signature-256": _sign_webhook(oversized_wh_body),
                    "X-GitHub-Delivery": "deliv-big",
                    "X-GitHub-Event": "ping",
                    "Content-Type": "application/json",
                },
                content=oversized_wh_body,
            )
            assert r_wh_413.status_code == 413

        # 3. Verify ASGI middleware aborts chunked stream without Content-Length before reading whole payload
        chunk_calls = 0

        async def run_chunked_probe() -> list[dict]:
            sent_messages: list[dict] = []
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/jobs",
                "raw_path": b"/jobs",
                "query_string": b"",
                "headers": [(b"transfer-encoding", b"chunked")],
                "client": ("127.0.0.1", 12345),
                "server": ("testserver", 80),
            }

            async def receive() -> dict:
                nonlocal chunk_calls
                chunk_calls += 1
                # Emit 256 KB chunks up to 20 MB if not aborted early
                return {
                    "type": "http.request",
                    "body": b"a" * (256 * 1024),
                    "more_body": chunk_calls < 80,
                }

            async def send(message: dict) -> None:
                sent_messages.append(message)

            await app(scope, receive, send)
            return sent_messages

        messages = asyncio.run(run_chunked_probe())
        assert messages[0]["status"] == 413
        assert chunk_calls == 5  # 5 * 256 KB = 1.25 MB > 1 MB cap; stopped well short of 80 chunks (20 MB)
    finally:
        db.close()


def test_rate_limiting_429_on_jobs_and_webhooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Sliding-window rate limiter enforces PATCHPR_RATE_LIMIT_PER_MIN with 429 on /jobs and /webhooks/github."""
    db = Database(db_path=tmp_path / "ratelimit.db")
    try:
        monkeypatch.setenv("PATCHPR_RATE_LIMIT_PER_MIN", "3")
        app = create_app(db=db, webhook_secret=TEST_WEBHOOK_SECRET, api_key=TEST_API_KEY)
        with TestClient(app) as client:
            for _ in range(3):
                assert client.get("/jobs", headers=_auth_headers()).status_code == 200
            r_429_jobs = client.get("/jobs", headers=_auth_headers())
            assert r_429_jobs.status_code == 429
            assert "Retry-After" in r_429_jobs.headers

        app_wh = create_app(
            db=db,
            webhook_secret=TEST_WEBHOOK_SECRET,
            api_key=TEST_API_KEY,
            rate_limit_per_min=2,
        )
        ping = b'{"zen": "rate limit"}'
        headers = {
            "X-Hub-Signature-256": _sign_webhook(ping),
            "X-GitHub-Delivery": "rl-1",
            "X-GitHub-Event": "ping",
        }
        with TestClient(app_wh) as client:
            assert client.post("/webhooks/github", content=ping, headers=headers).status_code == 200
            assert client.post("/webhooks/github", content=ping, headers=headers).status_code == 200
            r_429_wh = client.post("/webhooks/github", content=ping, headers=headers)
            assert r_429_wh.status_code == 429
    finally:
        db.close()


def test_ssrf_blocks_schemes_private_ips_redirects_and_local_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Blocks non-HTTPS schemes, private/loopback/link-local/CGNAT IPs, SSRF redirects, and local files when disallowed."""
    # 1. Scheme & userinfo blocks
    for bad_url in (
        "http://example.com/openapi.yaml",
        "file:///etc/passwd",
        "ftp://example.com/openapi.yaml",
        "https://user:pass@example.com/openapi.yaml",
    ):
        with pytest.raises(ValueError):
            validate_external_https_url(bad_url)

    # 2. Private, loopback, link-local, CGNAT, IPv6 loopback, and IPv4-mapped IPv6 DNS blocks
    for blocked_ip in (
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "::ffff:169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
    ):
        _mock_public_dns(monkeypatch, ip=blocked_ip)
        with pytest.raises(ValueError, match="Disallowed"):
            validate_external_https_url("https://ssrf.example.com/openapi.yaml")

    # 3. Host allowlist (PATCHPR_ALLOWED_SPEC_HOSTS)
    _mock_public_dns(monkeypatch, ip="93.184.216.34")
    monkeypatch.setenv("PATCHPR_ALLOWED_SPEC_HOSTS", "specs.trusted.com")
    with pytest.raises(ValueError, match="allowed hosts"):
        validate_external_https_url("https://untrusted.example.com/openapi.yaml")
    assert validate_external_https_url("https://specs.trusted.com/openapi.yaml") == (
        "https://specs.trusted.com/openapi.yaml",
        "specs.trusted.com",
        443,
        "93.184.216.34",
    )
    monkeypatch.delenv("PATCHPR_ALLOWED_SPEC_HOSTS", raising=False)

    # 4. 302 redirect from public URL -> http://169.254.169.254/ blocked BEFORE requesting metadata IP
    requested_urls: list[str] = []
    real_httpx_client = httpx.Client

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        assert request.headers["host"] == "public.example.com"
        assert request.extensions.get("sni_hostname") == "public.example.com"
        if str(request.url) == "https://93.184.216.34/spec.yaml":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                request=request,
            )
        if str(request.url) == "https://93.184.216.34/hop-loop":
            return httpx.Response(
                302,
                headers={"Location": "https://public.example.com/hop-loop"},
                request=request,
            )
        raise AssertionError(f"Unexpected request made to {request.url}")

    monkeypatch.setattr(
        "patchpr.integrations.github.client.httpx.Client",
        lambda *a, **kw: real_httpx_client(
            transport=httpx.MockTransport(redirect_handler),
            timeout=30.0,
            follow_redirects=False,
            trust_env=False,
        ),
    )

    gh = GitHubClient(token="ghs_test_token")
    try:
        with pytest.raises(ValueError, match="https://"):
            gh.fetch_spec("https://public.example.com/spec.yaml", allow_local_files=False)
        assert requested_urls == ["https://93.184.216.34/spec.yaml"]

        # Exceeding max 3 redirect hops aborts cleanly
        with pytest.raises(ValueError, match="redirect"):
            gh.fetch_spec("https://public.example.com/hop-loop", allow_local_files=False)

        # 5. Local file reads blocked when allow_local_files=False (both direct and via runner.py)
        local_secret = tmp_path / "secret.yaml"
        local_secret.write_text("openapi: 3.0.3\ninfo:\n  title: Secret\n  version: '1'\npaths: {}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Local spec files are not allowed"):
            gh.fetch_spec(str(local_secret), allow_local_files=False)

        # CLI-style allow_local_files=True still works
        assert "Secret" in gh.fetch_spec(str(local_secret), allow_local_files=True)
    finally:
        gh.close()

    runner_res = run_github_pr_migration(
        old_spec_source=str(local_secret),
        new_spec_source=str(local_secret),
        repo_slug="acme/repo",
        token="ghs_test_token",
        dry_run=True,
    )
    # Phase 3: infrastructure failures (auth, spec fetch, clone, sandbox preflight) are FAILED, not NEEDS_REVIEW.
    assert runner_res.status == GitHubRunStatus.FAILED
    assert runner_res.error_stage == "spec_fetch"
    assert "not allowed" in (runner_res.error_message or "")


def test_fetch_spec_aborts_over_15mb_response(monkeypatch: pytest.MonkeyPatch):
    """fetch_spec streams responses and aborts cleanly when body exceeds 15 MB."""
    _mock_public_dns(monkeypatch, ip="93.184.216.34")
    real_httpx_client = httpx.Client

    class OversizedStream(httpx.SyncByteStream):
        def __iter__(self):
            chunk = b"x" * (1024 * 1024)
            for _ in range(16):  # 16 MB > 15 MB cap
                yield chunk

    def large_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=OversizedStream(), request=request)

    monkeypatch.setattr(
        "patchpr.integrations.github.client.httpx.Client",
        lambda *a, **kw: real_httpx_client(
            transport=httpx.MockTransport(large_handler),
            timeout=30.0,
            follow_redirects=False,
        ),
    )

    gh = GitHubClient()
    try:
        with pytest.raises(ValueError, match=str(MAX_SPEC_BYTES)):
            gh.fetch_spec("https://public.example.com/huge.yaml", allow_local_files=False)
    finally:
        gh.close()


def test_dns_rebinding_prevented_by_ip_pinning(monkeypatch: pytest.MonkeyPatch):
    """fetch_spec resolves DNS once, pins the validated IPv4 in the request URL, and sets Host + sni_hostname."""
    dns_calls: list[tuple[str, int]] = []

    def rebinding_dns(host: str, port: int, *args, **kwargs):
        dns_calls.append((host, port))
        if len(dns_calls) == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    monkeypatch.setattr("patchpr.integrations.github.client.socket.getaddrinfo", rebinding_dns)

    seen_requests: list[httpx.Request] = []
    real_httpx_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(200, text="openapi: 3.0.3\ninfo:\n  title: Pinned\n  version: '1'\npaths: {}\n")

    def fake_client(*args, **kwargs):
        return real_httpx_client(
            transport=httpx.MockTransport(handler),
            timeout=kwargs.get("timeout", 30.0),
            follow_redirects=False,
            trust_env=bool(kwargs.get("trust_env", True)),
        )

    monkeypatch.setattr("patchpr.integrations.github.client.httpx.Client", fake_client)

    gh = GitHubClient()
    try:
        body = gh.fetch_spec("https://api.example.com/openapi.json?v=1", allow_local_files=False)
    finally:
        gh.close()

    assert "title: Pinned" in body
    # Call #2 would have returned 169.254.169.254, proving no second DNS resolution occurred.
    assert dns_calls == [("api.example.com", 443)]
    assert len(seen_requests) == 1
    req = seen_requests[0]
    assert req.url.host == "93.184.216.34"
    assert str(req.url) == "https://93.184.216.34/openapi.json?v=1"
    assert req.headers["host"] == "api.example.com"
    assert req.extensions.get("sni_hostname") == "api.example.com"

    # Manual redirect re-validates Location target and blocks rebound metadata IP before connecting
    dns_calls.clear()
    seen_requests.clear()

    def redirect_to_rebound_handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(
            302,
            headers={"Location": "https://rebound.example.net/v2.json"},
            request=request,
        )

    monkeypatch.setattr(
        "patchpr.integrations.github.client.httpx.Client",
        lambda *a, **kw: real_httpx_client(
            transport=httpx.MockTransport(redirect_to_rebound_handler),
            timeout=30.0,
            follow_redirects=False,
            trust_env=bool(kw.get("trust_env", True)),
        ),
    )
    gh2 = GitHubClient()
    try:
        with pytest.raises(ValueError, match="Disallowed non-public IP"):
            gh2.fetch_spec("https://api.example.com/v1.json", allow_local_files=False)
    finally:
        gh2.close()
    assert len(seen_requests) == 1
    assert dns_calls == [("api.example.com", 443), ("rebound.example.net", 443)]


def test_fetch_spec_blocks_non_443_ports_and_ignores_env_proxy(monkeypatch: pytest.MonkeyPatch):
    """Rejects non-443 ports unless explicitly allowlisted, and sets trust_env=False to ignore HTTPS_PROXY."""
    _mock_public_dns(monkeypatch, ip="93.184.216.34")
    monkeypatch.delenv("PATCHPR_ALLOWED_SPEC_PORTS", raising=False)

    gh = GitHubClient()
    try:
        for blocked_port_url in (
            "https://api.example.com:8443/openapi.json",
            "https://api.example.com:8080/openapi.json",
            "https://api.example.com:22/openapi.json",
            "https://api.example.com:0/openapi.json",
        ):
            with pytest.raises(ValueError, match="port"):
                gh.fetch_spec(blocked_port_url, allow_local_files=False)
    finally:
        gh.close()

    # Verify HTTPS_PROXY / HTTP_PROXY are ignored (trust_env=False) and explicit port allowlist works
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("PATCHPR_ALLOWED_SPEC_PORTS", "8443")

    created_clients: list[httpx.Client] = []
    seen_requests: list[httpx.Request] = []
    real_httpx_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(200, text="openapi: 3.0.3\ninfo:\n  title: Direct\n  version: '1'\npaths: {}\n")

    def spy_client(*args, **kwargs):
        assert kwargs.get("trust_env") is False, "Spec-fetching httpx.Client must set trust_env=False"
        client = real_httpx_client(
            transport=httpx.MockTransport(handler),
            timeout=kwargs.get("timeout", 30.0),
            follow_redirects=False,
            trust_env=bool(kwargs.get("trust_env", True)),
        )
        created_clients.append(client)
        return client

    gh_direct = GitHubClient()
    monkeypatch.setattr("patchpr.integrations.github.client.httpx.Client", spy_client)

    try:
        body = gh_direct.fetch_spec("https://api.example.com:8443/openapi.json", allow_local_files=False)
    finally:
        gh_direct.close()

    assert "title: Direct" in body
    assert len(created_clients) >= 1
    for c in created_clients:
        assert c.trust_env is False
        assert c._mounts == {}
    assert len(seen_requests) == 1
    assert str(seen_requests[0].url) == "https://93.184.216.34:8443/openapi.json"
    assert seen_requests[0].headers["host"] == "api.example.com:8443"
    assert seen_requests[0].extensions.get("sni_hostname") == "api.example.com"


def test_branches_rejects_unexpected_files_and_no_credentials_in_git_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """branches.py has no git add -A, rejects unexpected modified files, and git argv never contains tokens/base64."""
    branches_source = Path("patchpr/integrations/github/branches.py").read_text(encoding="utf-8")
    assert '"-A"' not in branches_source
    assert "'-A'" not in branches_source

    bare_path, ws_path, head_sha = _create_bare_and_clone(tmp_path)
    edit = PatchEdit(
        file_path="client.py",
        search_block='URL = "/v1/users"',
        replace_block='URL = "/v2/users"',
    )

    # 1. Unexpected file created/modified during edit application aborts before commit/push
    from patchpr.patcher import apply_edits_safely as real_apply

    def dirty_apply(work_dir: Path, edits: list[PatchEdit], strict: bool = False):
        res = real_apply(work_dir, edits, strict=strict)
        (Path(work_dir) / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
        return res

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.branches.apply_edits_safely", dirty_apply)
        with pytest.raises(ValueError, match="Unexpected files"):
            prepare_and_push_migration_branch(
                workspace_path=ws_path,
                base_commit_sha=head_sha,
                edits=[edit],
                repo_slug="acme/repo",
                token="ghs_super_secret_branch_token",
                branch_name_override="patchpr/should-abort",
            )

    # Confirm nothing was committed or pushed to bare origin
    assert (
        subprocess.run(
            ["git", "-C", str(ws_path), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        == head_sha
    )
    assert (
        subprocess.run(
            ["git", "-C", str(bare_path), "branch", "--list", "patchpr/*"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        == ""
    )

    # 2. Clean workspace & verified edit: stages ONLY approved files, uses GIT_ASKPASS, never exposes token in argv
    _, clean_ws, clean_sha = _create_bare_and_clone(tmp_path / "clean")
    secret_token = "ghs_askpass_test_secret_12345"
    secret_b64 = base64.b64encode(f"x-access-token:{secret_token}".encode("utf-8")).decode("ascii")

    seen_git_cmds: list[list[str]] = []
    seen_askpass_paths: list[str] = []
    real_run = subprocess.run

    def spy_run(cmd, env=None, **kwargs):
        seen_git_cmds.append(list(cmd))
        if env and "GIT_ASKPASS" in env:
            askpass_file = Path(env["GIT_ASKPASS"])
            assert askpass_file.is_file()
            assert stat.S_IMODE(askpass_file.stat().st_mode) == 0o700
            assert env.get("GIT_TERMINAL_PROMPT") == "0"
            assert env.get("PATCHPR_GIT_TOKEN") == secret_token
            seen_askpass_paths.append(str(askpass_file))
        return real_run(cmd, env=env, **kwargs)

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.branches.subprocess.run", spy_run)
        branch = prepare_and_push_migration_branch(
            workspace_path=clean_ws,
            base_commit_sha=clean_sha,
            edits=[edit],
            repo_slug="acme/repo",
            token=secret_token,
            branch_name_override="patchpr/clean-verified",
        )

    assert branch == "patchpr/clean-verified"
    assert len(seen_askpass_paths) >= 1
    assert len(set(seen_askpass_paths)) == 1
    assert all(not Path(p).exists() for p in seen_askpass_paths)  # Cleaned up immediately in finally

    for cmd in seen_git_cmds:
        joined = " ".join(cmd)
        assert secret_token not in joined
        assert secret_b64 not in joined
        assert "extraheader" not in joined

    # Also verify clone_workspace keeps argv token-free and cleans up askpass
    clone_cmds: list[list[str]] = []
    clone_askpass: list[str] = []

    def spy_clone_run(cmd, env=None, **kwargs):
        clone_cmds.append(list(cmd))
        if env and "GIT_ASKPASS" in env:
            askpass_script = Path(env["GIT_ASKPASS"])
            assert stat.S_IMODE(askpass_script.stat().st_mode) == 0o700
            u_out = real_run(
                [str(askpass_script), "Username for 'https://github.com': "],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            p_out = real_run(
                [str(askpass_script), "Password for 'https://x-access-token@github.com': "],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            assert u_out == "x-access-token"
            assert p_out == secret_token
            clone_askpass.append(env["GIT_ASKPASS"])
        return real_run(cmd, env=env, **kwargs)

    with monkeypatch.context() as m:
        m.setattr("patchpr.integrations.github.clone.subprocess.run", spy_clone_run)
        td, _, _ = clone_workspace(
            repo_slug="acme/repo",
            token=secret_token,
            clone_url_override=str(bare_path),
        )
        td.cleanup()

    assert len(clone_askpass) == 1
    assert not Path(clone_askpass[0]).exists()
    for cmd in clone_cmds:
        joined = " ".join(cmd)
        assert secret_token not in joined
        assert secret_b64 not in joined
        assert "extraheader" not in joined
