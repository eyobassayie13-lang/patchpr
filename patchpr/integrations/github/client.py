"""GitHub REST API client and App authentication helpers."""

import base64
from collections.abc import Iterable
import ipaddress
import os
from pathlib import Path
import re
import socket
import time
from typing import Any, Optional
from urllib.parse import ParseResult, unquote, urljoin, urlparse

import httpx

from patchpr.models import is_disallowed_ip, validate_https_url_syntax


def _import_jwt():
    """Lazily imports PyJWT/cryptography or raises an actionable install message."""
    try:
        import cryptography  # noqa: F401
        import jwt
    except ImportError as exc:
        raise ImportError(
            "PyJWT and cryptography are required for GitHub App authentication. "
            "Install with: pip install 'patchpr[github]'"
        ) from exc
    return jwt

MAX_SPEC_BYTES = 15 * 1024 * 1024
MAX_SPEC_REDIRECTS = 3
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

SECRET_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9_]{20,}"),
    re.compile(r"ghs_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"Bearer\s+([A-Za-z0-9._\-]{20,})"),
    re.compile(r"AUTHORIZATION:\s*basic\s+([A-Za-z0-9+/=]{10,})", re.IGNORECASE),
]


def redact_secret(text: str, secrets: Optional[Iterable[Optional[str]]] = None) -> str:
    """Replaces any occurrence of secrets in text with [REDACTED]."""
    if not text:
        return ""
    redacted = text
    if secrets:
        for secret in secrets:
            if not secret or len(secret) < 3:
                continue
            redacted = redacted.replace(secret, "[REDACTED]")
            try:
                b64_basic = base64.b64encode(f"x-access-token:{secret}".encode("utf-8")).decode("utf-8")
                if b64_basic in redacted:
                    redacted = redacted.replace(b64_basic, "[REDACTED]")
                b64_raw = base64.b64encode(secret.encode("utf-8")).decode("utf-8")
                if b64_raw in redacted:
                    redacted = redacted.replace(b64_raw, "[REDACTED]")
            except Exception:
                pass

    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)

    # Content-based detection (DB_PASS=..., connection strings, sk_live_, AKIA...) so error
    # messages, job records and logs get the same protection as AI prompts.
    from patchpr.redaction import redact_for_llm  # lazy: keeps this module import-light

    return redact_for_llm(redacted)


def github_basic_auth_b64(token: str) -> str:
    """Encodes a GitHub installation/access token for Smart HTTP Basic auth."""
    return base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")


def secrets_for_redaction(token: Optional[str]) -> list[Optional[str]]:
    """Returns both raw and base64-encoded forms of token for redact_secret()."""
    if not token:
        return []
    return [token, github_basic_auth_b64(token)]


def _resolve_allowed_spec_ports(
    allowed_ports: Optional[Iterable[int]] = None,
) -> set[int]:
    """Resolves permitted HTTPS ports for spec fetches (port 443 only by default)."""
    if allowed_ports is not None:
        ports = {int(port) for port in allowed_ports}
    else:
        raw_env = os.environ.get("PATCHPR_ALLOWED_SPEC_PORTS", "").strip()
        if not raw_env:
            return {443}
        ports = {443}
        for part in raw_env.split(","):
            token = part.strip()
            if not token:
                continue
            try:
                port_val = int(token)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid port '{token}' in PATCHPR_ALLOWED_SPEC_PORTS"
                ) from exc
            ports.add(port_val)

    for port in ports:
        if not (1 <= port <= 65535):
            raise ValueError(f"Out-of-range spec port '{port}'")
    return ports


def validate_external_https_url(
    url: str,
    allowed_hosts: Optional[set[str]] = None,
    allowed_ports: Optional[Iterable[int]] = None,
) -> tuple[str, str, int, str]:
    """Validates an external HTTPS URL and returns (url, host, port, validated_ipv4)."""
    normalized_url, host, port = validate_https_url_syntax(url)

    effective_ports = _resolve_allowed_spec_ports(allowed_ports)
    if port not in effective_ports:
        raise ValueError(
            f"Spec port {port} is not on the allowed ports list"
        )

    effective_allowed: Optional[set[str]]
    if allowed_hosts is not None:
        effective_allowed = {h.strip().lower().rstrip(".") for h in allowed_hosts if h and h.strip()}
    else:
        raw_env = os.environ.get("PATCHPR_ALLOWED_SPEC_HOSTS", "").strip()
        effective_allowed = (
            {h.strip().lower().rstrip(".") for h in raw_env.split(",") if h.strip()}
            if raw_env
            else None
        )

    if effective_allowed is not None and host not in effective_allowed:
        raise ValueError(f"Spec host '{host}' is not on the allowed hosts list")

    try:
        addr_infos = socket.getaddrinfo(host, port)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}'") from exc

    if not addr_infos:
        raise ValueError(f"Hostname '{host}' did not resolve to any IP address")

    ipv4_candidates: list[str] = []
    for info in addr_infos:
        raw_ip = info[4][0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if is_disallowed_ip(ip_obj):
            raise ValueError(f"Disallowed non-public IP '{raw_ip}' resolved for host '{host}'")
        if isinstance(ip_obj, ipaddress.IPv4Address):
            ip_str = str(ip_obj)
            if ip_str not in ipv4_candidates:
                ipv4_candidates.append(ip_str)

    if not ipv4_candidates:
        raise ValueError(f"Hostname '{host}' did not resolve to any public IPv4 address")

    return normalized_url, host, port, ipv4_candidates[0]


def resolve_github_token(
    auth_client: Optional[httpx.Client] = None,
    allow_missing: bool = False,
    installation_id: Optional[str] = None,
    strict_installation: bool = False,
) -> tuple[Optional[str], str]:
    """Resolves a GitHub token from GITHUB_TOKEN or GitHub App credentials.

    Reads the process environment only; entry points load any .env file beforehand.

    When installation_id is provided, or strict_installation is True, the token is
    always an installation access token for exactly that installation: GITHUB_TOKEN
    and GITHUB_APP_INSTALLATION_ID are never used as substitutes.

    Returns:
        (token, auth_source) where auth_source is 'github_token', 'github_app', or 'none'.
    """
    explicit_installation = (
        str(installation_id).strip()
        if installation_id is not None and str(installation_id).strip()
        else ""
    )
    strict = strict_installation or bool(explicit_installation)
    if strict and not explicit_installation:
        raise RuntimeError(
            "A GitHub App installation_id is required; platform credentials are not used."
        )

    app_id = os.environ.get("GITHUB_APP_ID", "").strip()
    env_installation_id = os.environ.get("GITHUB_APP_INSTALLATION_ID", "").strip()
    private_key = os.environ.get("GITHUB_APP_PRIVATE_KEY", "").strip()
    key_path = os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH", "").strip()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and not strict:
        return token, "github_token"

    effective_installation = explicit_installation if strict else env_installation_id

    if not any((app_id, effective_installation, private_key, key_path)) and not strict:
        if allow_missing:
            return None, "none"
        raise RuntimeError(
            "Missing GitHub App credentials: set GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID, "
            "and GITHUB_APP_PRIVATE_KEY or GITHUB_APP_PRIVATE_KEY_PATH (or set GITHUB_TOKEN)."
        )

    if not private_key and key_path:
        expanded_path = Path(key_path).expanduser()
        if not expanded_path.is_file():
            raise FileNotFoundError(
                f"GITHUB_APP_PRIVATE_KEY_PATH file not found: {expanded_path}"
            )
        private_key = expanded_path.read_text(encoding="utf-8")

    if "\\n" in private_key and "\n" not in private_key:
        private_key = private_key.replace("\\n", "\n")

    missing = []
    if not app_id:
        missing.append("GITHUB_APP_ID")
    if not effective_installation:
        missing.append("GITHUB_APP_INSTALLATION_ID")
    if not private_key:
        missing.append("GITHUB_APP_PRIVATE_KEY or GITHUB_APP_PRIVATE_KEY_PATH")
    if missing:
        raise RuntimeError(f"Missing GitHub App credentials: {', '.join(missing)}")

    auth = GitHubAppAuth(app_id=app_id, private_key_pem=private_key)
    minted = auth.get_installation_access_token(effective_installation, client=auth_client)
    return minted, "github_app"


class GitHubAppAuth:
    """Handles GitHub App RS256 JWT generation and installation token exchange."""

    def __init__(
        self,
        app_id: str | int,
        private_key_pem: str | bytes,
        api_base: str = "https://api.github.com",
    ):
        self.app_id = str(app_id)
        self.private_key_pem = (
            private_key_pem.encode("utf-8")
            if isinstance(private_key_pem, str)
            else private_key_pem
        )
        self.api_base = api_base.rstrip("/")

    def create_jwt(self, expiration_seconds: int = 600) -> str:
        """Generates an RS256 JWT for GitHub App authentication."""
        jwt = _import_jwt()
        now = int(time.time())
        payload = {
            "iat": now - 60,
            "exp": now + expiration_seconds,
            "iss": self.app_id,
        }
        return jwt.encode(payload, self.private_key_pem, algorithm="RS256")

    def get_installation_access_token(
        self,
        installation_id: str | int,
        client: Optional[httpx.Client] = None,
    ) -> str:
        """Exchanges App JWT for a short-lived installation access token."""
        token_jwt = self.create_jwt()
        url = f"{self.api_base}/app/installations/{installation_id}/access_tokens"
        headers = {
            "Authorization": f"Bearer {token_jwt}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        should_close = False
        if client is None:
            client = httpx.Client(
                transport=httpx.HTTPTransport(local_address="0.0.0.0"),
                timeout=30.0,
                follow_redirects=False,
            )
            should_close = True

        try:
            resp = client.post(url, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            token = data.get("token")
            if not token:
                raise ValueError("GitHub installation token response missing 'token' field")
            return str(token)
        except Exception as exc:
            redacted_msg = redact_secret(str(exc), [token_jwt])
            raise RuntimeError(f"Failed to obtain installation access token: {redacted_msg}") from exc
        finally:
            if should_close:
                client.close()


class GitHubClient:
    """HTTP client for GitHub REST API enforcing IPv4 transport and timeouts."""

    def __init__(
        self,
        token: Optional[str] = None,
        api_base: str = "https://api.github.com",
        client: Optional[httpx.Client] = None,
    ):
        self.token = token
        self.api_base = api_base.rstrip("/")
        self._owned_client = client is None
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        self._client = client or httpx.Client(
            transport=httpx.HTTPTransport(local_address="0.0.0.0"),
            timeout=30.0,
            headers=headers,
            follow_redirects=False,
        )

    def close(self) -> None:
        if self._owned_client:
            self._client.close()

    def __enter__(self) -> "GitHubClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    @staticmethod
    def _parse_raw_github_url(parsed: ParseResult) -> Optional[tuple[str, str, str, str]]:
        """Extracts (owner, repo, ref, path) from raw.githubusercontent.com URLs."""
        if (
            parsed.scheme.lower() != "https"
            or (parsed.hostname or "").lower() != "raw.githubusercontent.com"
            or parsed.username
            or parsed.password
        ):
            return None
        parts = parsed.path.lstrip("/").split("/", 3)
        if (
            len(parts) != 4
            or not all(parts)
            or parts[0] in (".", "..")
            or parts[1] in (".", "..")
        ):
            return None
        return parts[0], parts[1], unquote(parts[2]), parts[3]

    @staticmethod
    def _read_bounded_response(resp: httpx.Response) -> str:
        """Streams response body enforcing the hard 15 MB size cap."""
        raw_content_len = resp.headers.get("content-length")
        if raw_content_len is not None:
            try:
                content_len = int(raw_content_len.strip())
            except ValueError:
                content_len = -1
            if content_len > MAX_SPEC_BYTES:
                raise ValueError(
                    f"Spec response exceeds maximum allowed size of {MAX_SPEC_BYTES} bytes"
                )

        chunks: list[bytes] = []
        total_bytes = 0
        for chunk in resp.iter_bytes():
            total_bytes += len(chunk)
            if total_bytes > MAX_SPEC_BYTES:
                raise ValueError(
                    f"Spec response exceeds maximum allowed size of {MAX_SPEC_BYTES} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")

    @staticmethod
    def _new_direct_spec_client(
        headers: Optional[dict[str, str]] = None,
    ) -> httpx.Client:
        # Direct validated IPv4 egress only; trust_env=False prevents HTTP_PROXY/HTTPS_PROXY bypass.
        kwargs: dict[str, Any] = {
            "transport": httpx.HTTPTransport(local_address="0.0.0.0"),
            "timeout": 30.0,
            "follow_redirects": False,
            "trust_env": False,
        }
        if headers is not None:
            kwargs["headers"] = headers
        return httpx.Client(**kwargs)

    @staticmethod
    def _stream_pinned_request(
        client: httpx.Client,
        validated_url: str,
        host: str,
        port: int,
        pinned_ip: str,
        *,
        headers: Optional[dict[str, str]] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        """Streams GET to the pinned IPv4 address while preserving Host header and TLS SNI."""
        parsed = urlparse(validated_url)
        path = parsed.path or "/"
        path_and_query = f"{path}?{parsed.query}" if parsed.query else path
        pinned_url = f"https://{pinned_ip}:{port}{path_and_query}"
        req_headers = dict(headers or {})
        req_headers["Host"] = host if port == 443 else f"{host}:{port}"
        # httpcore>=1.0 expects str for extensions["sni_hostname"] (ssl.wrap_socket server_hostname).
        extensions = {"sni_hostname": host}
        stream_kwargs: dict[str, Any] = {
            "headers": req_headers,
            "extensions": extensions,
            "follow_redirects": False,
        }
        if params is not None:
            stream_kwargs["params"] = params
        return client.stream("GET", pinned_url, **stream_kwargs)

    def _fetch_spec_url(
        self,
        url: str,
        *,
        conditional: dict[str, str] | None = None,
        validators: dict[str, str | None] | None = None,
    ) -> str | None:
        """Fetches an external HTTPS spec URL with IP pinning, strict port check, and direct egress.

        conditional: If-None-Match / If-Modified-Since headers sent on every hop; a 304 answer then
        returns None. validators: filled with the ETag / Last-Modified of the 200 response.
        """
        current_url = url
        conditional = conditional or {}
        api_host = (urlparse(self.api_base).hostname or "").lower()

        for hop in range(MAX_SPEC_REDIRECTS + 1):
            validated_url, host, port, pinned_ip = validate_external_https_url(current_url)
            parsed = urlparse(validated_url)
            raw_match = self._parse_raw_github_url(parsed) if self.token else None
            plain_client: Optional[httpx.Client] = None

            if raw_match is not None:
                owner, repo, ref, file_path = raw_match
                api_url = f"{self.api_base}/repos/{owner}/{repo}/contents/{file_path}"
                headers = {"Accept": "application/vnd.github.raw+json", **conditional}
                if "Authorization" not in self._client.headers:
                    headers["Authorization"] = f"Bearer {self.token}"
                if self._owned_client:
                    api_validated, api_h, api_port, api_ip = validate_external_https_url(api_url)
                    plain_client = self._new_direct_spec_client(dict(self._client.headers))
                    stream_cm = self._stream_pinned_request(
                        plain_client,
                        api_validated,
                        api_h,
                        api_port,
                        api_ip,
                        headers=headers,
                        params={"ref": ref},
                    )
                else:
                    stream_cm = self._client.stream(
                        "GET",
                        api_url,
                        params={"ref": ref},
                        headers=headers,
                        follow_redirects=False,
                    )
            elif (
                host
                and host in {api_host, "api.github.com"}
                and not parsed.username
                and not parsed.password
            ):
                headers = dict(conditional)
                if parsed.path.startswith("/repos/") and "/contents/" in parsed.path:
                    headers["Accept"] = "application/vnd.github.raw+json"
                if self.token and "Authorization" not in self._client.headers:
                    headers["Authorization"] = f"Bearer {self.token}"
                if self._owned_client:
                    plain_client = self._new_direct_spec_client(dict(self._client.headers))
                    stream_cm = self._stream_pinned_request(
                        plain_client,
                        validated_url,
                        host,
                        port,
                        pinned_ip,
                        headers=headers,
                    )
                else:
                    stream_cm = self._client.stream(
                        "GET",
                        validated_url,
                        headers=headers or None,
                        follow_redirects=False,
                    )
            else:
                # Plain IPv4 request without GitHub Authorization header to prevent token leaks.
                plain_client = self._new_direct_spec_client()
                stream_cm = self._stream_pinned_request(
                    plain_client,
                    validated_url,
                    host,
                    port,
                    pinned_ip,
                    headers=conditional,
                )

            try:
                with stream_cm as resp:
                    # Before the redirect check: httpx counts 304 as a redirect status.
                    if resp.status_code == 304 and conditional:
                        return None
                    if resp.is_redirect:
                        if hop >= MAX_SPEC_REDIRECTS:
                            raise ValueError(
                                f"Exceeded maximum redirect hops ({MAX_SPEC_REDIRECTS}) while fetching spec"
                            )
                        location = resp.headers.get("location")
                        if not location or not location.strip():
                            raise ValueError("Redirect response missing Location header")
                        current_url = urljoin(validated_url, location.strip())
                        continue

                    resp.raise_for_status()
                    text = self._read_bounded_response(resp)
                    if validators is not None:
                        validators["etag"] = resp.headers.get("etag")
                        validators["last_modified"] = resp.headers.get("last-modified")
                    return text
            finally:
                if plain_client is not None:
                    plain_client.close()

        raise ValueError(f"Exceeded maximum redirect hops ({MAX_SPEC_REDIRECTS}) while fetching spec")

    def _fetch_spec_url_redacted(self, url: str, **kwargs: Any) -> str | None:
        """_fetch_spec_url with credentials redacted from every error message."""
        try:
            return self._fetch_spec_url(url, **kwargs)
        except ValueError as exc:
            err_msg = redact_secret(str(exc), secrets_for_redaction(self.token))
            raise ValueError(err_msg) from exc
        except Exception as exc:
            safe_source = redact_secret(url, secrets_for_redaction(self.token))
            err_msg = redact_secret(str(exc), secrets_for_redaction(self.token))
            raise RuntimeError(f"Failed to fetch spec from {safe_source}: {err_msg}") from exc

    def fetch_spec_conditional(
        self, url: str, *, etag: str | None = None, last_modified: str | None = None
    ) -> tuple[str | None, str | None, str | None]:
        """Conditional GET of an HTTPS spec URL (same SSRF protection as fetch_spec).

        Returns (text, etag, last_modified); text is None when the server answers 304 Not Modified.
        """
        conditional = {
            name: value for name, value in (("If-None-Match", etag), ("If-Modified-Since", last_modified)) if value
        }
        validators: dict[str, str | None] = {}
        text = self._fetch_spec_url_redacted(url, conditional=conditional, validators=validators)
        return text, validators.get("etag"), validators.get("last_modified")

    def fetch_spec(self, source: str, *, allow_local_files: bool = True) -> str:
        """Fetches OpenAPI spec from HTTPS URL, optionally reads local file, or returns raw content."""
        stripped = source.strip()
        is_url_like = "\n" not in stripped and (
            bool(_URL_SCHEME_RE.match(stripped))
            or stripped.lower().startswith(("http:", "https:", "file:", "ftp:", "data:", "gopher:", "//"))
        )
        if is_url_like:
            # Without conditional headers a 304 is an HTTP error, so the result is never None.
            return self._fetch_spec_url_redacted(stripped) or ""

        # If already raw YAML or JSON string
        if "\n" in source or stripped.startswith(("{", "---", "openapi:", "swagger:")):
            return source

        if not allow_local_files:
            raise ValueError(f"Local spec files are not allowed: {source}")

        path = Path(source).resolve()
        if not path.is_file():
            if stripped.startswith("{") and stripped.endswith("}"):
                return source
            raise FileNotFoundError(f"OpenAPI spec file not found: {path}")
        return path.read_text(encoding="utf-8")

    def list_pull_requests(
        self,
        repo_slug: str,
        head: Optional[str] = None,
        base: Optional[str] = None,
        state: str = "open",
    ) -> list[dict[str, Any]]:
        """Lists pull requests for repository filtered by head and base."""
        url = f"{self.api_base}/repos/{repo_slug}/pulls"
        params: dict[str, str] = {"state": state}
        if head:
            params["head"] = head
        if base:
            params["base"] = base

        try:
            resp = self._client.get(url, params=params)
            resp.raise_for_status()
            data = resp.json()
            return data if isinstance(data, list) else []
        except Exception as exc:
            err_msg = redact_secret(str(exc), secrets_for_redaction(self.token))
            raise RuntimeError(f"Failed to list pull requests for {repo_slug}: {err_msg}") from exc

    def create_pull_request(
        self,
        repo_slug: str,
        title: str,
        head: str,
        base: str,
        body: str,
        draft: bool = False,
    ) -> dict[str, Any]:
        """Creates a pull request on GitHub (a draft PR when `draft`)."""
        url = f"{self.api_base}/repos/{repo_slug}/pulls"
        payload: dict[str, Any] = {
            "title": title,
            "head": head,
            "base": base,
            "body": body,
        }
        if draft:
            payload["draft"] = True

        try:
            resp = self._client.post(url, json=payload)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            err_msg = redact_secret(str(exc), secrets_for_redaction(self.token))
            raise RuntimeError(f"Failed to create pull request for {repo_slug}: {err_msg}") from exc

    def list_installation_repositories(self, max_pages: int = 50) -> set[str]:
        """Returns lower-cased full names of repositories this installation token can access.

        Fails closed: raises RuntimeError on any API error or if the listing exceeds max_pages.
        """
        url = f"{self.api_base}/installation/repositories"
        names: set[str] = set()
        try:
            for page in range(1, max_pages + 1):
                resp = self._client.get(url, params={"per_page": "100", "page": str(page)})
                resp.raise_for_status()
                data = resp.json()
                repos = data.get("repositories") if isinstance(data, dict) else None
                if not isinstance(repos, list):
                    raise ValueError("Unexpected installation repositories response")
                for repo in repos:
                    full_name = repo.get("full_name") if isinstance(repo, dict) else None
                    if isinstance(full_name, str) and full_name:
                        names.add(full_name.lower())
                if len(repos) < 100:
                    return names
        except Exception as exc:
            err_msg = redact_secret(str(exc), secrets_for_redaction(self.token))
            raise RuntimeError(f"Failed to list installation repositories: {err_msg}") from exc
        raise RuntimeError(
            f"Installation repository listing exceeded {max_pages} pages; refusing to guess."
        )


def installation_repository_access(installation_id: str, full_names: Iterable[str]) -> bool:
    """True only if every repo in full_names is accessible to exactly this GitHub App installation.

    Mints a strict installation token (never GITHUB_TOKEN or the platform installation).
    Raises RuntimeError when GitHub cannot be reached or credentials are missing.
    """
    token, _ = resolve_github_token(installation_id=installation_id, strict_installation=True)
    with GitHubClient(token=token) as client:
        accessible = client.list_installation_repositories()
    return all(name.strip().lower() in accessible for name in full_names)
