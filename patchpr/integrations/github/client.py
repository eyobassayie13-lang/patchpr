"""GitHub REST API client and App authentication helpers."""

import base64
from collections.abc import Iterable
import os
from pathlib import Path
import re
import time
from typing import Any, Optional
from urllib.parse import ParseResult, unquote, urlparse

from dotenv import find_dotenv, load_dotenv
import httpx
import jwt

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

    return redacted


def github_basic_auth_b64(token: str) -> str:
    """Encodes a GitHub installation/access token for Smart HTTP Basic auth."""
    return base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")


def secrets_for_redaction(token: Optional[str]) -> list[Optional[str]]:
    """Returns both raw and base64-encoded forms of token for redact_secret()."""
    if not token:
        return []
    return [token, github_basic_auth_b64(token)]


def resolve_github_token(
    auth_client: Optional[httpx.Client] = None,
    allow_missing: bool = False,
) -> tuple[Optional[str], str]:
    """Loads .env and resolves a GitHub token from GITHUB_TOKEN or GitHub App credentials.

    Returns:
        (token, auth_source) where auth_source is 'github_token', 'github_app', or 'none'.
    """
    cwd_dotenv = find_dotenv(usecwd=True)
    if cwd_dotenv:
        load_dotenv(cwd_dotenv)
    else:
        load_dotenv()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        return token, "github_token"

    app_id = os.environ.get("GITHUB_APP_ID", "").strip()
    installation_id = os.environ.get("GITHUB_APP_INSTALLATION_ID", "").strip()
    private_key = os.environ.get("GITHUB_APP_PRIVATE_KEY", "").strip()
    key_path = os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH", "").strip()

    if not any((app_id, installation_id, private_key, key_path)):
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
    if not installation_id:
        missing.append("GITHUB_APP_INSTALLATION_ID")
    if not private_key:
        missing.append("GITHUB_APP_PRIVATE_KEY or GITHUB_APP_PRIVATE_KEY_PATH")
    if missing:
        raise RuntimeError(f"Missing GitHub App credentials: {', '.join(missing)}")

    auth = GitHubAppAuth(app_id=app_id, private_key_pem=private_key)
    minted = auth.get_installation_access_token(installation_id, client=auth_client)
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

    def fetch_spec(self, source: str) -> str:
        """Fetches OpenAPI spec from HTTP(S) URL, reads from local file, or returns raw content."""
        stripped = source.strip()
        if stripped.lower().startswith(("http://", "https://")):
            parsed = urlparse(stripped)
            host = (parsed.hostname or "").lower()
            api_host = (urlparse(self.api_base).hostname or "").lower()
            try:
                raw_match = self._parse_raw_github_url(parsed) if self.token else None
                if raw_match is not None:
                    owner, repo, ref, file_path = raw_match
                    api_url = f"{self.api_base}/repos/{owner}/{repo}/contents/{file_path}"
                    headers = {"Accept": "application/vnd.github.raw+json"}
                    if "Authorization" not in self._client.headers:
                        headers["Authorization"] = f"Bearer {self.token}"
                    resp = self._client.get(api_url, params={"ref": ref}, headers=headers)
                elif (
                    host
                    and host in {api_host, "api.github.com"}
                    and not parsed.username
                    and not parsed.password
                ):
                    headers = {}
                    if parsed.path.startswith("/repos/") and "/contents/" in parsed.path:
                        headers["Accept"] = "application/vnd.github.raw+json"
                    if self.token and "Authorization" not in self._client.headers:
                        headers["Authorization"] = f"Bearer {self.token}"
                    resp = self._client.get(stripped, headers=headers or None)
                else:
                    # Plain IPv4 request without GitHub Authorization header to prevent token leaks.
                    with httpx.Client(
                        transport=httpx.HTTPTransport(local_address="0.0.0.0"),
                        timeout=30.0,
                    ) as plain_client:
                        resp = plain_client.get(stripped)
                resp.raise_for_status()
                return resp.text
            except Exception as exc:
                err_msg = redact_secret(str(exc), secrets_for_redaction(self.token))
                raise RuntimeError(f"Failed to fetch spec from {source}: {err_msg}") from exc

        # If already raw YAML or JSON string
        if "\n" in source or source.strip().startswith(("{", "---", "openapi:", "swagger:")):
            return source

        path = Path(source).resolve()
        if not path.is_file():
            trimmed = source.strip()
            if trimmed.startswith("{") and trimmed.endswith("}"):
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
    ) -> dict[str, Any]:
        """Creates a pull request on GitHub."""
        url = f"{self.api_base}/repos/{repo_slug}/pulls"
        payload = {
            "title": title,
            "head": head,
            "base": base,
            "body": body,
        }

        try:
            resp = self._client.post(url, json=payload)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            err_msg = redact_secret(str(exc), secrets_for_redaction(self.token))
            raise RuntimeError(f"Failed to create pull request for {repo_slug}: {err_msg}") from exc
