"""GitHub user sign-in (GitHub App user authorization): code exchange and user-scoped lookups.

Every call carries the user's own token, so GitHub itself decides what this user can see; nothing
here trusts an installation or repository id supplied by a browser. Tokens never appear in an
exception message, a log line or a return value other than `exchange_code`'s.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API_URL = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
OAUTH_CALLBACK_PATH = "/api/auth/github/callback"

_PER_PAGE = 100
_MAX_PAGES = 10  # 1000 installations or repositories per listing
_TIMEOUT_SECONDS = 15.0
_APP_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}$")


class GitHubOAuthError(Exception):
    """Base class: messages are fixed strings, never response bodies or tokens."""


class GitHubCodeRejectedError(GitHubOAuthError):
    """GitHub refused the authorization code (expired, reused, wrong redirect_uri or client)."""


class GitHubTokenExpiredError(GitHubOAuthError):
    """GitHub answered 401 for the user's token (expired or revoked)."""


class GitHubAccessDeniedError(GitHubOAuthError):
    """GitHub answered 403/404: this user cannot access the requested installation."""


class GitHubUnavailableError(GitHubOAuthError):
    """Network failure, timeout, rate limit or unexpected response from GitHub."""


def normalize_origin(value: str) -> str | None:
    """`scheme://host[:port]` in lower case for an http(s) origin, else None."""
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname.lower()
    return f"{parts.scheme}://{host}:{port}" if port else f"{parts.scheme}://{host}"


@dataclass(frozen=True)
class GitHubOAuthConfig:
    """Server-side OAuth settings; complete or absent (routes fail closed with 503)."""

    client_id: str
    client_secret: str = field(repr=False)
    app_slug: str
    allowed_redirect_origins: tuple[str, ...]

    @property
    def install_url(self) -> str:
        return f"https://github.com/apps/{self.app_slug}/installations/new"

    @classmethod
    def from_env(cls) -> Optional["GitHubOAuthConfig"]:
        client_id = os.environ.get("GITHUB_OAUTH_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GITHUB_OAUTH_CLIENT_SECRET", "").strip()
        app_slug = os.environ.get("GITHUB_APP_SLUG", "").strip()
        raw_origins = os.environ.get("PATCHPR_OAUTH_ALLOWED_REDIRECT_ORIGINS", "")
        origins = tuple(
            dict.fromkeys(o for o in (normalize_origin(x) for x in raw_origins.split(",") if x.strip()) if o)
        )
        if not client_id or not client_secret or not _APP_SLUG_RE.match(app_slug) or not origins:
            return None
        return cls(client_id, client_secret, app_slug, origins)

    def is_allowed_redirect_uri(self, redirect_uri: str) -> bool:
        """Exactly `<allowed origin>/api/auth/github/callback`: no query, fragment or userinfo."""
        try:
            parts = urlsplit(redirect_uri)
        except ValueError:
            return False
        if parts.query or parts.fragment or parts.username or parts.password:
            return False
        if parts.path != OAUTH_CALLBACK_PATH:
            return False
        origin = normalize_origin(f"{parts.scheme}://{parts.netloc}")
        if origin is None:
            return False
        # Compare the literal text too, so e.g. "HTTPS://Host" is not accepted as an alias.
        return origin in self.allowed_redirect_origins and redirect_uri == origin + OAUTH_CALLBACK_PATH


class GitHubOAuthClient:
    """Minimal GitHub client for sign-in. `transport` exists for tests (httpx.MockTransport)."""

    def __init__(self, config: GitHubOAuthConfig, *, transport: httpx.BaseTransport | None = None) -> None:
        self._config = config
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=_TIMEOUT_SECONDS, follow_redirects=False, transport=self._transport)

    def exchange_code(self, code: str, redirect_uri: str) -> str:
        """Exchanges an authorization code for the user's access token (server-side only)."""
        try:
            with self._client() as client:
                response = client.post(
                    GITHUB_TOKEN_URL,
                    headers={"Accept": "application/json", "User-Agent": "PatchPR"},
                    data={
                        "client_id": self._config.client_id,
                        "client_secret": self._config.client_secret,
                        "code": code,
                        "redirect_uri": redirect_uri,
                    },
                )
        except httpx.HTTPError as exc:
            raise GitHubUnavailableError("GitHub token exchange failed") from exc
        if response.status_code != 200:
            raise GitHubUnavailableError(f"GitHub token exchange returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise GitHubUnavailableError("GitHub token exchange returned non-JSON") from exc
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token.strip():
            # {"error": "bad_verification_code", ...}: the code is unusable; never echo the body.
            raise GitHubCodeRejectedError("GitHub rejected the authorization code")
        return token.strip()

    def _get(self, token: str, path: str, params: dict[str, Any] | None = None) -> Any:
        try:
            with self._client() as client:
                response = client.get(
                    f"{GITHUB_API_URL}{path}",
                    params=params,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": GITHUB_API_VERSION,
                        "User-Agent": "PatchPR",
                    },
                )
        except httpx.HTTPError as exc:
            raise GitHubUnavailableError("GitHub API request failed") from exc
        if response.status_code == 401:
            raise GitHubTokenExpiredError("GitHub token expired or revoked")
        if response.status_code in (403, 404):
            if response.headers.get("x-ratelimit-remaining") == "0":
                raise GitHubUnavailableError("GitHub API rate limit reached")
            raise GitHubAccessDeniedError("GitHub denied access")
        if response.status_code != 200:
            raise GitHubUnavailableError(f"GitHub API returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as exc:
            raise GitHubUnavailableError("GitHub API returned non-JSON") from exc

    def _paged(self, token: str, path: str, key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for page in range(1, _MAX_PAGES + 1):
            payload = self._get(token, path, {"per_page": _PER_PAGE, "page": page})
            batch = payload.get(key) if isinstance(payload, dict) else None
            if not isinstance(batch, list):
                raise GitHubUnavailableError("GitHub API returned an unexpected shape")
            items.extend(item for item in batch if isinstance(item, dict))
            if len(batch) < _PER_PAGE:
                break
        return items

    def get_user(self, token: str) -> dict[str, str | None]:
        """The verified identity behind the token: {id, login, avatar_url}."""
        payload = self._get(token, "/user")
        if not isinstance(payload, dict) or payload.get("id") is None or not payload.get("login"):
            raise GitHubUnavailableError("GitHub user response is missing id or login")
        avatar = payload.get("avatar_url")
        return {
            "id": str(payload["id"]),
            "login": str(payload["login"]),
            "avatar_url": avatar if isinstance(avatar, str) and avatar.startswith("https://") else None,
        }

    def list_installations(self, token: str) -> list[dict[str, str]]:
        """Installations of this GitHub App that the user can access, as GitHub reports them."""
        result = []
        for item in self._paged(token, "/user/installations", "installations"):
            account = item.get("account") if isinstance(item.get("account"), dict) else {}
            if item.get("id") is None:
                continue
            result.append(
                {
                    "id": str(item["id"]),
                    "account_login": str(account.get("login") or ""),
                    "account_type": str(account.get("type") or ""),
                }
            )
        return result

    def list_installation_repositories(self, token: str, installation_id: str) -> list[dict[str, Any]]:
        """Repositories of one installation that this user can access."""
        if not str(installation_id).isdigit():
            raise GitHubAccessDeniedError("invalid installation id")
        repos = self._paged(token, f"/user/installations/{installation_id}/repositories", "repositories")
        return [
            {
                "full_name": str(repo["full_name"]),
                "default_branch": str(repo.get("default_branch") or "main"),
                "private": bool(repo.get("private")),
            }
            for repo in repos
            if isinstance(repo.get("full_name"), str)
        ]
