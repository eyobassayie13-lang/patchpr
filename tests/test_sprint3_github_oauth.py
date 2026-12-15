"""Self-serve GitHub sign-in: migration 0014, `ppr_ses_` session auth, the OAuth exchange with
installation ownership checks, installation linking, repo pickers, logout and redaction.
GitHub is faked (route tests) or served by httpx.MockTransport (client tests). All tokens are fake."""

import base64
import hashlib
import json
import os
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.integrations.github.client import redact_secret
from patchpr.integrations.github.oauth import (
    GitHubAccessDeniedError,
    GitHubCodeRejectedError,
    GitHubOAuthClient,
    GitHubOAuthConfig,
    GitHubTokenExpiredError,
)
from patchpr.redaction import redact_for_llm
from patchpr.sandbox.executor import _redact_secrets as executor_redact
from patchpr.security.vault import KeyVault
from patchpr.storage import migrations
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository, _to_ts, _utc_now, sanitize_text

ADMIN_KEY = "admin_sprint3_test_key_0001"  # fake
CALLBACK = "https://patchpr.example.test/api/auth/github/callback"
OAUTH_ENV = {
    "GITHUB_OAUTH_CLIENT_ID": "Iv1.fakeclientid0001",
    "GITHUB_OAUTH_CLIENT_SECRET": "fake_client_secret_" + "s" * 21,
    "GITHUB_APP_SLUG": "patchpr-test-app",
    "PATCHPR_OAUTH_ALLOWED_REDIRECT_ORIGINS": "https://patchpr.example.test, http://localhost:3000",
}
INSTALL_URL = "https://github.com/apps/patchpr-test-app/installations/new"


def _token(tag: str) -> str:
    return "ghu_" + tag + "F" * (36 - len(tag))  # fake GitHub user token shape


ALICE = {"id": "1001", "login": "alice", "avatar_url": "https://avatars.githubusercontent.com/u/1001"}
BOB = {"id": "2002", "login": "bob", "avatar_url": None}
INST_ALICE = {"id": "501", "account_login": "alice", "account_type": "User"}
INST_ORG = {"id": "502", "account_login": "acme-org", "account_type": "Organization"}
INST_BOB = {"id": "503", "account_login": "bob", "account_type": "User"}


class FakeGitHub:
    """Stands in for GitHubOAuthClient: codes map to (token, user); tokens map to installations."""

    def __init__(self) -> None:
        self.codes: dict[str, tuple[str, dict[str, Any]]] = {}
        self.installations: dict[str, list[dict[str, str]]] = {}
        self.repositories: dict[str, list[dict[str, Any]]] = {}
        self.expired: set[str] = set()
        self.denied: set[str] = set()
        self.calls: list[tuple[str, str]] = []

    def grant(self, code: str, user: dict[str, Any], installations: list[dict[str, str]], tag: str = "") -> str:
        token = _token(tag or user["login"])
        self.codes[code] = (token, user)
        self.installations[token] = installations
        return token

    def exchange_code(self, code: str, redirect_uri: str) -> str:
        self.calls.append(("exchange", code))
        if code not in self.codes:
            raise GitHubCodeRejectedError("GitHub rejected the authorization code")
        return self.codes[code][0]

    def get_user(self, token: str) -> dict[str, Any]:
        self.calls.append(("user", token))
        return next(user for t, user in self.codes.values() if t == token)

    def list_installations(self, token: str) -> list[dict[str, str]]:
        self.calls.append(("installations", token))
        if token in self.expired:
            raise GitHubTokenExpiredError("GitHub token expired or revoked")
        return list(self.installations.get(token, []))

    def list_installation_repositories(self, token: str, installation_id: str) -> list[dict[str, Any]]:
        self.calls.append(("repositories", installation_id))
        if token in self.expired:
            raise GitHubTokenExpiredError("GitHub token expired or revoked")
        if installation_id in self.denied:
            raise GitHubAccessDeniedError("GitHub denied access")
        return list(self.repositories.get(installation_id, []))


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def env(monkeypatch):
    monkeypatch.setenv("PATCHPR_MASTER_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    for name, value in OAUTH_ENV.items():
        monkeypatch.setenv(name, value)


@pytest.fixture()
def app(tmp_path: Path, env):
    db = Database(db_path=tmp_path / "oauth.db")
    github = FakeGitHub()
    with TestClient(create_app(db=db, api_key=ADMIN_KEY, github_oauth_client=github)) as client:
        yield client, db, github
    db.close()


def _exchange(client: TestClient, code: str, **extra):
    return client.post("/auth/github/exchange", json={"code": code, "redirect_uri": CALLBACK, **extra})


def _rows(db: Database, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with db.transaction() as tx:
        return [dict(r) for r in tx.fetchall(sql, params)]


def _admin_tenant(client: TestClient, installation_id: str, slug: str = "manual") -> dict[str, Any]:
    resp = client.post(
        "/tenants", headers=_auth(ADMIN_KEY), json={"name": "Manual", "slug": slug, "github_installation_id": installation_id}
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


# --- migration 0014 -----------------------------------------------------------------------------


def test_migration_0014_adds_columns_and_sessions_table(tmp_path: Path, monkeypatch, env):
    db = Database(db_path=tmp_path / "m0014.db")
    try:
        full = migrations.MIGRATIONS
        index = next(i for i, m in enumerate(full) if m.version.startswith("0014"))
        monkeypatch.setattr(migrations, "MIGRATIONS", full[:index])
        migrations.run_migrations(db)
        repo = JobRepository(db)
        legacy = repo.create_tenant("Legacy", slug="legacy", github_installation_id="77", api_key_hash="h" * 64)

        monkeypatch.setattr(migrations, "MIGRATIONS", full)
        # 0014 and every later migration apply, in order (0015 added api_sources in Phase 2A).
        assert migrations.run_migrations(db) == [m.version for m in full[index:]]
        assert full[index].version == "0014_github_oauth_sessions"
        with db.transaction() as tx:
            full[index].apply(tx, db.backend)  # idempotent re-run
        assert migrations.check_database_readiness(db)["ready"] is True

        columns = {r["name"] for r in _rows(db, "PRAGMA table_info(tenants)")}
        assert {"github_user_id", "github_login"} <= columns
        session_columns = {r["name"] for r in _rows(db, "PRAGMA table_info(user_sessions)")}
        assert session_columns == {
            "id", "token_hash", "github_user_id", "github_login", "tenant_id", "encrypted_github_token",
            "token_nonce", "wrapped_dek", "kek_version", "expires_at", "created_at",
        }
        # Existing tenants keep their data, with no GitHub owner (so sign-in can never attach them).
        kept = repo.get_tenant(legacy["id"])
        assert kept["api_key_hash"] == "h" * 64 and kept["github_user_id"] is None

        # token_hash is unique; deleting a tenant removes its sessions.
        vault = KeyVault()
        repo.create_user_session(github_user_id="1", github_login="a", github_token=_token("x"), vault=vault, tenant_id=legacy["id"])
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as tx:
            row = tx.fetchone("SELECT * FROM user_sessions")
            tx.execute(
                "INSERT INTO user_sessions SELECT 'other', token_hash, github_user_id, github_login, tenant_id,"
                " encrypted_github_token, token_nonce, wrapped_dek, kek_version, expires_at, created_at"
                " FROM user_sessions WHERE id = ?",
                (row["id"],),
            )
        with db.transaction() as tx:
            tx.execute("DELETE FROM tenants WHERE id = ?", (legacy["id"],))
        assert _rows(db, "SELECT id FROM user_sessions") == []
    finally:
        db.close()


# --- configuration and redirect_uri allowlist ---------------------------------------------------


def test_oauth_routes_fail_closed_when_not_configured(tmp_path: Path, monkeypatch, env):
    monkeypatch.delenv("GITHUB_OAUTH_CLIENT_SECRET")
    db = Database(db_path=tmp_path / "unconfigured.db")
    github = FakeGitHub()
    github.grant("code-1", ALICE, [INST_ALICE])
    try:
        with TestClient(create_app(db=db, api_key=ADMIN_KEY, github_oauth_client=github)) as client:
            resp = _exchange(client, "code-1")
            assert resp.status_code == 503 and resp.json() == {"detail": "github_oauth_not_configured"}
            assert github.calls == []
    finally:
        db.close()


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://evil.example/api/auth/github/callback",
        "https://patchpr.example.test/api/auth/github/callback/",
        "https://patchpr.example.test/api/auth/github/other",
        "https://patchpr.example.test/api/auth/github/callback?next=https://evil.example",
        "https://patchpr.example.test/api/auth/github/callback#frag",
        "https://user:pw@patchpr.example.test/api/auth/github/callback",
        "http://patchpr.example.test/api/auth/github/callback",  # scheme is part of the origin
        "HTTPS://PATCHPR.EXAMPLE.TEST/api/auth/github/callback",
        "https://patchpr.example.test.evil.example/api/auth/github/callback",
        "https://patchpr.example.test:8443/api/auth/github/callback",
        "javascript:alert(1)",
        "",
    ],
)
def test_exchange_rejects_redirect_uri_outside_allowlist(app, redirect_uri):
    client, db, github = app
    github.grant("code-1", ALICE, [INST_ALICE])
    resp = client.post("/auth/github/exchange", json={"code": "code-1", "redirect_uri": redirect_uri})
    assert resp.status_code == 400
    assert resp.json() == {"detail": "invalid_redirect_uri"}
    assert github.calls == []  # rejected before the code is spent
    assert _rows(db, "SELECT id FROM user_sessions") == []


def test_redirect_allowlist_accepts_each_configured_origin(env):
    config = GitHubOAuthConfig.from_env()
    assert config is not None
    assert config.allowed_redirect_origins == ("https://patchpr.example.test", "http://localhost:3000")
    assert config.is_allowed_redirect_uri(CALLBACK)
    assert config.is_allowed_redirect_uri("http://localhost:3000/api/auth/github/callback")
    assert "fake_client_secret" not in repr(config)
    assert config.install_url == INSTALL_URL


# --- exchange: provisioning, reconnect, onboarding, anti-hijacking ------------------------------


def test_new_user_with_one_installation_gets_a_provisioned_tenant(app):
    client, db, github = app
    gh_token = github.grant("code-1", ALICE, [INST_ALICE])
    resp = _exchange(client, "code-1")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    session_token = body["session_token"]
    assert session_token.startswith("ppr_ses_") and len(session_token) == len("ppr_ses_") + 64
    assert body["github_user"] == ALICE
    assert body["installations"] == [INST_ALICE]
    assert body["install_url"] == INSTALL_URL
    tenant = body["tenant"]
    assert tenant["github_installation_id"] == "501" and tenant["name"] == "alice"
    assert (tenant["daily_job_limit"], tenant["max_tokens_per_job"]) == (5, 20000)
    assert set(tenant) == {"id", "name", "slug", "github_installation_id", "daily_job_limit", "max_tokens_per_job", "created_at"}
    # Never returned: the GitHub token, a tenant API key, hashes.
    assert gh_token not in resp.text and "api_key" not in resp.text and "token_hash" not in resp.text

    [stored] = _rows(db, "SELECT * FROM tenants")
    assert (stored["github_user_id"], stored["github_login"], stored["api_key_hash"]) == ("1001", "alice", None)
    [session] = _rows(db, "SELECT * FROM user_sessions")
    assert session["token_hash"] == hashlib.sha256(session_token.encode()).hexdigest()
    assert session["tenant_id"] == tenant["id"]
    raw = b"".join(bytes(v) if isinstance(v, (bytes, memoryview)) else str(v).encode() for v in session.values())
    assert gh_token.encode() not in raw and session_token.encode() not in raw  # encrypted / hashed at rest
    assert JobRepository(db).open_user_session_github_token(session, KeyVault()) == gh_token

    me = client.get("/tenants/me", headers=_auth(session_token))
    assert me.status_code == 200 and me.json()["id"] == tenant["id"]


def test_returning_user_reconnects_to_their_existing_tenant(app):
    client, db, github = app
    github.grant("code-1", ALICE, [INST_ALICE], tag="a1")
    first = _exchange(client, "code-1").json()
    # Later sign-in: two installations now, no installation_id passed -> reuse their own tenant.
    github.grant("code-2", ALICE, [INST_ALICE, INST_ORG], tag="a2")
    second = _exchange(client, "code-2").json()
    assert second["tenant"]["id"] == first["tenant"]["id"]
    assert len(_rows(db, "SELECT id FROM tenants")) == 1
    assert second["session_token"] != first["session_token"]
    # Explicitly choosing the same installation again also reuses it.
    github.grant("code-3", ALICE, [INST_ALICE, INST_ORG], tag="a3")
    third = _exchange(client, "code-3", installation_id="501").json()
    assert third["tenant"]["id"] == first["tenant"]["id"]


def test_returning_user_is_not_reconnected_once_github_stops_listing_the_installation(app):
    client, _db, github = app
    github.grant("code-1", ALICE, [INST_ALICE], tag="a1")
    assert _exchange(client, "code-1").json()["tenant"] is not None
    github.grant("code-2", ALICE, [], tag="a2")  # app uninstalled / access removed
    assert _exchange(client, "code-2").json()["tenant"] is None


def test_zero_installations_gives_an_onboarding_session(app):
    client, db, github = app
    github.grant("code-1", ALICE, [])
    body = _exchange(client, "code-1").json()
    assert body["tenant"] is None and body["installations"] == [] and body["install_url"] == INSTALL_URL
    assert _rows(db, "SELECT id FROM tenants") == []
    token = body["session_token"]
    for method, path in [
        ("GET", "/tenants/me"),
        ("GET", "/jobs"),
        ("GET", "/tenants/x/keys"),
        ("GET", "/tenants/x/repositories"),
        ("POST", "/jobs"),
    ]:
        resp = client.request(method, path, headers=_auth(token), json={} if method == "POST" else None)
        assert resp.status_code == 409, (path, resp.text)
        assert resp.json() == {"detail": "installation_required"}
    installs = client.get("/auth/github/installations", headers=_auth(token))
    assert installs.status_code == 200 and installs.json() == {"installations": [], "install_url": INSTALL_URL}


def test_several_installations_without_a_choice_stay_unlinked(app):
    client, db, github = app
    github.grant("code-1", ALICE, [INST_ALICE, INST_ORG])
    body = _exchange(client, "code-1").json()
    assert body["tenant"] is None and [i["id"] for i in body["installations"]] == ["501", "502"]
    assert _rows(db, "SELECT id FROM tenants") == []


def test_exchange_refuses_an_installation_github_does_not_list_for_the_user(app):
    client, db, github = app
    github.grant("code-1", ALICE, [INST_ALICE])
    resp = _exchange(client, "code-1", installation_id="503")  # Bob's installation
    assert resp.status_code == 403 and resp.json() == {"detail": "installation_not_accessible"}
    assert _rows(db, "SELECT id FROM tenants") == [] and _rows(db, "SELECT id FROM user_sessions") == []
    bad = _exchange(client, "code-1", installation_id="503 OR 1=1")
    assert bad.status_code == 400 and bad.json() == {"detail": "invalid_installation_id"}


def test_exchange_refuses_an_installation_already_owned_by_another_user(app):
    client, db, github = app
    github.grant("code-b", BOB, [INST_ORG])
    bob_tenant = _exchange(client, "code-b").json()["tenant"]
    github.grant("code-a", ALICE, [INST_ORG])  # Alice is also a member of acme-org
    resp = _exchange(client, "code-a", installation_id="502")
    assert resp.status_code == 409 and resp.json() == {"detail": "installation_already_linked"}
    # Implicit single installation: Alice gets an unlinked session, never Bob's tenant.
    github.grant("code-a2", ALICE, [INST_ORG], tag="a2")
    body = _exchange(client, "code-a2").json()
    assert body["tenant"] is None
    assert client.get("/tenants/me", headers=_auth(body["session_token"])).status_code == 409
    [owner] = _rows(db, "SELECT github_user_id FROM tenants WHERE id = ?", (bob_tenant["id"],))
    assert owner["github_user_id"] == "2002"


def test_admin_created_tenants_are_never_attached_by_sign_in(app):
    client, db, github = app
    manual = _admin_tenant(client, "501")
    github.grant("code-1", ALICE, [INST_ALICE])
    explicit = _exchange(client, "code-1", installation_id="501")
    assert explicit.status_code == 409 and explicit.json() == {"detail": "installation_already_linked"}
    github.grant("code-2", ALICE, [INST_ALICE], tag="a2")
    implicit = _exchange(client, "code-2").json()
    assert implicit["tenant"] is None
    linked = client.post(
        "/auth/github/link-installation", headers=_auth(implicit["session_token"]), json={"installation_id": "501"}
    )
    assert linked.status_code == 409
    [row] = _rows(db, "SELECT github_user_id FROM tenants WHERE id = ?", (manual["id"],))
    assert row["github_user_id"] is None
    # The invite key keeps working exactly as before.
    assert client.get("/tenants/me", headers=_auth(manual["api_key"])).json()["id"] == manual["id"]


def test_exchange_rejected_code_and_malformed_input_never_echo_values(app):
    client, db, _github = app
    resp = _exchange(client, "unknown-code")
    assert resp.status_code == 400 and resp.json() == {"detail": "github_code_invalid"}
    weird = "x" * 300
    resp = _exchange(client, weird)
    assert resp.status_code == 400 and weird not in resp.text
    assert _rows(db, "SELECT id FROM user_sessions") == []


def test_exchange_is_rate_limited_per_client(app):
    client, _db, github = app
    client.app.state.oauth_rate_limit_per_min = 2
    github.grant("code-1", ALICE, [])
    assert _exchange(client, "code-1").status_code == 200
    assert _exchange(client, "code-1").status_code == 200
    limited = _exchange(client, "code-1")
    assert limited.status_code == 429 and "Retry-After" in limited.headers


def test_exchange_without_master_key_fails_closed(app, monkeypatch):
    client, db, github = app
    monkeypatch.delenv("PATCHPR_MASTER_KEY")
    github.grant("code-1", ALICE, [])
    resp = _exchange(client, "code-1")
    assert resp.status_code == 503 and resp.json() == {"detail": "session_storage_unavailable"}
    assert _rows(db, "SELECT id FROM user_sessions") == []


# --- session auth on tenant routes --------------------------------------------------------------


def _signed_in(client: TestClient, github: FakeGitHub, user=ALICE, installation=INST_ALICE, code="code-1") -> tuple[str, dict]:
    github.grant(code, user, [installation], tag=code)
    body = _exchange(client, code).json()
    return body["session_token"], body["tenant"]


def test_session_token_has_the_tenant_scope_on_existing_routes(app):
    client, _db, github = app
    token, tenant = _signed_in(client, github)
    tid = tenant["id"]
    assert client.get("/tenants/me", headers=_auth(token)).json()["id"] == tid
    assert client.get(f"/tenants/{tid}/repositories", headers=_auth(token)).status_code == 200
    assert client.get(f"/tenants/{tid}/keys", headers=_auth(token)).json() == []
    assert client.get("/jobs", headers=_auth(token)).status_code == 200
    added = client.post(
        f"/tenants/{tid}/repositories", headers=_auth(token), json={"full_name": "alice/api", "target_repo": "alice/client"}
    )
    assert added.status_code == 202, added.text  # accepted; the worker verifies access

    other = _admin_tenant(client, "999", slug="other")
    assert client.get(f"/tenants/{other['id']}/keys", headers=_auth(token)).status_code == 403
    assert client.get(f"/tenants/{other['id']}/repositories", headers=_auth(token)).status_code == 403
    # Not an admin: cannot create tenants.
    assert client.post("/tenants", headers=_auth(token), json={"name": "x"}).status_code == 403


def test_expired_unknown_and_revoked_sessions_are_rejected(app):
    client, db, github = app
    token, _tenant = _signed_in(client, github)
    assert client.get("/tenants/me", headers=_auth("ppr_ses_" + "0" * 64)).status_code == 401
    assert client.get("/tenants/me", headers=_auth("ppr_ses_")).status_code == 401
    with db.transaction() as tx:
        tx.execute("UPDATE user_sessions SET expires_at = ?", (_to_ts(_utc_now() - timedelta(seconds=1)),))
    for path in ("/tenants/me", "/auth/github/installations"):
        resp = client.get(path, headers=_auth(token))
        assert resp.status_code == 401 and token not in resp.text


def test_sessions_expire_after_24_hours(app):
    client, db, github = app
    _signed_in(client, github)
    [row] = _rows(db, "SELECT created_at, expires_at FROM user_sessions")
    from patchpr.storage.repositories import _from_ts

    assert _from_ts(row["expires_at"]) - _from_ts(row["created_at"]) == timedelta(hours=24)


def test_tenant_and_admin_keys_are_refused_on_session_only_routes(app):
    client, _db, _github = app
    manual = _admin_tenant(client, "501")
    for token in (manual["api_key"], ADMIN_KEY, None):
        headers = _auth(token) if token else {}
        for method, path in [
            ("GET", "/auth/github/installations"),
            ("GET", "/auth/github/repositories"),
            ("POST", "/auth/logout"),
        ]:
            resp = client.request(method, path, headers=headers)
            assert resp.status_code == 401, (path, resp.text)


# --- link-installation, installations, repositories, logout -------------------------------------


def test_link_installation_attaches_the_session_after_github_confirms_access(app):
    client, _db, github = app
    gh_token = github.grant("code-1", ALICE, [INST_ALICE, INST_ORG])
    session = _exchange(client, "code-1").json()["session_token"]
    assert client.get("/tenants/me", headers=_auth(session)).status_code == 409

    denied = client.post("/auth/github/link-installation", headers=_auth(session), json={"installation_id": "503"})
    assert denied.status_code == 403 and denied.json() == {"detail": "installation_not_accessible"}
    bad = client.post("/auth/github/link-installation", headers=_auth(session), json={"installation_id": "../1"})
    assert bad.status_code == 400

    linked = client.post("/auth/github/link-installation", headers=_auth(session), json={"installation_id": "502"})
    assert linked.status_code == 200, linked.text
    tenant = linked.json()["tenant"]
    assert tenant["name"] == "acme-org" and tenant["github_installation_id"] == "502"
    assert gh_token not in linked.text
    assert client.get("/tenants/me", headers=_auth(session)).json()["id"] == tenant["id"]
    # The live installation list was consulted with the session's own (decrypted) GitHub token.
    assert ("installations", gh_token) in github.calls


def test_link_installation_refuses_another_users_installation(app):
    client, _db, github = app
    github.grant("code-b", BOB, [INST_ORG])
    assert _exchange(client, "code-b").json()["tenant"] is not None
    github.grant("code-a", ALICE, [INST_ALICE, INST_ORG])
    session = _exchange(client, "code-a").json()["session_token"]
    resp = client.post("/auth/github/link-installation", headers=_auth(session), json={"installation_id": "502"})
    assert resp.status_code == 409 and resp.json() == {"detail": "installation_already_linked"}


def test_link_installation_maps_expired_github_token(app):
    client, _db, github = app
    gh_token = github.grant("code-1", ALICE, [INST_ALICE, INST_ORG])
    session = _exchange(client, "code-1").json()["session_token"]
    github.expired.add(gh_token)
    resp = client.post("/auth/github/link-installation", headers=_auth(session), json={"installation_id": "501"})
    assert resp.status_code == 401 and resp.json() == {"detail": "github_token_expired"}
    installs = client.get("/auth/github/installations", headers=_auth(session))
    assert installs.status_code == 401 and installs.json() == {"detail": "github_token_expired"}


def test_repositories_listing(app):
    client, _db, github = app
    token, tenant = _signed_in(client, github)
    github.repositories["501"] = [
        {"full_name": "alice/zeta-client", "default_branch": "develop", "private": True},
        {"full_name": "alice/Api", "default_branch": "main", "private": False},
    ]
    resp = client.get("/auth/github/repositories", headers=_auth(token))
    assert resp.status_code == 200
    assert resp.json() == {
        "repositories": [
            {"full_name": "alice/Api", "default_branch": "main", "private": False},
            {"full_name": "alice/zeta-client", "default_branch": "develop", "private": True},
        ]
    }
    assert ("repositories", tenant["github_installation_id"]) in github.calls

    github.denied.add("501")
    denied = client.get("/auth/github/repositories", headers=_auth(token))
    assert denied.status_code == 403 and denied.json() == {"detail": "installation_not_accessible"}
    github.expired.update(t for t, _u in github.codes.values())
    expired = client.get("/auth/github/repositories", headers=_auth(token))
    assert expired.status_code == 401 and expired.json() == {"detail": "github_token_expired"}
    # Tenant routes keep working with the session even after the GitHub token expired.
    assert client.get("/tenants/me", headers=_auth(token)).status_code == 200


def test_repositories_require_a_linked_installation(app):
    client, _db, github = app
    github.grant("code-1", ALICE, [])
    session = _exchange(client, "code-1").json()["session_token"]
    resp = client.get("/auth/github/repositories", headers=_auth(session))
    assert resp.status_code == 409 and resp.json() == {"detail": "installation_required"}


def test_logout_revokes_the_session_row(app):
    client, db, github = app
    token, _tenant = _signed_in(client, github)
    assert client.post("/auth/logout", headers=_auth(token)).json() == {"logged_out": True}
    assert _rows(db, "SELECT id FROM user_sessions") == []
    assert client.get("/tenants/me", headers=_auth(token)).status_code == 401
    assert client.post("/auth/logout", headers=_auth(token)).status_code == 401


def test_logout_only_revokes_the_calling_session(app):
    client, db, github = app
    first, _ = _signed_in(client, github, code="code-1")
    second = _exchange(client, "code-1").json()["session_token"]
    client.post("/auth/logout", headers=_auth(first))
    assert client.get("/tenants/me", headers=_auth(second)).status_code == 200
    assert len(_rows(db, "SELECT id FROM user_sessions")) == 1


# --- GitHubOAuthClient against a mocked GitHub ------------------------------------------------


def _client_with(handler) -> GitHubOAuthClient:
    config = GitHubOAuthConfig("Iv1.cid", "fake_secret_value_000000000", "patchpr-test-app", ("https://x.test",))
    return GitHubOAuthClient(config, transport=httpx.MockTransport(handler))


def test_client_exchange_posts_server_side_credentials_and_hides_error_bodies():
    seen: list[httpx.Request] = []
    token = _token("cx")

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        form = dict(x.split("=", 1) for x in request.content.decode().split("&"))
        if form["code"] == "good":
            return httpx.Response(200, json={"access_token": token, "token_type": "bearer", "refresh_token": "ghr_" + "R" * 40})
        return httpx.Response(200, json={"error": "bad_verification_code", "error_description": "secret detail"})

    client = _client_with(handler)
    assert client.exchange_code("good", "https://x.test/api/auth/github/callback") == token
    request = seen[0]
    assert str(request.url) == "https://github.com/login/oauth/access_token"
    assert request.headers["accept"] == "application/json"
    form = request.content.decode()
    assert "client_id=Iv1.cid" in form and "client_secret=fake_secret_value_000000000" in form
    assert "redirect_uri=https%3A%2F%2Fx.test%2Fapi%2Fauth%2Fgithub%2Fcallback" in form
    with pytest.raises(GitHubCodeRejectedError) as info:
        client.exchange_code("bad", "https://x.test/api/auth/github/callback")
    assert "secret detail" not in str(info.value)


def test_client_user_installations_and_repositories():
    token = _token("cy")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {token}"
        assert request.headers["x-github-api-version"] == "2022-11-28"
        path, page = request.url.path, int(request.url.params.get("page", "1"))
        if path == "/user":
            return httpx.Response(200, json={"id": 42, "login": "octo", "avatar_url": "https://avatars.example/42"})
        if path == "/user/installations":
            assert request.url.params["per_page"] == "100"
            count = 100 if page == 1 else 1
            return httpx.Response(200, json={"installations": [
                {"id": page * 1000 + i, "account": {"login": f"acct{i}", "type": "Organization"}} for i in range(count)
            ]})
        if path == "/user/installations/7/repositories":
            return httpx.Response(200, json={"repositories": [{"full_name": "o/r", "default_branch": "trunk", "private": True}]})
        if path == "/user/installations/8/repositories":
            return httpx.Response(404, json={"message": "Not Found"})
        if path == "/user/installations/9/repositories":
            return httpx.Response(401, json={"message": f"Bad credentials {token}"})
        return httpx.Response(500)

    client = _client_with(handler)
    assert client.get_user(token) == {"id": "42", "login": "octo", "avatar_url": "https://avatars.example/42"}
    installations = client.list_installations(token)
    assert len(installations) == 101  # followed to the second page
    assert installations[0] == {"id": "1000", "account_login": "acct0", "account_type": "Organization"}
    assert client.list_installation_repositories(token, "7") == [{"full_name": "o/r", "default_branch": "trunk", "private": True}]
    with pytest.raises(GitHubAccessDeniedError):
        client.list_installation_repositories(token, "8")
    with pytest.raises(GitHubTokenExpiredError) as info:
        client.list_installation_repositories(token, "9")
    assert token not in str(info.value)
    with pytest.raises(GitHubAccessDeniedError):
        client.list_installation_repositories(token, "../../user")


# --- redaction ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "secret",
    [
        "ppr_ses_" + "ab12" * 16,
        "ghu_" + "U" * 36,
        "gho_" + "O" * 36,
        "ghr_" + "R" * 76,
        "ppr_tnt_" + "cd34" * 8,
    ],
)
def test_session_and_github_user_tokens_are_redacted(secret):
    text = f"request failed: Authorization={secret} (retry)"
    for redacted in (redact_secret(text), sanitize_text(text), redact_for_llm(text), executor_redact(text)):
        assert secret not in redacted
        assert "[REDACTED]" in redacted
    assert secret not in json.dumps({"error": sanitize_text(text)})
