"""GET /tenants/me (tenant self-lookup for the UI backend) and F-5 (API docs off by default).

F-5 (docs/staging-readiness.md): /docs, /redoc and /openapi.json were served without
authentication on every deployment, including the public one. They are now disabled unless
PATCHPR_ENABLE_DOCS is explicitly 1/true/yes.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import _declared_query_params, create_app
from patchpr.storage.database import Database

ADMIN_KEY = "admin_tenant_me_test_key_" + "0" * 8
DOC_PATHS = ("/docs", "/redoc", "/openapi.json")
SAFE_FIELDS = {"id", "name", "slug", "github_installation_id", "daily_job_limit", "max_tokens_per_job", "created_at"}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PATCHPR_ENABLE_DOCS", raising=False)
    db = Database(db_path=tmp_path / "me.db")
    with TestClient(create_app(db=db, api_key=ADMIN_KEY)) as c:
        yield c
    db.close()


def _create_tenant(client: TestClient, name: str = "Acme", installation: str = "7001") -> dict:
    resp = client.post(
        "/tenants", headers=_auth(ADMIN_KEY),
        json={"name": name, "slug": name.lower(), "github_installation_id": installation,
              "daily_job_limit": 7, "max_tokens_per_job": 12345},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


# --- GET /tenants/me ----------------------------------------------------------------------------

def test_tenant_key_returns_its_own_metadata(client: TestClient):
    created = _create_tenant(client)
    _create_tenant(client, name="Other", installation="7002")
    resp = client.get("/tenants/me", headers=_auth(created["api_key"]))
    assert resp.status_code == 200
    body = resp.json()
    assert body == {k: created[k] for k in SAFE_FIELDS}
    assert body["id"] == created["id"] and body["github_installation_id"] == "7001"
    assert body["daily_job_limit"] == 7 and body["max_tokens_per_job"] == 12345


def test_no_secret_fields_are_returned(client: TestClient):
    created = _create_tenant(client)
    resp = client.get("/tenants/me", headers=_auth(created["api_key"]))
    assert set(resp.json()) == SAFE_FIELDS
    assert "api_key" not in resp.json() and "api_key_hash" not in resp.json()
    assert created["api_key"] not in resp.text


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Basic Zm9vOmJhcg=="},
    _auth("ppr_tnt_" + "f" * 32),
    _auth("not-the-admin-key"),
])
def test_missing_or_invalid_key_is_401(client: TestClient, headers: dict):
    _create_tenant(client)
    assert client.get("/tenants/me", headers=headers).status_code == 401


def test_deleted_tenant_key_is_401(client: TestClient):
    created = _create_tenant(client)
    key = created["api_key"]
    assert client.delete(f"/tenants/{created['id']}", headers=_auth(key)).status_code == 200
    assert client.get("/tenants/me", headers=_auth(key)).status_code == 401


@pytest.mark.parametrize("scope", [None, "tenant"])
def test_admin_key_is_403_with_or_without_tenant_scope(client: TestClient, scope: str | None):
    created = _create_tenant(client)
    headers = _auth(ADMIN_KEY)
    if scope:
        headers["X-Tenant-Id"] = created["id"]
    resp = client.get("/tenants/me", headers=headers)
    assert resp.status_code == 403
    assert resp.json()["detail"] == "tenant_api_key_required"


# --- F-5: docs gated by PATCHPR_ENABLE_DOCS -----------------------------------------------------

def _app_client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(db=Database(db_path=tmp_path / "docs.db"), api_key=ADMIN_KEY))


@pytest.mark.parametrize("value", [None, "", "false", "0", "no", "off", "on", "enabled"])
def test_docs_are_404_unless_explicitly_enabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value):
    if value is None:
        monkeypatch.delenv("PATCHPR_ENABLE_DOCS", raising=False)
    else:
        monkeypatch.setenv("PATCHPR_ENABLE_DOCS", value)
    with _app_client(tmp_path) as c:
        for path in DOC_PATHS:
            assert c.get(path).status_code == 404, path
        assert c.get("/health").status_code == 200


@pytest.mark.parametrize("value", ["true", "TRUE", "1", "yes", " Yes "])
def test_docs_are_served_when_enabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str):
    monkeypatch.setenv("PATCHPR_ENABLE_DOCS", value)
    with _app_client(tmp_path) as c:
        for path in DOC_PATHS:
            assert c.get(path).status_code == 200, path
        assert "/tenants/me" in c.get("/openapi.json").json()["paths"]


def test_access_log_still_knows_declared_query_params_with_docs_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """F-2 builds its query-name allowlist from app.openapi(), which must not depend on F-5."""
    monkeypatch.delenv("PATCHPR_ENABLE_DOCS", raising=False)
    app = create_app(db=Database(db_path=tmp_path / "f2.db"), api_key=ADMIN_KEY)
    assert {"status", "limit", "cursor"} <= _declared_query_params(app)
