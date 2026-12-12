"""GET /tenants/me (tenant self-lookup for the UI backend)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from patchpr.api.app import create_app
from patchpr.storage.database import Database

ADMIN_KEY = "admin_tenant_me_test_key_" + "0" * 8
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
