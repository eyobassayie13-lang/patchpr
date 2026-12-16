"""Detection depth (sanctioned removals, readOnly/writeOnly, error responses, enum/nullability/
default rules, path-parameter renames), the pre-LLM noise filter, and conditional (ETag /
Last-Modified -> 304) hosted spec polling. No network: DNS and HTTP are faked."""

import json
import socket
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from patchpr.differ import diff_openapi_specs
from patchpr.integrations.github.client import GitHubClient
from patchpr.jobs.hosted_poller import poll_due_hosted_sources
from patchpr.locator import filter_low_confidence_targets, locate_affected_targets
from patchpr.models import BreakingChange, ChangeType, CodeTarget, MigrationOutcome
from patchpr.pipeline import run_pipeline
from patchpr.storage.database import Database
from patchpr.storage.repositories import JobRepository

PAST = (date.today() - timedelta(days=1)).isoformat()
FUTURE = (date.today() + timedelta(days=30)).isoformat()


def _spec(paths: dict, schemas: dict | None = None) -> dict:
    spec = {"openapi": "3.1.0", "info": {"title": "T", "version": "1"}, "paths": paths}
    if schemas:
        spec["components"] = {"schemas": schemas}
    return spec


def _json(schema: dict) -> dict:
    return {"content": {"application/json": {"schema": schema}}}


def _obj(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, **({"required": required} if required else {})}


def _get(resp_schema: dict, status: str = "200", **extra) -> dict:
    return {"get": {"operationId": "op", "responses": {status: {"description": "x", **_json(resp_schema)}}, **extra}}


def _post(req_schema: dict) -> dict:
    return {"post": {"operationId": "create", "requestBody": _json(req_schema), "responses": {"201": {"description": "x"}}}}


def _types(changes: list[BreakingChange]) -> list[ChangeType]:
    return [c.change_type for c in changes]


# --- sanctioned removals: deprecated + x-sunset reached ----------------------------------------


@pytest.mark.parametrize(
    ("marks", "breaking"),
    [
        ({"deprecated": True, "x-sunset": PAST}, False),
        ({"deprecated": True, "x-sunset": f"{PAST}T00:00:00Z"}, False),  # RFC 3339 date-time
        ({"deprecated": True, "x-sunset": date.today()}, False),  # YAML-parsed date, due today
        ({"deprecated": True, "x-sunset": FUTURE}, True),  # announced but not yet due
        ({"deprecated": True}, True),  # deprecated without a sunset date
        ({"x-sunset": PAST}, True),  # sunset without deprecation
        ({"deprecated": True, "x-sunset": "soon"}, True),  # unparseable date: stay strict
    ],
)
def test_endpoint_removal_is_sanctioned_only_when_deprecated_and_sunset_passed(marks, breaking):
    old = _spec({"/a": {"get": {"responses": {"200": {"description": "x"}}, **marks}, "post": {"responses": {"200": {"description": "x"}}}}})
    new = _spec({"/a": {"post": {"responses": {"200": {"description": "x"}}}}})
    assert (_types(diff_openapi_specs(old, new)) == [ChangeType.ENDPOINT_REMOVED]) is breaking
    assert (diff_openapi_specs(old, new) == []) is not breaking


def test_whole_path_removal_respects_sunset():
    old = _spec({"/gone": {"get": {"deprecated": True, "x-sunset": PAST, "responses": {"200": {"description": "x"}}}}})
    assert diff_openapi_specs(old, _spec({})) == []
    old_future = _spec({"/gone": {"get": {"deprecated": True, "x-sunset": FUTURE, "responses": {"200": {"description": "x"}}}}})
    assert _types(diff_openapi_specs(old_future, _spec({}))) == [ChangeType.ENDPOINT_REMOVED]


def test_parameter_and_property_removals_respect_sunset():
    def op(params, resp_props, req_props):
        return {
            "get": {"parameters": params, "responses": {"200": {"description": "x", **_json(_obj(resp_props))}}},
            "post": {"requestBody": _json(_obj(req_props)), "responses": {"201": {"description": "x"}}},
        }

    sunset = {"deprecated": True, "x-sunset": PAST}
    future = {"deprecated": True, "x-sunset": FUTURE}
    old = _spec(
        {"/a": op(
            [{"name": "q", "in": "query", "schema": {"type": "string"}, **sunset},
             {"name": "r", "in": "query", "schema": {"type": "string"}, **future}],
            {"old": {"type": "string", **sunset}, "kept": {"type": "string", **future}},
            {"legacy": {"type": "string", **sunset}, "soon": {"type": "string", **future}},
        )},
        {"Unused": _obj({"x": {"type": "string", **sunset}, "y": {"type": "string"}})},
    )
    new = _spec({"/a": op([], {}, {})}, {"Unused": _obj({})})
    found = {(c.change_type, c.field_path) for c in diff_openapi_specs(old, new)}
    assert found == {
        (ChangeType.PARAMETER_REMOVED, "r"),
        (ChangeType.RESPONSE_FIELD_REMOVED, "kept"),
        (ChangeType.REQUEST_FIELD_REMOVED, "soon"),
        (ChangeType.SCHEMA_FIELD_REMOVED, "y"),
    }


# --- readOnly / writeOnly direction guard ------------------------------------------------------


def test_read_only_request_properties_and_write_only_response_properties_are_ignored():
    old = _spec({
        "/a": {
            **_post(_obj({"id": {"type": "string", "readOnly": True}, "name": {"type": "string"}, "created": {"type": "string", "readOnly": True}})),
            **_get(_obj({"password": {"type": "string", "writeOnly": True}, "email": {"type": "string"}, "secret": {"type": "string", "writeOnly": True}})),
        }
    })
    new = _spec({
        "/a": {
            # id removed (readOnly), created changed type (readOnly), new required readOnly field
            **_post(_obj({"name": {"type": "string"}, "created": {"type": "integer"}, "etag": {"type": "string", "readOnly": True}}, ["etag"])),
            # password removed (writeOnly), secret changed type (writeOnly)
            **_get(_obj({"email": {"type": "string"}, "secret": {"type": "integer"}})),
        }
    })
    assert diff_openapi_specs(old, new) == []


def test_direction_guard_keeps_the_other_direction_strict():
    old = _spec({"/a": {**_post(_obj({"name": {"type": "string"}})), **_get(_obj({"email": {"type": "string"}}))}})
    new = _spec({"/a": {**_post(_obj({})), **_get(_obj({}))}})
    assert sorted(_types(diff_openapi_specs(old, new))) == sorted(
        [ChangeType.REQUEST_FIELD_REMOVED, ChangeType.RESPONSE_FIELD_REMOVED]
    )


# --- error (4xx/5xx) responses -----------------------------------------------------------------


def test_error_response_changes_are_suppressed_but_success_stays_strict():
    def op(error_content: dict, success_props: dict) -> dict:
        return {"get": {"responses": {
            "200": {"description": "ok", **_json(_obj(success_props))},
            "404": {"description": "missing", "content": error_content},
            "500": {"description": "boom", "content": error_content},
        }}}

    both = {"application/json": {"schema": _obj({"code": {"type": "string"}})}, "text/plain": {"schema": {"type": "string"}}}
    json_only = {"application/json": {"schema": _obj({})}}
    old = _spec({"/a": op(both, {"id": {"type": "string"}})})
    assert diff_openapi_specs(old, _spec({"/a": op(json_only, {"id": {"type": "string"}})})) == []
    strict = diff_openapi_specs(old, _spec({"/a": op(both, {})}))
    assert _types(strict) == [ChangeType.RESPONSE_FIELD_REMOVED]
    success_media = _spec({"/a": {"get": {"responses": {"200": {"description": "ok", "content": {"text/csv": {"schema": {"type": "string"}}}}}}}})
    old_media = _spec({"/a": {"get": {"responses": {"200": {"description": "ok", "content": {"text/csv": {"schema": {"type": "string"}}, "application/json": {"schema": {"type": "string"}}}}}}}})
    assert _types(diff_openapi_specs(old_media, success_media)) == [ChangeType.RESPONSE_MEDIA_TYPE_REMOVED]


# --- directional enum / nullability / default rules --------------------------------------------


def test_enum_value_added_to_success_response_needs_review_unless_extensible():
    old = _spec({"/a": _get(_obj({"state": {"type": "string", "enum": ["open", "closed"]}}))})
    new = _spec({"/a": _get(_obj({"state": {"type": "string", "enum": ["open", "closed", "archived"]}}))})
    changes = diff_openapi_specs(old, new)
    assert _types(changes) == [ChangeType.RESPONSE_ENUM_VALUE_ADDED]
    assert changes[0].requires_review is True and changes[0].new_value == "archived"

    extensible = json.loads(json.dumps(new))
    extensible["paths"]["/a"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["state"]["x-extensible-enum"] = True
    assert diff_openapi_specs(old, extensible) == []
    # Adding a value to a *request* enum is additive and never breaking.
    req_old = _spec({"/a": _post(_obj({"state": {"type": "string", "enum": ["a"]}}))})
    req_new = _spec({"/a": _post(_obj({"state": {"type": "string", "enum": ["a", "b"]}}))})
    assert diff_openapi_specs(req_old, req_new) == []
    # Adding to an error response enum is not breaking either.
    err_old = _spec({"/a": _get(_obj({"state": {"type": "string", "enum": ["a"]}}), status="400")})
    err_new = _spec({"/a": _get(_obj({"state": {"type": "string", "enum": ["a", "b"]}}), status="400")})
    assert diff_openapi_specs(err_old, err_new) == []


@pytest.mark.parametrize(
    ("old_field", "new_field"),
    [
        ({"type": "string"}, {"type": ["string", "null"]}),  # 3.1 type list
        ({"type": "string"}, {"type": "string", "nullable": True}),  # 3.0 nullable
        ({"type": "string"}, {"anyOf": [{"type": "string"}, {"type": "null"}]}),  # null union branch
    ],
)
def test_response_becoming_nullable_is_breaking_and_request_relaxing_is_not(old_field, new_field):
    old = _spec({"/a": {**_get(_obj({"note": old_field})), **_post(_obj({"note": old_field}))}})
    new = _spec({"/a": {**_get(_obj({"note": new_field})), **_post(_obj({"note": new_field}))}})
    changes = diff_openapi_specs(old, new)
    assert [(c.change_type, c.method, c.field_path) for c in changes] == [
        (ChangeType.RESPONSE_FIELD_TYPE_CHANGED, "GET", "note")
    ]
    assert changes[0].new_value == "string | null"


def test_request_no_longer_accepting_null_is_breaking_and_response_tightening_is_not():
    old = _spec({"/a": {**_get(_obj({"note": {"type": ["string", "null"]}})), **_post(_obj({"note": {"type": ["string", "null"]}}))}})
    new = _spec({"/a": {**_get(_obj({"note": {"type": "string"}})), **_post(_obj({"note": {"type": "string"}}))}})
    assert [(c.change_type, c.method, c.field_path) for c in diff_openapi_specs(old, new)] == [
        (ChangeType.REQUEST_FIELD_TYPE_CHANGED, "POST", "note")
    ]


def test_new_required_request_field_with_default_is_not_breaking():
    old = _spec({"/a": _post(_obj({"name": {"type": "string"}, "tier": {"type": "string"}}))})
    with_default = _spec({"/a": _post(_obj({
        "name": {"type": "string"},
        "tier": {"type": "string", "default": "free"},  # became required, has a default
        "currency": {"type": "string", "default": "usd"},  # new required, has a default
    }, ["tier", "currency"]))})
    assert diff_openapi_specs(old, with_default) == []
    without_default = _spec({"/a": _post(_obj({
        "name": {"type": "string"}, "tier": {"type": "string"}, "currency": {"type": "string"},
    }, ["tier", "currency"]))})
    assert sorted(c.field_path for c in diff_openapi_specs(old, without_default)) == ["currency", "tier"]


# --- path-parameter rename ---------------------------------------------------------------------


def test_path_parameter_rename_is_not_endpoint_removal():
    def item(name: str, typ: str = "string") -> dict:
        return {f"/items/{{{name}}}": {"get": {"parameters": [{"name": name, "in": "path", "required": True, "schema": {"type": typ}}], "responses": {"200": {"description": "x"}}}}}

    assert diff_openapi_specs(_spec(item("id")), _spec(item("item_id"))) == []
    changed = diff_openapi_specs(_spec(item("id")), _spec(item("item_id", "integer")))
    assert ChangeType.ENDPOINT_REMOVED not in _types(changed)
    assert ChangeType.PARAMETER_TYPE_CHANGED in _types(changed)


# --- pre-LLM noise filter ----------------------------------------------------------------------


ORDERS_OLD = _spec({"/v1/orders": _get(_obj({"status": {"type": "string"}, "total_cents": {"type": "integer"}}))})
ORDERS_NO_STATUS = _spec({"/v1/orders": _get(_obj({"total_cents": {"type": "integer"}}))})
ORDERS_NO_TOTAL = _spec({"/v1/orders": _get(_obj({"status": {"type": "string"}}))})
UNRELATED_MODEL = (
    "from pydantic import BaseModel\n\n\n"
    "class Widget(BaseModel):\n    status: str\n    color: str\n\n\n"
    "class Invoice(BaseModel):\n    total_cents: int\n"
)


def _repo(tmp_path: Path, **files: str) -> Path:
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


def test_generic_field_only_match_is_filtered_to_no_impact_without_ai(tmp_path: Path):
    repo = _repo(tmp_path, **{"models.py": UNRELATED_MODEL})
    changes = diff_openapi_specs(ORDERS_OLD, ORDERS_NO_STATUS)
    raw = locate_affected_targets(repo, changes)
    assert [t.symbol_name for t in raw] == ["Widget"]  # the locator does match it by name alone
    with patch("patchpr.pipeline.generate_patches", side_effect=AssertionError("AI must not be called")) as ai:
        result = run_pipeline(ORDERS_OLD, ORDERS_NO_STATUS, repo, sandbox_mode="local")
    ai.assert_not_called()
    assert result.outcome == MigrationOutcome.NO_IMPACT and result.targets_found == 0


def test_filter_keeps_specific_fields_and_models_next_to_real_endpoint_usage(tmp_path: Path):
    repo = _repo(tmp_path, **{"models.py": UNRELATED_MODEL})
    # A specific (non-generic) field name is real evidence.
    specific = locate_affected_targets(repo, diff_openapi_specs(ORDERS_OLD, ORDERS_NO_TOTAL))
    assert [t.symbol_name for t in filter_low_confidence_targets(specific)[0]] == ["Invoice"]
    # The same generic field is kept once the repo actually calls the changed endpoint.
    _repo(tmp_path, **{"api.py": 'import requests\n\ndef list_orders():\n    return requests.get("https://shop.example/v1/orders")\n'})
    located = locate_affected_targets(repo, diff_openapi_specs(ORDERS_OLD, ORDERS_NO_STATUS))
    kept, filtered = filter_low_confidence_targets(located)
    assert filtered == 0 and {"Widget", "list_orders"} <= {t.symbol_name for t in kept}


def test_filter_rules_on_constructed_targets():
    def change(path: str, field: str | None) -> BreakingChange:
        return BreakingChange(change_type=ChangeType.RESPONSE_FIELD_REMOVED, method="GET", path=path, field_path=field, summary="s")

    def target(sym: str, changes: list[BreakingChange], *, typedef=True, caller=False) -> CodeTarget:
        return CodeTarget(file_path=f"{sym}.py", language="python", symbol_name=sym, start_line=1, end_line=2,
                          imports_header="", snippet="", matched_changes=changes,
                          is_type_definition=typedef, is_caller_reference=caller)

    generic = change("/v1/x", "data[].id")
    schema_generic = BreakingChange(change_type=ChangeType.SCHEMA_FIELD_REMOVED, method="SCHEMA",
                                    path="components.schemas.User", field_path="name", summary="s")
    targets = [
        target("Thing", [generic]),  # generic leaf "id", endpoint never called: dropped
        target("use_thing", [generic], typedef=False, caller=True),  # caller of a dropped model: dropped
        target("User", [schema_generic]),  # named after the changed schema: kept
        # The repo mirrors the User schema, so its changes are real evidence for every target
        # (callers of User carry other names and must not be dropped).
        target("Other", [schema_generic]),
        target("Mixed", [generic, change("/v1/x", "invoice_total")]),  # one strong link: kept
    ]
    kept, filtered = filter_low_confidence_targets(targets)
    assert [t.symbol_name for t in kept] == ["User", "Other", "Mixed"] and filtered == 2
    # Without a class named after the schema, a generic schema field alone is noise.
    kept, filtered = filter_low_confidence_targets([t for t in targets if t.symbol_name != "User"])
    assert [t.symbol_name for t in kept] == ["Mixed"] and filtered == 3
    direct = target("call_x", [generic], typedef=False)  # direct endpoint call site: always kept
    kept, filtered = filter_low_confidence_targets([*targets, direct])
    assert filtered == 0  # ... and it makes /v1/x a real hit, so the model links are strong too


# --- conditional (304) hosted spec polling -----------------------------------------------------

HOSTED_URL = "https://specs.example.com/openapi.json"
V1 = _spec({"/v1/orders": _get(_obj({"status": {"type": "string"}}))})
V2 = _spec({"/v1/orders": _get(_obj({"status": {"type": "string"}, "note": {"type": "string"}}))})


class ConditionalServer:
    """Fake spec host: 304 when the client's validators match the current version."""

    def __init__(self) -> None:
        self.body, self.etag, self.last_modified = json.dumps(V1), '"v1"', "Mon, 14 Dec 2026 10:00:00 GMT"
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.headers.get("host") == "redirect.example.com":  # pinned: URL host is the IP
            return httpx.Response(302, headers={"Location": "https://internal.example.com/spec.json"})
        if request.headers.get("if-none-match") == self.etag:
            return httpx.Response(304)
        return httpx.Response(200, text=self.body, headers={"ETag": self.etag, "Last-Modified": self.last_modified})


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> ConditionalServer:
    fake = ConditionalServer()

    def dns(host, port, *args, **kwargs):
        ip = "10.0.0.5" if host == "internal.example.com" else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

    real_client = httpx.Client
    monkeypatch.setattr("patchpr.integrations.github.client.socket.getaddrinfo", dns)
    # The real pinned request path runs; only the network transport underneath is replaced.
    monkeypatch.setattr(
        "patchpr.integrations.github.client.httpx.Client",
        lambda *a, **kw: real_client(transport=httpx.MockTransport(fake.handler), timeout=kw.get("timeout", 30.0)),
    )
    return fake


def test_client_conditional_fetch_sends_validators_and_returns_none_on_304(server: ConditionalServer):
    client = GitHubClient(token=None)
    try:
        text, etag, last_modified = client.fetch_spec_conditional(HOSTED_URL)
        assert json.loads(text) == V1 and etag == '"v1"' and last_modified == server.last_modified
        assert "if-none-match" not in server.requests[-1].headers
        assert client.fetch_spec_conditional(HOSTED_URL, etag='"v1"', last_modified=last_modified) == (None, None, None)
        sent = server.requests[-1].headers
        assert sent["if-none-match"] == '"v1"' and sent["if-modified-since"] == last_modified
        assert sent["host"] == "specs.example.com" and server.requests[-1].url.host == "93.184.216.34"  # pinned
        assert "authorization" not in sent
        # Redirect hops are still validated (and pinned) with conditional headers attached.
        with pytest.raises(ValueError, match="Disallowed non-public IP '10.0.0.5'"):
            client.fetch_spec_conditional("https://redirect.example.com/spec.json", etag='"v1"')
    finally:
        client.close()


def _hosted_source(tmp_path: Path) -> tuple[Database, JobRepository, str]:
    db = Database(db_path=tmp_path / "poll.db")
    repo = JobRepository(db)
    repo.init_schema()
    tenant = repo.create_tenant("Acme")
    source = repo.create_api_source(tenant["id"], name="Shop", source_type="hosted_url", spec_url=HOSTED_URL)
    target = repo.create_api_source_target(tenant["id"], source["id"], target_repo="acme/client")
    with db.transaction() as tx:
        tx.execute("UPDATE api_source_targets SET verification_status = 'verified' WHERE id = ?", (target["id"],))
    return db, repo, source["id"]


def _row(repo: JobRepository, source_id: str) -> dict:
    return next(s for s in repo.list_due_hosted_api_sources(now=datetime.now(UTC) + timedelta(days=9)) if s["id"] == source_id)


def test_poller_stores_validators_and_skips_unchanged_specs_on_304(tmp_path: Path, server: ConditionalServer):
    db, repo, source_id = _hosted_source(tmp_path)
    try:
        t0 = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
        assert poll_due_hosted_sources(repo, now=t0)["baselines"] == 1
        row = _row(repo, source_id)
        assert (row["etag"], row["last_modified"]) == ('"v1"', server.last_modified)
        baseline_sha = row["last_spec_sha256"]

        # A manual poll request and an old error must both be cleared by a 304.
        with db.transaction() as tx:
            tx.execute("UPDATE api_sources SET poll_requested_at = ?, last_poll_error = 'old failure' WHERE id = ?",
                       (t0.isoformat(), source_id))
        t1 = t0 + timedelta(minutes=5)
        with patch("patchpr.jobs.hosted_poller.diff_openapi_specs", side_effect=AssertionError("no diff on 304")), \
             patch.object(repo, "save_spec_snapshot", side_effect=AssertionError("no snapshot on 304")):
            counts = poll_due_hosted_sources(repo, now=t1)
        assert counts["unchanged"] == 1 and counts["jobs"] == 0 and counts["errors"] == 0
        assert server.requests[-1].headers["if-none-match"] == '"v1"'
        row = _row(repo, source_id)
        assert row["poll_requested_at"] is None and row["last_poll_error"] is None
        assert row["last_spec_sha256"] == baseline_sha and row["etag"] == '"v1"'
        assert str(row["last_polled_at"]).startswith("2026-12-16T12:05")

        # A new version answers 200: the new validators are stored with the new spec.
        server.body, server.etag = json.dumps(V2), '"v2"'
        counts = poll_due_hosted_sources(repo, now=t1 + timedelta(hours=2))
        assert counts["non_breaking"] == 1
        row = _row(repo, source_id)
        assert row["etag"] == '"v2"' and row["last_spec_sha256"] != baseline_sha
    finally:
        db.close()


def test_poller_sends_no_validators_without_a_baseline(tmp_path: Path, server: ConditionalServer):
    db, repo, source_id = _hosted_source(tmp_path)
    try:
        with db.transaction() as tx:  # validators left over, but no baseline spec to compare with
            tx.execute("UPDATE api_sources SET etag = '\"v1\"' WHERE id = ?", (source_id,))
        assert poll_due_hosted_sources(repo)["baselines"] == 1
        assert "if-none-match" not in server.requests[-1].headers
    finally:
        db.close()
