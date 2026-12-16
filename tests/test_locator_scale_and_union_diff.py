"""Locator precision at SDK scale and the oneOf response-widening false positive.

Reproduced on real repos before the fix: every `.create()` in openai-python was traced as a caller
(15k targets, 31M prompt tokens), `POST /channels/{id}/messages` matched discord.py's
`/channels/{id}/messages/{mid}` and `Route('GET', ...)` call sites, twilio-python's version-less
`"/Services/{sid}/..."` paths were never found, and Twilio's response widened to
`oneOf[old, v2]` was reported as 112 removed fields.
"""

import textwrap
from pathlib import Path

from patchpr.differ import diff_openapi_specs
from patchpr.locator import locate_affected_targets
from patchpr.models import BreakingChange, ChangeType


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(body).lstrip("\n"), encoding="utf-8")
    return root


def _change(path: str, method: str = "POST") -> BreakingChange:
    return BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method=method, path=path, summary=f"{method} {path} removed")


def _found(repo: Path, changes: list[BreakingChange], **kw) -> set[tuple[str, str | None]]:
    return {(t.file_path, t.symbol_name) for t in locate_affected_targets(repo, changes, **kw)}


CHARGES = [_change("/v1/charges")]


# --- 1. generic method names need module/import scoping -------------------------------------------
def test_generic_create_is_traced_only_through_imports_or_module_receivers(tmp_path: Path):
    repo = _write(tmp_path, {
        "api.py": """
            import requests
            def create(payload):
                return requests.post("https://api.example.com/v1/charges", json=payload)
        """,
        "via_module.py": """
            import api
            def pay(p):
                return api.create(p)
        """,
        "via_import.py": """
            from api import create
            def pay(p):
                return create(p)
        """,
        "unrelated_receiver.py": """
            def summarize(client, text):
                return client.chat.completions.create(model="x", messages=text)
        """,
        "unrelated_bare.py": """
            def build():
                return create()
        """,
    })
    found = _found(repo, CHARGES)
    assert {("api.py", "create"), ("via_module.py", "pay"), ("via_import.py", "pay")} <= found
    assert ("unrelated_receiver.py", "summarize") not in found
    assert ("unrelated_bare.py", "build") not in found


def test_generic_method_on_an_instance_is_not_traced_but_specific_names_are(tmp_path: Path):
    repo = _write(tmp_path, {
        "client.py": """
            class Charges:
                def __init__(self, http):
                    self._uri = "/v1/charges"
                def create(self, p):
                    return self.http.post("/v1/charges", json=p)
                def create_charge(self, p):
                    return self.http.post("/v1/charges", json=p)
        """,
        "service.py": """
            def any_create(thing, p):
                return thing.create(p)
            def checkout(client, p):
                return client.create_charge(p)
        """,
        "other_resource.py": """
            class Refunds(Base):
                def __init__(self, http):
                    super().__init__(http)
        """,
    })
    found = _found(repo, CHARGES)
    assert ("service.py", "checkout") in found
    assert ("service.py", "any_create") not in found
    assert ("other_resource.py", "__init__") not in found  # `super().__init__()` is not a caller


# --- caller depth, test-file fan-out and the target cap -------------------------------------------
def test_callers_stop_after_two_hops_and_never_fan_out_from_test_files(tmp_path: Path):
    repo = _write(tmp_path, {
        "client.py": """
            import httpx
            def make_charge(p):
                return httpx.post("https://api.com/v1/charges", json=p)
        """,
        "checkout.py": """
            from client import make_charge
            def process_order(p):
                return make_charge(p)
        """,
        "orders.py": """
            from checkout import process_order
            def place(p):
                return process_order(p)
        """,
        "app.py": """
            from orders import place
            def main():
                return place({})
        """,
        "tests/helpers.py": """
            from client import make_charge
            def charge_fixture():
                return make_charge({})
        """,
        "tests/test_flow.py": """
            from tests.helpers import charge_fixture
            def test_uses_fixture():
                assert charge_fixture()
        """,
        "tests/conftest.py": """
            import respx
            def mock_charges():
                return respx.post("https://api.com/v1/charges")
        """,
        "tests/test_mocked.py": """
            from tests.conftest import mock_charges
            def test_with_mock():
                mock_charges()
        """,
    })
    found = _found(repo, CHARGES)
    assert {("checkout.py", "process_order"), ("orders.py", "place"), ("tests/helpers.py", "charge_fixture")} <= found
    assert ("app.py", "main") not in found  # third hop
    assert ("tests/test_flow.py", "test_uses_fixture") not in found  # traced out of a test file
    assert ("tests/conftest.py", "mock_charges") in found  # a direct hit inside tests is kept...
    assert ("tests/test_mocked.py", "test_with_mock") not in found  # ...but never traced further


def test_target_cap_keeps_direct_matches_then_non_test_callers_and_warns(tmp_path: Path, capsys):
    files = {
        "client.py": """
            import httpx
            def make_charge(p):
                return httpx.post("https://api.com/v1/charges", json=p)
        """,
    }
    for i in range(30):
        files[f"web/caller_{i:02}.py"] = f"from client import make_charge\ndef pay_{i}(p):\n    return make_charge(p)\n"
        files[f"tests/test_caller_{i:02}.py"] = f"from client import make_charge\ndef test_pay_{i}():\n    assert make_charge({{}})\n"
    repo = _write(tmp_path, files)

    assert len(locate_affected_targets(repo, CHARGES, max_targets=None)) == 61
    capped = locate_affected_targets(repo, CHARGES, max_targets=25)
    assert len(capped) == 25
    assert ("client.py", "make_charge") in {(t.file_path, t.symbol_name) for t in capped}
    assert all(not t.file_path.startswith("tests/") for t in capped)
    assert "Located 61 affected code targets; keeping the 25" in capsys.readouterr().out
    assert len(locate_affected_targets(repo, CHARGES)) == 50  # default cap


# --- 2. segment boundaries, HTTP methods and versioned base URLs ----------------------------------
def test_discord_style_routes_match_by_segment_boundary_and_visible_method(tmp_path: Path):
    repo = _write(tmp_path, {
        "http.py": """
            class Route:
                def __init__(self, method, path, **params):
                    self.method, self.path = method, path

            class HTTPClient:
                def send_message(self, channel_id):
                    return self.request(Route("POST", "/channels/{channel_id}/messages", channel_id=channel_id))
                def logs_from(self, channel_id):
                    return self.request(Route("GET", "/channels/{channel_id}/messages", channel_id=channel_id))
                def delete_message(self, channel_id, message_id):
                    return self.request(Route("DELETE", "/channels/{channel_id}/messages/{message_id}"))
                def add_reaction(self, channel_id, message_id, emoji):
                    return self.request(Route("PUT", "/channels/{channel_id}/messages/{message_id}/reactions/{emoji}/@me"))
                def plain(self, channel_id):
                    return self.session.post(f"/channels/{channel_id}/messages/")
                def message_uri(self, channel_id, message_id):
                    self._uri = f"/channels/{channel_id}/messages/{message_id}"
                def wrong_verb(self, channel_id):
                    return self.session.delete(f"/channels/{channel_id}/messages")
        """,
        "web.ts": """
            export function send(id: string) {
              return fetch(`/channels/${id}/messages`, { method: "POST" });
            }
            export function list(id: string) {
              return fetch(`/channels/${id}/messages`, { method: "GET" });
            }
        """,
    })
    found = _found(repo, [_change("/channels/{channel_id}/messages", "POST")])
    assert {("http.py", "send_message"), ("http.py", "plain"), ("web.ts", "send")} <= found
    for missed in ("logs_from", "delete_message", "add_reaction", "message_uri", "wrong_verb"):
        assert ("http.py", missed) not in found
    assert ("web.ts", "list") not in found


def test_twilio_style_version_less_paths_match_in_files_scoped_to_that_version(tmp_path: Path):
    usa2p = '''
        class UsAppToPersonList:
            def __init__(self, version, messaging_service_sid):
                self._uri = "/Services/{messaging_service_sid}/Compliance/Usa2p".format(
                    messaging_service_sid=messaging_service_sid
                )
    '''
    repo = _write(tmp_path, {
        "twilio/rest/messaging/v1/__init__.py": 'class V1:\n    def __init__(self, domain):\n        self.version = "v1"\n',
        "twilio/rest/messaging/v1/service/us_app_to_person.py": usa2p,
        "twilio/rest/messaging/v2/service/us_app_to_person.py": usa2p,
        "other/unscoped.py": usa2p,
        "other/base_url.py": 'BASE = "https://messaging.example.com/v1"\n' + textwrap.dedent(usa2p),
        "twilio/rest/messaging/v1/messages.py": 'def send(http):\n    return http.post("/Messages")\n',
        # Every Twilio v1 product (chat, conversations, ...) has `/Services/{sid}`; too generic to fall back to.
        "twilio/rest/chat/v1/service.py": 'class S:\n    def __init__(self, sid):\n        self._uri = "/Services/{sid}".format(sid=sid)\n',
    })
    change = _change("/v1/Services/{MessagingServiceSid}/Compliance/Usa2p", "GET")
    files = {f for f, _ in _found(repo, [change, _change("/v1/Messages"), _change("/v1/Services/{Sid}")])}
    assert files == {"twilio/rest/messaging/v1/service/us_app_to_person.py", "other/base_url.py"}


# --- 4. oneOf widening of a response object -------------------------------------------------------
def _resp_spec(item_schema: dict, schemas: dict) -> dict:
    ok = {"description": "OK", "content": {"application/json": {"schema": {
        "type": "object", "properties": {"compliance": {"type": "array", "items": item_schema}},
    }}}}
    return {
        "openapi": "3.0.3", "info": {"title": "t", "version": "1"},
        "paths": {"/v1/Services/{Sid}/Compliance/Usa2p": {"get": {"responses": {"200": ok}}}},
        "components": {"schemas": schemas},
    }


_V1 = {"type": "object", "properties": {"sid": {"type": "string"}, "account_sid": {"type": "string"}, "campaign_id": {"type": "string"}}}
_V2 = {"type": "object", "properties": {"sid": {"type": "string"}, "brand": {"type": "string"}}}


def test_response_widened_to_oneof_with_the_old_schema_reports_no_removed_fields():
    old = _resp_spec({"$ref": "#/components/schemas/a2p"}, {"a2p": _V1})
    new = _resp_spec(
        {"$ref": "#/components/schemas/a2p_response"},
        {"a2p": _V1, "a2p_v2": _V2, "a2p_response": {"oneOf": [{"$ref": "#/components/schemas/a2p"}, {"$ref": "#/components/schemas/a2p_v2"}]}},
    )
    assert [c for c in diff_openapi_specs(old, new) if c.change_type == ChangeType.RESPONSE_FIELD_REMOVED] == []

    # An inline superset branch (anyOf) keeps the fields too.
    new_inline = _resp_spec({"anyOf": [_V2, {"type": "object", "properties": {**_V1["properties"], "extra": {"type": "string"}}}]}, {"a2p": _V1})
    assert [c for c in diff_openapi_specs(old, new_inline) if c.change_type == ChangeType.RESPONSE_FIELD_REMOVED] == []


def test_union_whose_branches_drop_an_old_field_still_reports_the_removal():
    old = _resp_spec({"$ref": "#/components/schemas/a2p"}, {"a2p": _V1})
    trimmed = {"type": "object", "properties": {"sid": {"type": "string"}, "account_sid": {"type": "string"}}}
    new = _resp_spec({"oneOf": [trimmed, _V2]}, {"a2p": _V1})
    removed = {c.field_path for c in diff_openapi_specs(old, new) if c.change_type == ChangeType.RESPONSE_FIELD_REMOVED}
    assert "compliance[].campaign_id" in removed
