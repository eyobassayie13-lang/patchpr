"""Differ edge cases (audit 3D).

Before this fix: renaming a path parameter (`/users/{id}` -> `/users/{userId}`), which sends the
same request on the wire, produced an inferred ENDPOINT_REMOVED plus PARAMETER_REMOVED and
REQUIRED_PARAM_ADDED, forcing NEEDS_REVIEW; and a success status replaced from 200 to 201 produced
no change at all, although client code comparing `status_code == 200` breaks. With several
removed and added success codes, codes were paired by sort order, a guess.
"""

from patchpr.differ import diff_openapi_specs
from patchpr.models import ChangeType


def _spec(paths: dict) -> dict:
    return {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths}


def _op(params: list[tuple[str, str]], codes=("200",), props=("id", "name")) -> dict:
    body = {"type": "object", "properties": {p: {"type": "string"} for p in props}}
    return {
        "operationId": None,
        "parameters": [{"name": n, "in": "path", "required": True, "schema": {"type": t}} for n, t in params],
        "responses": {c: {"description": "ok", "content": {"application/json": {"schema": body}}} for c in codes},
    }


def _clean(op: dict) -> dict:
    return {k: v for k, v in op.items() if v is not None}


def test_pure_path_parameter_rename_is_not_a_change():
    old = _spec({"/orgs/{org}/users/{id}": {"get": _clean(_op([("org", "string"), ("id", "string")]))}})
    new = _spec({"/orgs/{orgSlug}/users/{userId}": {"get": _clean(_op([("orgSlug", "string"), ("userId", "string")]))}})
    assert diff_openapi_specs(old, new) == []


def test_path_parameter_rename_still_reports_real_changes_on_the_old_path():
    old = _spec({"/users/{id}": {"get": _clean(_op([("id", "string")]))}})
    new = _spec({"/users/{userId}": {"get": _clean(_op([("userId", "integer")], props=("id",)))}})
    changes = diff_openapi_specs(old, new)
    kinds = {c.change_type for c in changes}
    assert kinds == {ChangeType.PARAMETER_TYPE_CHANGED, ChangeType.RESPONSE_FIELD_REMOVED}
    assert all(c.path == "/users/{id}" and not c.requires_review for c in changes)
    param = next(c for c in changes if c.change_type == ChangeType.PARAMETER_TYPE_CHANGED)
    assert (param.old_value, param.new_value) == ("string", "integer")


def test_path_parameter_rename_with_path_level_ref_parameter():
    old = _spec({"/users/{id}": {"parameters": [{"$ref": "#/components/parameters/Id"}],
                                 "get": _clean({**_op([]), "parameters": []})}})
    old["components"] = {"parameters": {"Id": {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}}}
    new = _spec({"/users/{userId}": {"parameters": [{"$ref": "#/components/parameters/UserId"}],
                                     "get": _clean({**_op([]), "parameters": []})}})
    new["components"] = {"parameters": {"UserId": {"name": "userId", "in": "path", "required": True, "schema": {"type": "string"}}}}
    assert diff_openapi_specs(old, new) == []


def test_a_real_endpoint_move_is_still_reported():
    old = _spec({"/users/{id}": {"get": _clean(_op([("id", "string")]))}})
    new = _spec({"/accounts/{id}": {"get": _clean(_op([("id", "string")]))}})
    changes = diff_openapi_specs(old, new)
    assert [c.change_type for c in changes] == [ChangeType.ENDPOINT_REMOVED]
    assert changes[0].new_value == "/accounts/{id}"


def test_success_status_replacement_is_reported_for_review_and_schemas_still_diffed():
    old = _spec({"/charges": {"post": _clean(_op([], codes=("200",)))}})
    new = _spec({"/charges": {"post": _clean(_op([], codes=("201",), props=("id",)))}})
    changes = diff_openapi_specs(old, new)
    status = [c for c in changes if c.change_type == ChangeType.RESPONSE_STATUS_REMOVED]
    assert len(status) == 1
    assert (status[0].old_value, status[0].new_value, status[0].requires_review) == ("200", "201", True)
    removed = [c for c in changes if c.change_type == ChangeType.RESPONSE_FIELD_REMOVED]
    assert removed and "201 response" in removed[0].summary and not removed[0].requires_review


def test_ambiguous_success_status_changes_are_not_guessed():
    old = _spec({"/jobs": {"post": _clean(_op([], codes=("200", "202")))}})
    new = _spec({"/jobs": {"post": _clean(_op([], codes=("201", "203"), props=("id",)))}})
    changes = diff_openapi_specs(old, new)
    status = sorted((c for c in changes if c.change_type == ChangeType.RESPONSE_STATUS_REMOVED), key=lambda c: c.old_value)
    assert [(c.old_value, c.requires_review) for c in status] == [("200", True), ("202", True)]
    # No arbitrary pairing means no schema diff against a guessed counterpart.
    assert not any(c.change_type == ChangeType.RESPONSE_FIELD_REMOVED for c in changes)


def test_plain_status_removal_is_unchanged():
    old = _spec({"/jobs": {"post": _clean(_op([], codes=("200", "404")))}})
    new = _spec({"/jobs": {"post": _clean(_op([], codes=("200",)))}})
    changes = diff_openapi_specs(old, new)
    assert [(c.change_type, c.old_value, c.requires_review) for c in changes] == [
        (ChangeType.RESPONSE_STATUS_REMOVED, "404", False)
    ]
