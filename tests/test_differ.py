"""Tests for OpenAPI 3.x breaking change detection."""

from pathlib import Path
import pytest
import yaml

from patchpr.differ import _resolve_ref, diff_openapi_specs, load_spec
from patchpr.models import BreakingChange, ChangeType


def test_payment_schema_drift():
    """Test 1: Realistic payment-style drift.

    - `payer` renamed to `payer_pubkey` inside nested vouchers array.
    - `amount` type changed from `number` to `integer`.
    - `idempotency_key` added as required field.
    """
    old_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Payment Settlement API", "version": "1.0.0"},
        "paths": {
            "/api/v1/settlement/batch-sync": {
                "post": {
                    "operationId": "batchSync",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "vouchers": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "payer": {"type": "string"},
                                                    "amount": {"type": "number"},
                                                },
                                            },
                                        }
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    new_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Payment Settlement API", "version": "1.1.0"},
        "paths": {
            "/api/v1/settlement/batch-sync": {
                "post": {
                    "operationId": "batchSync",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["idempotency_key"],
                                    "properties": {
                                        "idempotency_key": {"type": "string"},
                                        "vouchers": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "payer_pubkey": {"type": "string"},
                                                    "amount": {"type": "integer"},
                                                },
                                            },
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    changes = diff_openapi_specs(old_spec, new_spec)

    assert len(changes) == 3

    # Check required idempotency_key added
    idempotency_change = next(
        c for c in changes if c.change_type == ChangeType.REQUIRED_REQUEST_FIELD_ADDED
    )
    assert idempotency_change.method == "POST"
    assert idempotency_change.path == "/api/v1/settlement/batch-sync"
    assert idempotency_change.field_path == "idempotency_key"
    assert idempotency_change.new_value == "required"

    # Check payer -> payer_pubkey rename
    rename_change = next(
        c for c in changes if c.change_type == ChangeType.REQUEST_FIELD_RENAMED
    )
    assert rename_change.method == "POST"
    assert rename_change.path == "/api/v1/settlement/batch-sync"
    assert rename_change.field_path == "vouchers[].payer_pubkey"
    assert rename_change.old_value == "payer"
    assert rename_change.new_value == "payer_pubkey"

    # Check amount number -> integer type change
    type_change = next(
        c for c in changes if c.change_type == ChangeType.REQUEST_FIELD_TYPE_CHANGED
    )
    assert type_change.method == "POST"
    assert type_change.path == "/api/v1/settlement/batch-sync"
    assert type_change.field_path == "vouchers[].amount"
    assert type_change.old_value == "number"
    assert type_change.new_value == "integer"


def test_ref_schema_resolution_inside_components():
    """Test 2: $ref schema resolution inside components/schemas.

    Nested array items point to #/components/schemas/... refs.
    """
    old_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/settlement/batch-sync": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "#/components/schemas/BatchSyncRequest"
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
        "components": {
            "schemas": {
                "BatchSyncRequest": {
                    "type": "object",
                    "properties": {
                        "vouchers": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/VoucherItem"},
                        }
                    },
                },
                "VoucherItem": {
                    "type": "object",
                    "properties": {
                        "payer": {"type": "string"},
                        "amount": {"type": "number"},
                    },
                },
            }
        },
    }

    new_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/settlement/batch-sync": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "#/components/schemas/BatchSyncRequest"
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
        "components": {
            "schemas": {
                "BatchSyncRequest": {
                    "type": "object",
                    "properties": {
                        "vouchers": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/VoucherItem"},
                        }
                    },
                },
                "VoucherItem": {
                    "type": "object",
                    "properties": {
                        "payer_pubkey": {"type": "string"},
                        "amount": {"type": "number"},
                    },
                },
            }
        },
    }

    changes = diff_openapi_specs(old_spec, new_spec)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.REQUEST_FIELD_RENAMED
    assert changes[0].field_path == "vouchers[].payer_pubkey"
    assert changes[0].old_value == "payer"
    assert changes[0].new_value == "payer_pubkey"


def test_circular_ref_safety():
    """Ensure _resolve_ref and diffing handle recursive/circular schema references gracefully."""
    spec = {
        "openapi": "3.0.3",
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "value": {"type": "string"},
                        "next": {"$ref": "#/components/schemas/Node"},
                    },
                }
            }
        },
    }
    resolved = _resolve_ref(spec, spec["components"]["schemas"]["Node"]["properties"]["next"])
    assert isinstance(resolved, dict)


def test_non_breaking_additions_return_empty_list():
    """Test 3: Non-breaking additions (optional query param, new endpoint, optional request field)

    must return an EMPTY list [].
    """
    old_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/settlement": {
                "get": {
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"id": {"type": "string"}},
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }

    new_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/settlement": {
                "get": {
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer"},
                        },
                        # New optional query param
                        {
                            "name": "cursor",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": {"type": "string"},
                                            # New response field
                                            "created_at": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    },
                }
            },
            # Brand new endpoint
            "/api/v1/health": {
                "get": {
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    changes = diff_openapi_specs(old_spec, new_spec)
    assert changes == []


def test_endpoint_removal_and_response_field_type_change():
    """Test 4: Endpoint removal and response field type change.

    - Endpoint DELETE /api/v1/settlement/{id} removed.
    - Field `status` in 200 response changed from `string` to `integer`.
    """
    old_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/settlement/{id}": {
                "delete": {
                    "responses": {"204": {"description": "Deleted"}},
                },
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": {"type": "string"},
                                            "status": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                },
            }
        },
    }

    new_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/settlement/{id}": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": {"type": "string"},
                                            "status": {"type": "integer"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    }

    changes = diff_openapi_specs(old_spec, new_spec)
    assert len(changes) == 2

    # Check endpoint removed
    endpoint_rm = next(c for c in changes if c.change_type == ChangeType.ENDPOINT_REMOVED)
    assert endpoint_rm.method == "DELETE"
    assert endpoint_rm.path == "/api/v1/settlement/{id}"

    # Check response field type change
    resp_type = next(
        c for c in changes if c.change_type == ChangeType.RESPONSE_FIELD_TYPE_CHANGED
    )
    assert resp_type.method == "GET"
    assert resp_type.path == "/api/v1/settlement/{id}"
    assert resp_type.field_path == "status"
    assert resp_type.old_value == "string"
    assert resp_type.new_value == "integer"


def test_required_param_added():
    """Verify REQUIRED_PARAM_ADDED when a new required header or query parameter is added."""
    old_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/data": {
                "get": {
                    "parameters": [],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    new_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/data": {
                "get": {
                    "parameters": [
                        {
                            "name": "X-API-Key",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    changes = diff_openapi_specs(old_spec, new_spec)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.REQUIRED_PARAM_ADDED
    assert changes[0].field_path == "X-API-Key"
    assert changes[0].method == "GET"


def test_endpoint_method_changed():
    """Verify ENDPOINT_METHOD_CHANGED when an endpoint's sole method is switched."""
    old_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/sync": {
                "post": {
                    "operationId": "syncData",
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    new_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/sync": {
                "put": {
                    "operationId": "syncData",
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    changes = diff_openapi_specs(old_spec, new_spec)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.ENDPOINT_METHOD_CHANGED
    assert changes[0].method == "POST"
    assert changes[0].old_value == "POST"
    assert changes[0].new_value == "PUT"


def test_response_field_removed():
    """Verify RESPONSE_FIELD_REMOVED when a 200 response field is dropped."""
    old_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/profile": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "name": {"type": "string"},
                                            "legacy_id": {"type": "integer"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    }
    new_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/profile": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "name": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    }
    changes = diff_openapi_specs(old_spec, new_spec)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.RESPONSE_FIELD_REMOVED
    assert changes[0].field_path == "legacy_id"


def test_load_spec_from_yaml_and_file(tmp_path: Path):
    """Test loading specs from YAML string and file path."""
    yaml_content = """
    openapi: "3.1.0"
    info:
      title: "Test API"
      version: "1.0.0"
    paths:
      /test:
        get:
          responses:
            '200':
              description: OK
    """
    spec_from_str = load_spec(yaml_content)
    assert spec_from_str["openapi"] == "3.1.0"

    file_path = tmp_path / "spec.yaml"
    file_path.write_text(yaml_content, encoding="utf-8")
    spec_from_file = load_spec(file_path)
    assert spec_from_file["openapi"] == "3.1.0"

    # diff directly using file path
    changes = diff_openapi_specs(file_path, spec_from_str)
    assert changes == []


def test_sibling_refs_and_json_spec():
    """Verify sibling fields referencing the same schema resolve without false cycle detection."""
    spec_json = """{
        "openapi": "3.0.3",
        "paths": {
            "/api/v1/transfer": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "source_account": {"$ref": "#/components/schemas/Account"},
                                        "dest_account": {"$ref": "#/components/schemas/Account"}
                                    }
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}}
                }
            }
        },
        "components": {
            "schemas": {
                "Account": {
                    "type": "object",
                    "properties": {
                        "account_id": {"type": "string"}
                    }
                }
            }
        }
    }"""
    spec_old = load_spec(spec_json)
    spec_new = load_spec(spec_json.replace('"account_id"', '"account_number"'))
    changes = diff_openapi_specs(spec_old, spec_new)
    assert len(changes) == 2
    paths = {c.field_path for c in changes}
    assert paths == {"source_account.account_number", "dest_account.account_number"}
    assert all(c.change_type == ChangeType.REQUEST_FIELD_RENAMED for c in changes)


def test_moved_endpoint_response_field_renamed():
    """Verify charge_id -> payment_id across moved endpoints emits RESPONSE_FIELD_RENAMED."""
    old_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Billing API", "version": "1.0.0"},
        "paths": {
            "/v1/charges": {
                "post": {
                    "operationId": "createCharge",
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "charge_id": {"type": "string"},
                                            "status": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    new_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Billing API", "version": "2.0.0"},
        "paths": {
            "/v2/payments": {
                "post": {
                    "operationId": "createCharge",
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "payment_id": {"type": "string"},
                                            "status": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    }
    changes = diff_openapi_specs(old_spec, new_spec)
    endpoint_moved = next(
        c for c in changes if c.change_type == ChangeType.ENDPOINT_REMOVED and c.new_value == "/v2/payments"
    )
    assert endpoint_moved.old_value == "/v1/charges"
    assert "payment_id" in endpoint_moved.summary

    renamed = next(c for c in changes if c.change_type == ChangeType.RESPONSE_FIELD_RENAMED)
    assert renamed.field_path == "payment_id"
    assert renamed.old_value == "charge_id"
    assert renamed.new_value == "payment_id"


