import json
import httpx
import pytest

from checkout import process_order


def test_process_order_v2(monkeypatch):
    """Verifies that checkout calls the v2 charge endpoint conforming to openapi_v2.json."""
    captured_requests = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)

        # Validate path
        if request.url.path != "/v2/payments":
            return httpx.Response(404, json={"error": f"Endpoint not found: {request.url.path}"})

        body = json.loads(request.content)

        # Validate v2 schema
        if "amount" in body:
            return httpx.Response(400, json={"error": "Field 'amount' removed, use 'amount_cents'"})
        if not body.get("payer"):
            return httpx.Response(400, json={"error": "Required field 'payer' missing"})
        if not isinstance(body.get("amount_cents"), int):
            return httpx.Response(400, json={"error": "Field 'amount_cents' must be an integer in cents"})
        if not body.get("idempotency_key"):
            return httpx.Response(400, json={"error": "Required field 'idempotency_key' missing"})

        return httpx.Response(
            200,
            json={
                "charge_id": "ch_987654321",
                "status": "succeeded",
            },
        )

    orig_client_cls = httpx.Client
    transport = httpx.MockTransport(mock_handler)
    monkeypatch.setattr(
        "httpx.Client",
        lambda *args, **kwargs: orig_client_cls(*args, transport=transport, **kwargs),
    )

    charge_id = process_order("alice@example.com", 49.99)
    assert charge_id == "ch_987654321"

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.url.path == "/v2/payments"
    data = json.loads(req.content)
    assert data["payer"] == "alice@example.com"
    assert data["amount_cents"] == 4999
    assert data["currency"] == "USD"
    assert "idempotency_key" in data
