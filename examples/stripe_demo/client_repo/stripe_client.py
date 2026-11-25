import json
from typing import Any, Dict, Optional


class StripeClient:
    """Python client for interacting with Stripe payments and subscriptions."""

    def __init__(self, base_url: str = "https://api.stripe.com"):
        self.base_url = base_url

    def create_payment_intent(
        self,
        amount: int,
        currency: str,
        card: Optional[str] = None,
        payment_method: Optional[str] = None,
        customer: Optional[str] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}/v1/payment_intents"
        payload: Dict[str, Any] = {
            "amount": amount,
            "currency": currency,
        }
        if card:
            payload["card"] = card
        if payment_method:
            payload["payment_method"] = payment_method
        if customer:
            payload["customer"] = customer

        # Simulated response from Stripe POST /v1/payment_intents
        return {
            "id": "pi_simulated_987",
            "amount": amount,
            "currency": currency,
            "status": "requires_confirmation",
            "customer": customer,
        }

    def create_subscription(
        self,
        customer: str,
        price_id: str,
        trial_from_plan: bool = True,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}/v1/subscriptions"
        payload: Dict[str, Any] = {
            "customer": customer,
            "items": [{"price": price_id, "quantity": 1}],
            "trial_from_plan": trial_from_plan,
        }

        # Simulated response from Stripe POST /v1/subscriptions
        return {
            "id": "sub_simulated_456",
            "customer": customer,
            "status": "trialing",
        }

    def retrieve_invoice(self, invoice_id: str) -> Dict[str, Any]:
        url = f"{self.base_url}/v1/invoices/{invoice_id}"
        return {
            "id": invoice_id,
            "total": 4200,
            "currency": "usd",
            "status": "paid",
        }
