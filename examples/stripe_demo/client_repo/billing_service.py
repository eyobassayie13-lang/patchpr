from typing import Any, Dict, Optional
from stripe_client import StripeClient


class BillingService:
    """High-level billing manager orchestrating charges and subscriptions."""

    def __init__(self, client: Optional[StripeClient] = None):
        self.client = client or StripeClient()

    def process_order_payment(self, order_total_cents: int, card_token: str) -> str:
        """Processes payment for an order using card token."""
        result = self.client.create_payment_intent(
            amount=order_total_cents,
            currency="usd",
            card=card_token,
        )
        return str(result["id"])

    def start_membership(self, customer_id: str, plan_price_id: str) -> Dict[str, Any]:
        """Subscribes customer to a membership with trial inherited from plan."""
        return self.client.create_subscription(
            customer=customer_id,
            price_id=plan_price_id,
            trial_from_plan=True,
        )

    def fetch_invoice_amount(self, invoice_id: str) -> int:
        """Fetches total amount due on invoice."""
        inv = self.client.retrieve_invoice(invoice_id=invoice_id)
        return int(inv["total"])
