import httpx


class PaymentClient:
    """Payment Gateway API Client."""

    def __init__(self, base_url: str = "https://api.gateway.com"):
        self.base_url = base_url

    def create_charge(self, payer: str, amount: float, currency: str = "USD") -> dict:
        url = f"{self.base_url}/v1/charges"
        payload = {
            "payer": payer,
            "amount": amount,
            "currency": currency,
        }
        with httpx.Client() as client:
            response = client.post(url, json=payload)
            response.raise_for_status()
            data = response.json()
            return {
                "charge_id": data["charge_id"],
                "status": data["status"],
            }
