from client import PaymentClient


def process_order(customer_email: str, dollar_amount: float) -> str:
    """Processes customer checkout order and returns the transaction ID."""
    gateway = PaymentClient()
    result = gateway.create_charge(
        payer=customer_email,
        amount=dollar_amount,
        currency="USD",
    )
    return result["charge_id"]
