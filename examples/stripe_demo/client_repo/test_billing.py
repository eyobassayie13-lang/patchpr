import pytest
from billing_service import BillingService
from stripe_client import StripeClient


def test_process_order_payment():
    service = BillingService()
    intent_id = service.process_order_payment(order_total_cents=5000, card_token="tok_visa")
    assert intent_id == "pi_simulated_987"


def test_start_membership():
    service = BillingService()
    sub = service.start_membership(customer_id="cus_premium_1", plan_price_id="price_monthly_vip")
    assert sub["id"] == "sub_simulated_456"
    assert sub["status"] == "trialing"


def test_direct_client_payment_intent():
    client = StripeClient()
    intent = client.create_payment_intent(
        amount=2500,
        currency="usd",
        card="tok_mastercard",
        customer="cus_alpha",
    )
    assert intent["status"] == "requires_confirmation"
    assert intent["amount"] == 2500


def test_direct_client_subscription():
    client = StripeClient()
    sub = client.create_subscription(
        customer="cus_beta",
        price_id="price_starter",
        trial_from_plan=True,
    )
    assert sub["customer"] == "cus_beta"
    assert sub["status"] == "trialing"


def test_fetch_invoice_amount():
    service = BillingService()
    total = service.fetch_invoice_amount("inv_test_999")
    assert total == 4200
