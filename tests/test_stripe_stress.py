"""Milestone 2A: Real Stripe Breaking-Version Stress Test Suite.

Validates PatchPR engine performance, cyclic graph traversal, non-breaking addition
immunity, AST call-site location, change filtering, 3-tier dependency ordering,
and sandbox verification against authentic Stripe-scale OpenAPI breaking versions.
"""

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from patchpr.cli import run_pipeline
from patchpr.differ import diff_openapi_specs, load_spec
from patchpr.locator import locate_affected_targets
from patchpr.models import BreakingChange, ChangeType, MigrationOutcome, MigrationResult, PatchBatch, PatchEdit
from patchpr.patcher import filter_changes, generate_patches, _file_patching_tier
from patchpr.verifier import verify_in_sandbox


STRIPE_V1_SPEC_PATH = "examples/stripe_demo/openapi_v1.json"
STRIPE_V2_SPEC_PATH = "examples/stripe_demo/openapi_v2.json"
STRIPE_CLIENT_REPO_PATH = "examples/stripe_demo/client_repo"


def test_stripe_cyclic_graph_stress_and_subsecond_performance():
    """Verify Stripe-scale cyclic graph diffing finishes in < 0.2s with zero RecursionErrors."""
    old_spec = load_spec(STRIPE_V1_SPEC_PATH)
    new_spec = load_spec(STRIPE_V2_SPEC_PATH)

    t0 = time.perf_counter()
    changes = diff_openapi_specs(old_spec, new_spec)
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.2, f"Stripe spec diff took {elapsed:.4f}s, expected < 0.2s"
    assert len(changes) == 8, f"Expected 8 breaking changes, got {len(changes)}"

    # Check key Stripe breaking changes
    change_types = {c.change_type for c in changes}
    assert ChangeType.REQUEST_FIELD_REMOVED in change_types
    assert ChangeType.RESPONSE_FIELD_TYPE_CHANGED in change_types

    # Parameter card removed in POST /v1/payment_intents
    pi_change = next(c for c in changes if c.path == "/v1/payment_intents" and c.method == "POST")
    assert pi_change.change_type == ChangeType.REQUEST_FIELD_REMOVED
    assert pi_change.field_path == "card"
    assert "target request fields:" in pi_change.summary
    assert "payment_method: string" in pi_change.summary

    # Parameter trial_from_plan removed in POST /v1/subscriptions
    sub_change = next(c for c in changes if c.path == "/v1/subscriptions" and c.method == "POST")
    assert sub_change.change_type == ChangeType.REQUEST_FIELD_REMOVED
    assert sub_change.field_path == "trial_from_plan"
    assert "trial_period_days: integer" in sub_change.summary

    # Response field total type changed in Invoice endpoints
    inv_post = next(c for c in changes if c.path == "/v1/invoices" and c.method == "POST")
    assert inv_post.change_type == ChangeType.RESPONSE_FIELD_TYPE_CHANGED
    assert inv_post.field_path == "total"
    assert inv_post.old_value == "integer"
    assert inv_post.new_value == "string"

    inv_get = next(c for c in changes if c.path == "/v1/invoices/{invoice}" and c.method == "GET")
    assert inv_get.change_type == ChangeType.RESPONSE_FIELD_TYPE_CHANGED
    assert inv_get.field_path == "total"


def test_stripe_non_breaking_additions_immunity():
    """Verify that Stripe non-breaking additions (new endpoints, optional params, optional schema props) produce zero false positives."""
    old_spec = load_spec(STRIPE_V1_SPEC_PATH)
    new_spec = load_spec(STRIPE_V2_SPEC_PATH)

    changes = diff_openapi_specs(old_spec, new_spec)

    # 1. New endpoint POST /v1/refunds must NOT be reported as breaking
    assert not any(c.path == "/v1/refunds" for c in changes)

    # 2. Added optional parameter return_url to /v1/payment_intents must NOT be reported as breaking
    assert not any("return_url" == c.field_path and c.change_type == ChangeType.REQUIRED_REQUEST_FIELD_ADDED for c in changes)

    # 3. Added optional Customer schema property preferred_locales must NOT be reported
    assert not any("preferred_locales" in (c.field_path or "") for c in changes)

    # 4. Added optional Subscription schema property description must NOT be reported
    assert not any("description" in (c.field_path or "") for c in changes)


def test_stripe_ast_call_site_location():
    """Verify Tree-sitter AST locates all affected client call sites and transitive service/test callers."""
    old_spec = load_spec(STRIPE_V1_SPEC_PATH)
    new_spec = load_spec(STRIPE_V2_SPEC_PATH)
    changes = diff_openapi_specs(old_spec, new_spec)

    repo_path = Path(STRIPE_CLIENT_REPO_PATH)
    targets = locate_affected_targets(repo_path, changes)

    assert len(targets) == 11, f"Expected 11 targets, found {len(targets)}"

    # Direct client methods
    direct_symbols = {t.symbol_name for t in targets if not t.is_caller_reference}
    assert "create_payment_intent" in direct_symbols
    assert "create_subscription" in direct_symbols
    assert "retrieve_invoice" in direct_symbols

    # Transitive service callers
    service_targets = [t for t in targets if t.file_path == "billing_service.py"]
    service_symbols = {t.symbol_name for t in service_targets}
    assert "process_order_payment" in service_symbols
    assert "start_membership" in service_symbols
    assert "fetch_invoice_amount" in service_symbols
    assert all(t.is_caller_reference for t in service_targets)

    # Test file callers
    test_targets = [t for t in targets if t.file_path == "test_billing.py"]
    test_symbols = {t.symbol_name for t in test_targets}
    assert "test_process_order_payment" in test_symbols
    assert "test_start_membership" in test_symbols
    assert "test_direct_client_payment_intent" in test_symbols
    assert "test_direct_client_subscription" in test_symbols
    assert "test_fetch_invoice_amount" in test_symbols


def test_stripe_filter_changes_relevance():
    """Verify filter_changes isolates only the 3 breaking changes affecting client call sites from the 8 total changes."""
    old_spec = load_spec(STRIPE_V1_SPEC_PATH)
    new_spec = load_spec(STRIPE_V2_SPEC_PATH)
    changes = diff_openapi_specs(old_spec, new_spec)

    repo_path = Path(STRIPE_CLIENT_REPO_PATH)
    targets = locate_affected_targets(repo_path, changes)

    filtered = filter_changes(changes, targets)
    assert len(filtered) == 3, f"Expected 3 filtered changes, got {len(filtered)}"

    paths = {(c.method, c.path, c.field_path) for c in filtered}
    assert ("POST", "/v1/payment_intents", "card") in paths
    assert ("POST", "/v1/subscriptions", "trial_from_plan") in paths
    # The client only calls GET /v1/invoices/{id}; that URL is not a POST /v1/invoices call site.
    assert ("POST", "/v1/invoices", "total") not in paths
    assert ("GET", "/v1/invoices/{invoice}", "total") in paths

    # Confirm unused charges and customer changes were filtered out
    assert not any(c.path == "/v1/charges" for c in filtered)
    assert not any(c.path == "/v1/customers" for c in filtered)


def test_stripe_patch_generation_and_3tier_dependency_ordering(monkeypatch):
    """Verify 3-tier dependency ordering: direct client is patched before service/test callers, with unified diffs injected."""
    old_spec = load_spec(STRIPE_V1_SPEC_PATH)
    new_spec = load_spec(STRIPE_V2_SPEC_PATH)
    changes = diff_openapi_specs(old_spec, new_spec)
    repo_path = Path(STRIPE_CLIENT_REPO_PATH)
    targets = locate_affected_targets(repo_path, changes)

    # Verify tiers
    tier_client = _file_patching_tier("stripe_client.py", [t for t in targets if t.file_path == "stripe_client.py"])
    tier_service = _file_patching_tier("billing_service.py", [t for t in targets if t.file_path == "billing_service.py"])
    tier_test = _file_patching_tier("test_billing.py", [t for t in targets if t.file_path == "test_billing.py"])

    assert tier_client == 1  # Direct client is Tier 1
    assert tier_service == 2  # Business caller is Tier 2
    assert tier_test == 2  # Test caller is Tier 2

    # Track prompt order
    prompt_order: list[str] = []

    def mock_client(prompt: str) -> PatchBatch:
        for fname in ("stripe_client.py", "billing_service.py", "test_billing.py"):
            if f"'{fname}'" in prompt:
                prompt_order.append(fname)
        return PatchBatch(edits=[])

    generate_patches(changes, targets, client=mock_client)
    assert prompt_order[0] == "stripe_client.py", "stripe_client.py must be patched first before callers"


def test_stripe_sandbox_verification_and_protection(tmp_path: Path):
    """Verify verify_in_sandbox applies edits in isolated sandbox and verifies tests without touching original repo."""
    working_repo = tmp_path / "stripe_client_repo"
    shutil.copytree(STRIPE_CLIENT_REPO_PATH, working_repo)

    original_client_code = (working_repo / "stripe_client.py").read_text(encoding="utf-8")

    edits = [
        PatchEdit(
            file_path="stripe_client.py",
            search_block=(
                "    def create_payment_intent(\n"
                "        self,\n"
                "        amount: int,\n"
                "        currency: str,\n"
                "        card: Optional[str] = None,\n"
                "        payment_method: Optional[str] = None,\n"
                "        customer: Optional[str] = None,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/payment_intents\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"amount\": amount,\n"
                "            \"currency\": currency,\n"
                "        }\n"
                "        if card:\n"
                "            payload[\"card\"] = card\n"
                "        if payment_method:\n"
                "            payload[\"payment_method\"] = payment_method"
            ),
            replace_block=(
                "    def create_payment_intent(\n"
                "        self,\n"
                "        amount: int,\n"
                "        currency: str,\n"
                "        payment_method: Optional[str] = None,\n"
                "        customer: Optional[str] = None,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/payment_intents\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"amount\": amount,\n"
                "            \"currency\": currency,\n"
                "        }\n"
                "        if payment_method:\n"
                "            payload[\"payment_method\"] = payment_method"
            ),
            rationale="Remove card and use payment_method",
        ),
        PatchEdit(
            file_path="stripe_client.py",
            search_block=(
                "    def create_subscription(\n"
                "        self,\n"
                "        customer: str,\n"
                "        price_id: str,\n"
                "        trial_from_plan: bool = True,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/subscriptions\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"customer\": customer,\n"
                "            \"items\": [{\"price\": price_id, \"quantity\": 1}],\n"
                "            \"trial_from_plan\": trial_from_plan,\n"
                "        }"
            ),
            replace_block=(
                "    def create_subscription(\n"
                "        self,\n"
                "        customer: str,\n"
                "        price_id: str,\n"
                "        trial_period_days: int = 14,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/subscriptions\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"customer\": customer,\n"
                "            \"items\": [{\"price\": price_id, \"quantity\": 1}],\n"
                "            \"trial_period_days\": trial_period_days,\n"
                "        }"
            ),
            rationale="Migrate trial_from_plan to trial_period_days",
        ),
        PatchEdit(
            file_path="billing_service.py",
            search_block=(
                "    def process_order_payment(self, order_total_cents: int, card_token: str) -> str:\n"
                "        \"\"\"Processes payment for an order using card token.\"\"\"\n"
                "        result = self.client.create_payment_intent(\n"
                "            amount=order_total_cents,\n"
                "            currency=\"usd\",\n"
                "            card=card_token,\n"
                "        )\n"
                "        return str(result[\"id\"])"
            ),
            replace_block=(
                "    def process_order_payment(self, order_total_cents: int, card_token: str) -> str:\n"
                "        \"\"\"Processes payment for an order using card token.\"\"\"\n"
                "        result = self.client.create_payment_intent(\n"
                "            amount=order_total_cents,\n"
                "            currency=\"usd\",\n"
                "            payment_method=card_token,\n"
                "        )\n"
                "        return str(result[\"id\"])"
            ),
            rationale="Update process_order_payment to pass payment_method",
        ),
        PatchEdit(
            file_path="billing_service.py",
            search_block=(
                "    def start_membership(self, customer_id: str, plan_price_id: str) -> Dict[str, Any]:\n"
                "        \"\"\"Subscribes customer to a membership with trial inherited from plan.\"\"\"\n"
                "        return self.client.create_subscription(\n"
                "            customer=customer_id,\n"
                "            price_id=plan_price_id,\n"
                "            trial_from_plan=True,\n"
                "        )"
            ),
            replace_block=(
                "    def start_membership(self, customer_id: str, plan_price_id: str) -> Dict[str, Any]:\n"
                "        \"\"\"Subscribes customer to a membership with trial inherited from plan.\"\"\"\n"
                "        return self.client.create_subscription(\n"
                "            customer=customer_id,\n"
                "            price_id=plan_price_id,\n"
                "            trial_period_days=14,\n"
                "        )"
            ),
            rationale="Update start_membership to pass trial_period_days",
        ),
        PatchEdit(
            file_path="test_billing.py",
            search_block=(
                "    intent = client.create_payment_intent(\n"
                "        amount=2500,\n"
                "        currency=\"usd\",\n"
                "        card=\"tok_mastercard\",\n"
                "        customer=\"cus_alpha\",\n"
                "    )"
            ),
            replace_block=(
                "    intent = client.create_payment_intent(\n"
                "        amount=2500,\n"
                "        currency=\"usd\",\n"
                "        payment_method=\"tok_mastercard\",\n"
                "        customer=\"cus_alpha\",\n"
                "    )"
            ),
            rationale="Update test_direct_client_payment_intent to payment_method",
        ),
        PatchEdit(
            file_path="test_billing.py",
            search_block=(
                "    sub = client.create_subscription(\n"
                "        customer=\"cus_beta\",\n"
                "        price_id=\"price_starter\",\n"
                "        trial_from_plan=True,\n"
                "    )"
            ),
            replace_block=(
                "    sub = client.create_subscription(\n"
                "        customer=\"cus_beta\",\n"
                "        price_id=\"price_starter\",\n"
                "        trial_period_days=14,\n"
                "    )"
            ),
            rationale="Update test_direct_client_subscription to trial_period_days",
        ),
    ]

    result = verify_in_sandbox(working_repo, edits)
    assert result.verification_passed is True
    assert len(result.edits_applied) == 6

    # Verify dry-run safety: original repo files must NOT have been modified
    assert (working_repo / "stripe_client.py").read_text(encoding="utf-8") == original_client_code


def test_stripe_cli_end_to_end_pipeline(tmp_path: Path):
    """Verify run_pipeline executes the full CLI engine flow from OpenAPI diff to verified patch application."""
    working_repo = tmp_path / "stripe_client_repo"
    shutil.copytree(STRIPE_CLIENT_REPO_PATH, working_repo)

    valid_edits = [
        PatchEdit(
            file_path="stripe_client.py",
            search_block=(
                "    def create_payment_intent(\n"
                "        self,\n"
                "        amount: int,\n"
                "        currency: str,\n"
                "        card: Optional[str] = None,\n"
                "        payment_method: Optional[str] = None,\n"
                "        customer: Optional[str] = None,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/payment_intents\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"amount\": amount,\n"
                "            \"currency\": currency,\n"
                "        }\n"
                "        if card:\n"
                "            payload[\"card\"] = card\n"
                "        if payment_method:\n"
                "            payload[\"payment_method\"] = payment_method"
            ),
            replace_block=(
                "    def create_payment_intent(\n"
                "        self,\n"
                "        amount: int,\n"
                "        currency: str,\n"
                "        payment_method: Optional[str] = None,\n"
                "        customer: Optional[str] = None,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/payment_intents\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"amount\": amount,\n"
                "            \"currency\": currency,\n"
                "        }\n"
                "        if payment_method:\n"
                "            payload[\"payment_method\"] = payment_method"
            ),
            rationale="Remove card and use payment_method",
        ),
        PatchEdit(
            file_path="stripe_client.py",
            search_block=(
                "    def create_subscription(\n"
                "        self,\n"
                "        customer: str,\n"
                "        price_id: str,\n"
                "        trial_from_plan: bool = True,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/subscriptions\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"customer\": customer,\n"
                "            \"items\": [{\"price\": price_id, \"quantity\": 1}],\n"
                "            \"trial_from_plan\": trial_from_plan,\n"
                "        }"
            ),
            replace_block=(
                "    def create_subscription(\n"
                "        self,\n"
                "        customer: str,\n"
                "        price_id: str,\n"
                "        trial_period_days: int = 14,\n"
                "    ) -> Dict[str, Any]:\n"
                "        url = f\"{self.base_url}/v1/subscriptions\"\n"
                "        payload: Dict[str, Any] = {\n"
                "            \"customer\": customer,\n"
                "            \"items\": [{\"price\": price_id, \"quantity\": 1}],\n"
                "            \"trial_period_days\": trial_period_days,\n"
                "        }"
            ),
            rationale="Migrate trial_from_plan to trial_period_days",
        ),
        PatchEdit(
            file_path="billing_service.py",
            search_block=(
                "    def process_order_payment(self, order_total_cents: int, card_token: str) -> str:\n"
                "        \"\"\"Processes payment for an order using card token.\"\"\"\n"
                "        result = self.client.create_payment_intent(\n"
                "            amount=order_total_cents,\n"
                "            currency=\"usd\",\n"
                "            card=card_token,\n"
                "        )\n"
                "        return str(result[\"id\"])"
            ),
            replace_block=(
                "    def process_order_payment(self, order_total_cents: int, card_token: str) -> str:\n"
                "        \"\"\"Processes payment for an order using card token.\"\"\"\n"
                "        result = self.client.create_payment_intent(\n"
                "            amount=order_total_cents,\n"
                "            currency=\"usd\",\n"
                "            payment_method=card_token,\n"
                "        )\n"
                "        return str(result[\"id\"])"
            ),
            rationale="Update process_order_payment to pass payment_method",
        ),
        PatchEdit(
            file_path="billing_service.py",
            search_block=(
                "    def start_membership(self, customer_id: str, plan_price_id: str) -> Dict[str, Any]:\n"
                "        \"\"\"Subscribes customer to a membership with trial inherited from plan.\"\"\"\n"
                "        return self.client.create_subscription(\n"
                "            customer=customer_id,\n"
                "            price_id=plan_price_id,\n"
                "            trial_from_plan=True,\n"
                "        )"
            ),
            replace_block=(
                "    def start_membership(self, customer_id: str, plan_price_id: str) -> Dict[str, Any]:\n"
                "        \"\"\"Subscribes customer to a membership with trial inherited from plan.\"\"\"\n"
                "        return self.client.create_subscription(\n"
                "            customer=customer_id,\n"
                "            price_id=plan_price_id,\n"
                "            trial_period_days=14,\n"
                "        )"
            ),
            rationale="Update start_membership to pass trial_period_days",
        ),
        PatchEdit(
            file_path="test_billing.py",
            search_block=(
                "    intent = client.create_payment_intent(\n"
                "        amount=2500,\n"
                "        currency=\"usd\",\n"
                "        card=\"tok_mastercard\",\n"
                "        customer=\"cus_alpha\",\n"
                "    )"
            ),
            replace_block=(
                "    intent = client.create_payment_intent(\n"
                "        amount=2500,\n"
                "        currency=\"usd\",\n"
                "        payment_method=\"tok_mastercard\",\n"
                "        customer=\"cus_alpha\",\n"
                "    )"
            ),
            rationale="Update test_direct_client_payment_intent to payment_method",
        ),
        PatchEdit(
            file_path="test_billing.py",
            search_block=(
                "    sub = client.create_subscription(\n"
                "        customer=\"cus_beta\",\n"
                "        price_id=\"price_starter\",\n"
                "        trial_from_plan=True,\n"
                "    )"
            ),
            replace_block=(
                "    sub = client.create_subscription(\n"
                "        customer=\"cus_beta\",\n"
                "        price_id=\"price_starter\",\n"
                "        trial_period_days=14,\n"
                "    )"
            ),
            rationale="Update test_direct_client_subscription to trial_period_days",
        ),
    ]

    # The six edits above leave the invoice `total` integer -> string change (located in
    # retrieve_invoice/fetch_invoice_amount) unaddressed. Before the change-coverage gate this
    # partial migration was reported VERIFIED; it must now require review and leave the repo alone.
    partial_repo = tmp_path / "stripe_client_repo_partial"
    shutil.copytree(STRIPE_CLIENT_REPO_PATH, partial_repo)
    partial = run_pipeline(
        old_spec_source=STRIPE_V1_SPEC_PATH,
        new_spec_source=STRIPE_V2_SPEC_PATH,
        repo_path=partial_repo,
        apply=True,
        client=lambda prompt: PatchBatch(edits=valid_edits),
    )
    assert partial.outcome == MigrationOutcome.NEEDS_REVIEW
    assert partial.verification_passed is False
    assert any(c.name == "incomplete_change_coverage" for c in partial.checks)
    assert "/v1/invoices" in partial.verification_output

    # Completing the migration: the client now returns the v2 string type for `total`
    # (fetch_invoice_amount already converts it with int()).
    complete_edits = [
        *valid_edits,
        PatchEdit(
            file_path="stripe_client.py",
            search_block='            "total": 4200,',
            replace_block='            "total": "4200",',
            rationale="Invoice total is a string in v2",
        ),
    ]

    def mock_patcher(prompt: str) -> PatchBatch:
        return PatchBatch(edits=complete_edits)

    res = run_pipeline(
        old_spec_source=STRIPE_V1_SPEC_PATH,
        new_spec_source=STRIPE_V2_SPEC_PATH,
        repo_path=working_repo,
        apply=True,
        client=mock_patcher,
    )

    assert res.verification_passed is True
    assert res.outcome == MigrationOutcome.VERIFIED
    assert len(res.edits_applied) == 7
    assert res.targets_found == 11

    # Verify that pytest passes directly on the applied working repo
    proc = subprocess.run(
        f"{subprocess.sys.executable} -m pytest",
        shell=True,
        cwd=working_repo,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"pytest failed on applied repo:\n{proc.stdout}\n{proc.stderr}"


def test_stripe_typescript_client_stress(tmp_path: Path):
    """Stress test TypeScript Stripe client: types definition, AST location, 3-tier ordering, and sandbox verification."""
    ts_repo = tmp_path / "stripe_ts_repo"
    ts_repo.mkdir()

    # Link node_modules from ts_demo so typescript is available
    demo_node_modules = Path("examples/ts_demo/client_repo/node_modules").resolve()
    if demo_node_modules.exists():
        (ts_repo / "node_modules").symlink_to(demo_node_modules)

    (ts_repo / "package.json").write_text(
        json.dumps({
            "name": "stripe-ts-client",
            "version": "1.0.0",
            "type": "module",
            "scripts": {
                "test": "node --experimental-strip-types --test tests/stripe.test.mjs"
            },
            "devDependencies": {"typescript": "^5.8.0"}
        }),
        encoding="utf-8",
    )
    (ts_repo / "tsconfig.json").write_text(
        json.dumps({
            "compilerOptions": {
                "target": "ES2022",
                "module": "NodeNext",
                "moduleResolution": "NodeNext",
                "allowImportingTsExtensions": True,
                "strict": True,
                "noEmit": True,
                "skipLibCheck": True
            },
            "include": ["src/**/*"]
        }),
        encoding="utf-8",
    )

    src_dir = ts_repo / "src"
    src_dir.mkdir()
    tests_dir = ts_repo / "tests"
    tests_dir.mkdir()

    (src_dir / "types.ts").write_text(
        "export interface CreatePaymentIntentRequest {\n"
        "  amount: number;\n"
        "  currency: string;\n"
        "  card?: string;\n"
        "  payment_method?: string;\n"
        "}\n\n"
        "export interface PaymentIntentResponse {\n"
        "  id: string;\n"
        "  status: string;\n"
        "}\n",
        encoding="utf-8",
    )

    (src_dir / "stripeClient.ts").write_text(
        'import type { CreatePaymentIntentRequest, PaymentIntentResponse } from "./types.ts";\n\n'
        "export class StripeClient {\n"
        '  private baseUrl = "https://api.stripe.com";\n\n'
        "  async createPaymentIntent(req: CreatePaymentIntentRequest): Promise<PaymentIntentResponse> {\n"
        '    const url = `${this.baseUrl}/v1/payment_intents`;\n'
        "    const payload: Record<string, unknown> = {\n"
        "      amount: req.amount,\n"
        "      currency: req.currency,\n"
        "    };\n"
        "    if (req.card) {\n"
        "      payload.card = req.card;\n"
        "    }\n"
        "    if (req.payment_method) {\n"
        "      payload.payment_method = req.payment_method;\n"
        "    }\n"
        '    return { id: "pi_ts_123", status: "requires_confirmation" };\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    (src_dir / "checkout.ts").write_text(
        'import { StripeClient } from "./stripeClient.ts";\n\n'
        "export class CheckoutService {\n"
        "  private client: StripeClient;\n\n"
        "  constructor(client: StripeClient = new StripeClient()) {\n"
        "    this.client = client;\n"
        "  }\n\n"
        "  async charge(amount: number, card: string): Promise<string> {\n"
        "    const res = await this.client.createPaymentIntent({\n"
        "      amount,\n"
        '      currency: "usd",\n'
        "      card,\n"
        "    });\n"
        "    return res.id;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    (tests_dir / "stripe.test.mjs").write_text(
        'import test from "node:test";\n'
        'import assert from "node:assert/strict";\n'
        'import { CheckoutService } from "../src/checkout.ts";\n\n'
        'test("charges via checkout service", async () => {\n'
        "  const service = new CheckoutService();\n"
        '  const id = await service.charge(3000, "tok_ts_visa");\n'
        '  assert.equal(id, "pi_ts_123");\n'
        "});\n",
        encoding="utf-8",
    )

    # Verify baseline passes test
    init_test = subprocess.run("npm test", shell=True, cwd=ts_repo, capture_output=True, text=True)
    assert init_test.returncode == 0, f"TypeScript baseline test failed: {init_test.stderr}\n{init_test.stdout}"

    # Diff and locate
    old_spec = load_spec(STRIPE_V1_SPEC_PATH)
    new_spec = load_spec(STRIPE_V2_SPEC_PATH)
    changes = diff_openapi_specs(old_spec, new_spec)
    targets = locate_affected_targets(ts_repo, changes)

    # Sibling interface and 3 tiers
    tier_types = _file_patching_tier("src/types.ts", [t for t in targets if t.file_path == "src/types.ts"])
    tier_client = _file_patching_tier("src/stripeClient.ts", [t for t in targets if t.file_path == "src/stripeClient.ts"])
    tier_checkout = _file_patching_tier("src/checkout.ts", [t for t in targets if t.file_path == "src/checkout.ts"])

    assert tier_types == 0  # Tier 0: Type definition
    assert tier_client == 1  # Tier 1: Direct client
    assert tier_checkout == 2  # Tier 2: Higher caller

    ts_edits = [
        PatchEdit(
            file_path="src/types.ts",
            search_block=(
                "export interface CreatePaymentIntentRequest {\n"
                "  amount: number;\n"
                "  currency: string;\n"
                "  card?: string;\n"
                "  payment_method?: string;\n"
                "}"
            ),
            replace_block=(
                "export interface CreatePaymentIntentRequest {\n"
                "  amount: number;\n"
                "  currency: string;\n"
                "  payment_method?: string;\n"
                "}"
            ),
            rationale="Update TS request interface to v2 contract",
        ),
        PatchEdit(
            file_path="src/stripeClient.ts",
            search_block=(
                "    if (req.card) {\n"
                "      payload.card = req.card;\n"
                "    }\n"
                "    if (req.payment_method) {\n"
                "      payload.payment_method = req.payment_method;\n"
                "    }"
            ),
            replace_block=(
                "    if (req.payment_method) {\n"
                "      payload.payment_method = req.payment_method;\n"
                "    }"
            ),
            rationale="Update TS stripeClient payload",
        ),
        PatchEdit(
            file_path="src/checkout.ts",
            search_block=(
                "    const res = await this.client.createPaymentIntent({\n"
                "      amount,\n"
                '      currency: "usd",\n'
                "      card,\n"
                "    });"
            ),
            replace_block=(
                "    const res = await this.client.createPaymentIntent({\n"
                "      amount,\n"
                '      currency: "usd",\n'
                "      payment_method: card,\n"
                "    });"
            ),
            rationale="Update TS checkout caller to payment_method",
        ),
    ]

    def mock_ts_patcher(prompt: str) -> PatchBatch:
        return PatchBatch(edits=ts_edits)

    res = run_pipeline(
        old_spec_source=STRIPE_V1_SPEC_PATH,
        new_spec_source=STRIPE_V2_SPEC_PATH,
        repo_path=ts_repo,
        apply=True,
        client=mock_ts_patcher,
    )

    assert res.verification_passed is True
    assert len(res.edits_applied) == 3

    # Direct tsc typecheck (when node_modules is installed) and npm test on applied repo
    if (ts_repo / "node_modules/.bin/tsc").exists():
        tsc_proc = subprocess.run("./node_modules/.bin/tsc --noEmit", shell=True, cwd=ts_repo, capture_output=True, text=True)
        assert tsc_proc.returncode == 0, f"TypeScript compiler failed on applied repo: {tsc_proc.stderr}"

    test_proc = subprocess.run("npm test", shell=True, cwd=ts_repo, capture_output=True, text=True)
    assert test_proc.returncode == 0, f"TypeScript test failed on applied repo: {test_proc.stderr}"
