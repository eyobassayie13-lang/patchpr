"""Phase 4 regression tests: differ strictness, locator accuracy, JavaScript support, prompt hygiene.

Each scenario was reproduced on 5c4c198 during verification:
- inferred endpoint moves (GET /users -> /invoices) and field renames (email -> email_verified)
  were auto-accepted (requires_review=False);
- the locator traced a wrapper named `get` into unrelated `cfg.get(...)` calls, ignored .js files,
  missed URLs held in constants or built as BASE + '/charges' (NO_IMPACT, exit 0), and flagged
  any class with a matching attribute name (e.g. RetryPolicy) as a data model;
- the patch prompt contained identifiers from the demo fixtures for unrelated repositories.
"""

from pathlib import Path
import textwrap

import pytest

from patchpr.differ import diff_openapi_specs
from patchpr.locator import locate_affected_targets
from patchpr.models import BreakingChange, ChangeType, CodeTarget, MigrationOutcome
from patchpr.patcher import _build_prompt_for_file


def _spec(paths: dict, schemas: dict | None = None) -> dict:
    spec = {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths}
    if schemas:
        spec["components"] = {"schemas": schemas}
    return spec


def _op(op_id: str | None = None, **extra) -> dict:
    op = {"responses": {"200": {"description": "OK"}}, **extra}
    if op_id:
        op["operationId"] = op_id
    return op


# --- differ ---------------------------------------------------------------------------------------
def test_single_candidate_move_without_operation_id_requires_review():
    changes = diff_openapi_specs(_spec({"/users": {"get": _op()}}), _spec({"/invoices": {"get": _op()}}))
    moves = [c for c in changes if c.change_type == ChangeType.ENDPOINT_REMOVED]
    assert len(moves) == 1 and moves[0].new_value == "/invoices"
    assert moves[0].requires_review is True
    assert "requires review" in moves[0].summary


def test_similarity_move_requires_review_but_operation_id_move_does_not():
    old = _spec({"/v1/charges": {"post": _op()}, "/v1/refunds": {"post": _op("refund")}})
    new = _spec({"/v2/charges": {"post": _op()}, "/v2/other": {"post": _op()}, "/v2/refunds": {"post": _op("refund")}})
    by_path = {c.path: c for c in diff_openapi_specs(old, new) if c.change_type == ChangeType.ENDPOINT_REMOVED}
    assert by_path["/v1/charges"].new_value == "/v2/charges" and by_path["/v1/charges"].requires_review
    assert by_path["/v1/refunds"].new_value == "/v2/refunds" and not by_path["/v1/refunds"].requires_review


def test_changes_derived_from_an_inferred_move_require_review():
    body = lambda props: {"content": {"application/json": {"schema": {"type": "object", "properties": props}}}}  # noqa: E731
    old = _spec({"/v1/pay": {"post": _op(requestBody=body({"amount": {"type": "number"}}))}})
    new = _spec({"/v2/pay": {"post": _op(requestBody=body({"amount": {"type": "integer"}}))}})
    changes = diff_openapi_specs(old, new)
    assert any(c.change_type == ChangeType.REQUEST_FIELD_TYPE_CHANGED for c in changes)
    assert all(c.requires_review for c in changes)

    # Same contract change behind a deterministic (operationId) move: auto-migratable.
    old = _spec({"/v1/pay": {"post": _op("pay", requestBody=body({"amount": {"type": "number"}}))}})
    new = _spec({"/v2/pay": {"post": _op("pay", requestBody=body({"amount": {"type": "integer"}}))}})
    assert not any(c.requires_review for c in diff_openapi_specs(old, new))


def test_method_change_requires_review_unless_operation_id_matches():
    inferred = diff_openapi_specs(_spec({"/x": {"get": _op()}}), _spec({"/x": {"post": _op()}}))
    confirmed = diff_openapi_specs(_spec({"/x": {"get": _op("op")}}), _spec({"/x": {"post": _op("op")}}))
    assert [c.requires_review for c in inferred if c.change_type == ChangeType.ENDPOINT_METHOD_CHANGED] == [True]
    assert [c.requires_review for c in confirmed if c.change_type == ChangeType.ENDPOINT_METHOD_CHANGED] == [False]


def test_inferred_field_rename_requires_review_and_plain_removal_does_not():
    resp = lambda props: {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object", "properties": props}}}}}  # noqa: E731
    old = _spec({"/u": {"get": {"responses": resp({"email": {"type": "string"}, "age": {"type": "integer"}})}}})
    new = _spec({"/u": {"get": {"responses": resp({"email_verified": {"type": "string"}})}}})
    changes = diff_openapi_specs(old, new)
    rename = [c for c in changes if c.change_type == ChangeType.RESPONSE_FIELD_RENAMED]
    removed = [c for c in changes if c.change_type == ChangeType.RESPONSE_FIELD_REMOVED]
    assert rename and all(c.requires_review for c in rename)
    assert "inferred rename" in rename[0].summary
    assert removed and not any(c.requires_review for c in removed)


LIVE_DEMO = Path(__file__).resolve().parent.parent / "examples" / "live_demo"


def test_inferred_move_is_needs_review_under_strict_policy(tmp_path: Path):
    """The live_demo move with a different operationId (createCharge -> createPayment) has no
    deterministic match: every change derived from it needs human review. The migration is still
    attempted and verified (so the runner can open a draft PR), but even with passing checks the
    outcome stays NEEDS_REVIEW and nothing is written to the repo, even with apply=True."""
    import json
    import shutil

    from patchpr.integrations.github.runner import (
        _draft_eligible,
        _needs_review_only_for_flagged_changes,
    )
    from patchpr.models import PatchBatch, PatchEdit
    from patchpr.pipeline import run_pipeline

    repo = tmp_path / "repo"
    shutil.copytree(LIVE_DEMO / "client_repo", repo, ignore=shutil.ignore_patterns("__pycache__"))
    original_client = (repo / "client.py").read_text(encoding="utf-8")
    inferred = json.loads((LIVE_DEMO / "openapi_v2.json").read_text(encoding="utf-8"))
    inferred["paths"]["/v2/payments"]["post"]["operationId"] = "createPayment"
    new_spec = tmp_path / "openapi_v2_inferred.json"
    new_spec.write_text(json.dumps(inferred), encoding="utf-8")
    migration = PatchEdit(
        file_path="client.py",
        search_block='        url = f"{self.base_url}/v1/charges"\n'
                     '        payload = {\n'
                     '            "payer": payer,\n'
                     '            "amount": amount,\n',
        replace_block='        url = f"{self.base_url}/v2/payments"\n'
                      '        payload = {\n'
                      '            "idempotency_key": f"{payer}-{amount}",\n'
                      '            "payer": payer,\n'
                      '            "amount_cents": round(amount * 100),\n',
    )
    prompts: list[str] = []

    def fake_model(prompt: str) -> PatchBatch:
        prompts.append(prompt)
        return PatchBatch(edits=[migration] if "update 'client.py'" in prompt else [])

    result = run_pipeline(LIVE_DEMO / "openapi_v1.json", new_spec, repo, apply=True, sandbox_mode="local",
                          client=fake_model)
    assert result.changes and all(c.requires_review for c in result.changes)
    assert prompts  # concrete review-flagged changes are now attempted
    assert result.edits_applied and result.checks and all(c.status == "passed" for c in result.checks)
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW and not result.verification_passed
    assert _needs_review_only_for_flagged_changes(result) and _draft_eligible(result, "requires_review")
    assert (repo / "client.py").read_text(encoding="utf-8") == original_client


def test_live_demo_is_an_unattended_breaking_change(tmp_path: Path):
    """E-1: live_demo is a deterministic breaking change (same operationId, no inferred renames),
    so it can reach a PR unattended, and its client test fails until the client is migrated."""
    import shutil
    import subprocess
    import sys

    from patchpr.differ import diff_openapi_specs, load_spec_with_sha256

    old, _ = load_spec_with_sha256(LIVE_DEMO / "openapi_v1.json")
    new, _ = load_spec_with_sha256(LIVE_DEMO / "openapi_v2.json")
    changes = diff_openapi_specs(old, new)
    assert changes and not any(c.requires_review for c in changes)
    assert {c.change_type for c in changes} == {
        ChangeType.ENDPOINT_REMOVED, ChangeType.REQUEST_FIELD_REMOVED, ChangeType.REQUIRED_REQUEST_FIELD_ADDED,
    }

    repo = tmp_path / "client"
    shutil.copytree(LIVE_DEMO / "client_repo", repo, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    v1 = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=repo,
                        capture_output=True, text=True, timeout=120, check=False)
    assert v1.returncode == 1, v1.stdout[-500:]  # the v1 client fails the v2 contract test


# --- locator --------------------------------------------------------------------------------------
CHARGES = [BreakingChange(change_type=ChangeType.ENDPOINT_REMOVED, method="POST", path="/v1/charges", summary="removed")]


def _write(repo: Path, files: dict[str, str]) -> Path:
    for rel, src in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(src), encoding="utf-8")
    return repo


def _targets(repo: Path, changes=CHARGES) -> set[tuple[str, str | None]]:
    return {(t.file_path, t.symbol_name) for t in locate_affected_targets(repo, changes)}


def test_wrapper_named_get_is_not_traced_into_unrelated_method_calls(tmp_path: Path):
    repo = _write(tmp_path, {
        "api.py": """
            import requests
            def get(payload):
                return requests.post("https://api.example.com/v1/charges", json=payload)
        """,
        "config_loader.py": """
            def load_timeout(cfg):
                return cfg.get("timeout")
        """,
        "billing.py": """
            import api
            from api import get
            def charge(p):
                return api.get(p)
            def charge_direct(p):
                return get(p)
        """,
    })
    found = _targets(repo)
    assert ("config_loader.py", "load_timeout") not in found
    assert {("api.py", "get"), ("billing.py", "charge"), ("billing.py", "charge_direct")} <= found


def test_calls_through_aliased_imports_are_traced(tmp_path: Path):
    """L-1 (Staging Milestone 2): call sites reached through renamed imports are located."""
    repo = _write(tmp_path, {
        "api.py": """
            import requests
            def create_charge(payload):
                return requests.post("https://api.example.com/v1/charges", json=payload)
        """,
        "via_module_alias.py": """
            import api as gateway
            def pay(p):
                return gateway.create_charge(p)
        """,
        "via_name_alias.py": """
            from api import create_charge as charge
            def pay(p):
                return charge(p)
        """,
        "unrelated_alias.py": """
            from json import loads as charge
            def parse(text):
                return charge(text)
        """,
        "src/client.ts": """
            export function createCharge(p: unknown) {
              return fetch("https://api.example.com/v1/charges", { method: "POST", body: JSON.stringify(p) });
            }
        """,
        "src/use.ts": """
            import { createCharge as charge } from "./client";
            export function pay(p: unknown) { return charge(p); }
        """,
    })
    found = _targets(repo)
    assert {
        ("via_module_alias.py", "pay"), ("via_name_alias.py", "pay"), ("src/use.ts", "pay"),
    } <= found
    assert ("unrelated_alias.py", "parse") not in found  # alias of a name that is not traced


def test_method_calls_still_traced(tmp_path: Path):
    repo = _write(tmp_path, {
        "client.py": """
            class Client:
                def create_charge(self, p):
                    return self.http.post("/v1/charges", json=p)
        """,
        "service.py": """
            def checkout(client, p):
                return client.create_charge(p)
        """,
    })
    assert ("service.py", "checkout") in _targets(repo)


def test_javascript_files_are_parsed_and_traced(tmp_path: Path):
    repo = _write(tmp_path, {
        "src/api.js": """
            const BASE = "https://api.example.com/v1";
            export async function createCharge(body) {
              return fetch(BASE + "/charges", { method: "POST", body: JSON.stringify(body) });
            }
        """,
        "src/Checkout.jsx": """
            import { createCharge } from "./api";
            export function Checkout({ amount }) {
              const onPay = () => createCharge({ amount });
              return <button onClick={onPay}>Pay</button>;
            }
        """,
        "src/legacy.cjs": """
            const api = require("./api");
            function payLegacy(a) { return api.createCharge({ a }); }
            module.exports = { payLegacy };
        """,
        "src/esm.mjs": """
            export const charge = (b) => fetch(`https://api.example.com/v1/charges`, { body: b });
        """,
    })
    targets = locate_affected_targets(repo, CHARGES)
    found = {(t.file_path, t.symbol_name) for t in targets}
    assert {("src/api.js", "createCharge"), ("src/legacy.cjs", "payLegacy"), ("src/esm.mjs", "charge")} <= found
    assert any(t.file_path == "src/Checkout.jsx" for t in targets)
    assert {t.language for t in targets} == {"javascript"}


def test_url_constants_are_traced_to_their_users(tmp_path: Path):
    repo = _write(tmp_path, {
        "constants.py": 'CHARGES_URL = "https://api.example.com/v1/charges"\n',
        "client.py": """
            import requests
            import constants
            from constants import CHARGES_URL
            def create(p):
                return requests.post(CHARGES_URL, json=p)
            def create_qualified(p):
                return requests.post(constants.CHARGES_URL, json=p)
            def unrelated():
                return 1
        """,
        "web/urls.ts": 'export const CHARGES = "/v1/charges";\n',
        "web/client.ts": """
            import { CHARGES } from "./urls";
            export function pay(b: unknown) { return fetch(CHARGES, { method: "POST" }); }
        """,
    })
    found = _targets(repo)
    assert {("client.py", "create"), ("client.py", "create_qualified"), ("web/client.ts", "pay")} <= found
    assert ("client.py", "unrelated") not in found


def test_string_concatenation_and_interpolation_are_resolved(tmp_path: Path):
    repo = _write(tmp_path, {
        "a.py": """
            import os, requests
            BASE = "https://api.example.com"
            V1 = BASE + "/v1"
            def concat(p):
                return requests.post(BASE + "/v1/charges", json=p)
            def nested(p):
                return requests.post(V1 + "/charges", json=p)
            def fstring(p):
                return requests.post(f"{V1}/charges", json=p)
            def unknown_base(p):
                return requests.post(os.environ["BASE"] + "/charges", json=p)
        """,
        "b.ts": """
            const BASE = "https://api.example.com/v1";
            export function tpl(b: unknown) { return fetch(`${BASE}/charges`, { body: b as any }); }
        """,
    })
    found = _targets(repo)
    assert {("a.py", "concat"), ("a.py", "nested"), ("a.py", "fstring"), ("b.ts", "tpl")} <= found
    assert ("a.py", "unknown_base") not in found  # never guess an unknown base URL


def test_concatenated_url_no_longer_reports_no_impact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from patchpr.pipeline import run_pipeline

    repo = _write(tmp_path / "repo", {
        "client.py": """
            import requests
            BASE = "https://api.example.com/v1"
            def create_charge(p):
                return requests.post(BASE + "/charges", json=p)
        """,
    })
    old = _spec({"/v1/charges": {"post": _op()}})
    new = _spec({})
    monkeypatch.setattr("patchpr.pipeline.generate_patches", lambda *a, **kw: [])
    result = run_pipeline(old, new, repo, sandbox_mode="local")
    assert result.outcome != MigrationOutcome.NO_IMPACT
    assert result.targets_found >= 1


def test_only_real_data_models_are_model_targets(tmp_path: Path):
    field_change = [BreakingChange(change_type=ChangeType.RESPONSE_FIELD_REMOVED, method="GET", path="/p",
                                   field_path="timeout", old_value="timeout", summary="removed")]
    repo = _write(tmp_path, {
        "models.py": """
            from dataclasses import dataclass
            from pydantic import BaseModel
            class RetryPolicy:
                timeout = 30
                attempts = 3
            class Payment(BaseModel):
                timeout: int = 0
            @dataclass
            class Settings:
                timeout: int = 5
        """,
    })
    found = _targets(repo, field_change)
    assert ("models.py", "RetryPolicy") not in found
    assert {("models.py", "Payment"), ("models.py", "Settings")} <= found


# --- prompt ---------------------------------------------------------------------------------------
DEMO_IDENTIFIERS = ("checkout.py", "aiClient.ts", "service.ts", "idempotency_key", "round(amount * 100)",
                    "round(dollar_amount", "output_text", "4200", "metadata.user_id", "user_id", "19.99")


def test_prompt_contains_no_demo_fixture_identifiers():
    change = BreakingChange(change_type=ChangeType.REQUEST_FIELD_REMOVED, method="POST", path="/v3/orders",
                            field_path="sku", old_value="sku", summary="Request field 'sku' was removed")
    target = CodeTarget(file_path="shop/orders_api.py", language="python", symbol_name="place_order",
                        start_line=1, end_line=2, imports_header="",
                        snippet="def place_order(sku):\n    return post('/v3/orders', {'sku': sku})\n",
                        matched_changes=[change])
    prompt = _build_prompt_for_file("shop/orders_api.py", [target], [change])
    leaked = [ident for ident in DEMO_IDENTIFIERS if ident in prompt]
    assert leaked == []
    assert "TARGET ENDPOINT SCHEMAS" in prompt or "BREAKING CHANGES TO ADDRESS" in prompt
