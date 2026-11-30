"""Tests for deterministic AI patch safety policies (budgets, forbidden paths, AST bounds, test guards)."""

from pathlib import Path

from patchpr.models import (
    BreakingChange,
    ChangeType,
    CodeTarget,
    MigrationOutcome,
    PatchEdit,
)
from patchpr.patcher import apply_edits_safely, validate_patch_policy
from patchpr.verifier import verify_in_sandbox


def test_policy_rejects_edit_outside_target_line_span_in_same_file(tmp_path: Path):
    """An edit touching an unrelated helper outside CodeTarget span (+/- 5) is rejected."""
    client_py = tmp_path / "client.py"
    # Imports lines 1-2, helper lines 5-7, filler lines 8-22, target function lines 23-26
    filler = "\n".join(f"# spacer line {i}" for i in range(15))
    client_py.write_text(
        "import os\n"
        "import requests\n\n"
        "def unrelated_helper():\n"
        "    return 'touch_me_not'\n\n"
        f"{filler}\n\n"
        "def fetch_orders():\n"
        "    return requests.get('https://api.example.com/v1/orders')\n",
        encoding="utf-8",
    )

    content_lines = client_py.read_text(encoding="utf-8").splitlines()
    target_start = next(i + 1 for i, l in enumerate(content_lines) if l.startswith("def fetch_orders"))
    target_end = len(content_lines)

    target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="fetch_orders",
        start_line=target_start,
        end_line=target_end,
        imports_header="import os\nimport requests",
        snippet="def fetch_orders():\n    return requests.get('https://api.example.com/v1/orders')",
    )

    unrelated_edit = PatchEdit(
        file_path="client.py",
        search_block="    return 'touch_me_not'",
        replace_block="    return 'compromised'",
        rationale="Mutate unrelated helper",
    )

    errs: list[str] = []
    applied = apply_edits_safely(tmp_path, [unrelated_edit], strict=False, errors=errs, targets=[target])
    assert applied == []
    assert len(errs) == 1
    assert "[POLICY VIOLATION]" in errs[0]
    assert "unrelated" in client_py.read_text(encoding="utf-8") and "touch_me_not" in client_py.read_text(encoding="utf-8")


def test_policy_rejects_test_assertion_weakening_or_deletion(tmp_path: Path):
    """Test edits deleting assertions, lowering assertion count, or substituting pass/assert True are rejected."""
    test_file = tmp_path / "test_billing.py"
    test_file.write_text(
        "from client import charge\n\n"
        "def test_charge():\n"
        "    res = charge(100)\n"
        "    assert res['status'] == 'ok'\n"
        "    assert res['amount'] == 100\n",
        encoding="utf-8",
    )
    ts_test_file = tmp_path / "billing.test.ts"
    ts_test_file.write_text(
        "test('charge', () => {\n"
        "  expect(charge(100)).toBe(100);\n"
        "});\n",
        encoding="utf-8",
    )

    targets = [
        CodeTarget(
            file_path="test_billing.py",
            language="python",
            symbol_name="test_charge",
            start_line=3,
            end_line=6,
            imports_header="from client import charge",
            snippet=test_file.read_text(encoding="utf-8"),
        ),
        CodeTarget(
            file_path="billing.test.ts",
            language="typescript",
            symbol_name="charge",
            start_line=1,
            end_line=3,
            imports_header="",
            snippet=ts_test_file.read_text(encoding="utf-8"),
        ),
    ]

    bad_delete = PatchEdit(
        file_path="test_billing.py",
        search_block="    assert res['status'] == 'ok'\n    assert res['amount'] == 100",
        replace_block="    pass",
    )
    bad_assert_true = PatchEdit(
        file_path="test_billing.py",
        search_block="    assert res['amount'] == 100",
        replace_block="    assert True",
    )
    bad_ts_expect = PatchEdit(
        file_path="billing.test.ts",
        search_block="  expect(charge(100)).toBe(100);",
        replace_block="  charge(100);",
    )

    for bad_edit in (bad_delete, bad_assert_true, bad_ts_expect):
        errs: list[str] = []
        applied = apply_edits_safely(tmp_path, [bad_edit], errors=errs, targets=targets)
        assert applied == []
        assert len(errs) == 1
        assert "[POLICY VIOLATION]" in errs[0]


def test_policy_rejects_forbidden_files_non_targets_and_budgets(tmp_path: Path):
    """Forbidden paths (.github, lockfiles, Dockerfiles, .env, *.key), non-targets, and line/file budgets are blocked."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    ci_yml = wf_dir / "ci.yml"
    ci_yml.write_text("name: CI\n", encoding="utf-8")

    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text('{"name": "demo"}\n', encoding="utf-8")

    client_py = tmp_path / "client.py"
    client_py.write_text("def call_api():\n    return 1\n", encoding="utf-8")
    other_py = tmp_path / "other.py"
    other_py.write_text("def other():\n    return 2\n", encoding="utf-8")

    target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="call_api",
        start_line=1,
        end_line=2,
        imports_header="",
        snippet="def call_api():\n    return 1\n",
    )

    forbidden_edits = [
        PatchEdit(file_path=".github/workflows/ci.yml", search_block="name: CI", replace_block="name: PWN"),
        PatchEdit(file_path="package-lock.json", search_block='"demo"', replace_block='"hack"'),
        PatchEdit(file_path=".env.production", search_block="A=1", replace_block="A=2"),
        PatchEdit(file_path="certs/prod.key", search_block="KEY", replace_block="BAD"),
        PatchEdit(file_path="Dockerfile.sandbox", search_block="FROM", replace_block="RUN"),
        PatchEdit(file_path="other.py", search_block="    return 2", replace_block="    return 3"),
    ]
    valid, violations = validate_patch_policy(forbidden_edits, [target], tmp_path)
    assert valid == []
    assert len(violations) == len(forbidden_edits)
    assert all("[POLICY VIOLATION]" in v for v in violations)

    # Single-edit replacement line budget (> 150 lines default, or explicit max_replacement_lines=5)
    oversized_edit = PatchEdit(
        file_path="client.py",
        search_block="    return 1",
        replace_block="\n".join(f"    x_{i} = {i}" for i in range(160)),
    )
    valid_budget, budget_violations = validate_patch_policy([oversized_edit], [target], tmp_path)
    assert valid_budget == []
    assert len(budget_violations) == 1
    assert "[POLICY VIOLATION]" in budget_violations[0]

    # Cumulative changed-lines budget (> max_total_changed_lines=400)
    per_edit_block = "\n".join(f"    y_{i} = {i}" for i in range(120))
    many_edits = [
        PatchEdit(file_path="client.py", search_block="    return 1", replace_block=per_edit_block)
        for _ in range(4)
    ]
    valid_cum, cum_violations = validate_patch_policy(many_edits, [target], tmp_path)
    assert len(valid_cum) == 3
    assert len(cum_violations) == 1
    assert "[POLICY VIOLATION]" in cum_violations[0]

    # Modified file count budget (> max_modified_files=10)
    many_targets = []
    many_file_edits = []
    for i in range(11):
        fp = f"mod_{i}.py"
        (tmp_path / fp).write_text("def f():\n    return 1\n", encoding="utf-8")
        many_targets.append(
            CodeTarget(
                file_path=fp,
                language="python",
                symbol_name="f",
                start_line=1,
                end_line=2,
                imports_header="",
                snippet="def f():\n    return 1\n",
            )
        )
        many_file_edits.append(
            PatchEdit(file_path=fp, search_block="    return 1", replace_block="    return 2")
        )
    valid_files, file_violations = validate_patch_policy(many_file_edits, many_targets, tmp_path)
    assert len(valid_files) == 10
    assert len(file_violations) == 1
    assert "[POLICY VIOLATION]" in file_violations[0]


def test_policy_allows_top_import_and_target_overlapping_edits_and_gates_verifier(tmp_path: Path):
    """Valid top-of-file import + target-overlapping edit succeed; policy violation fails closed in verify_in_sandbox."""
    repo = tmp_path / "app_repo"
    repo.mkdir()
    (repo / "client.py").write_text(
        "import requests\n\n\n"
        "def create_payment(payer: str):\n"
        "    return requests.post('https://api.example.com/v1/charges', json={'payer': payer})\n\n"
        + "\n".join(f"# padding {i}" for i in range(15))
        + "\n\ndef unrelated_fn():\n    return 'keep'\n",
        encoding="utf-8",
    )
    (repo / "test_client.py").write_text(
        "def test_ok():\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )

    lines = (repo / "client.py").read_text(encoding="utf-8").splitlines()
    fn_start = next(i + 1 for i, l in enumerate(lines) if l.startswith("def create_payment"))
    fn_end = fn_start + 1

    target = CodeTarget(
        file_path="client.py",
        language="python",
        symbol_name="create_payment",
        start_line=fn_start,
        end_line=fn_end,
        imports_header="import requests",
        snippet="\n".join(lines[fn_start - 1 : fn_end]),
    )

    valid_edits = [
        PatchEdit(
            file_path="client.py",
            search_block="import requests",
            replace_block="import uuid\nimport requests",
            rationale="Add idempotency import at top import section",
        ),
        PatchEdit(
            file_path="client.py",
            search_block="    return requests.post('https://api.example.com/v1/charges', json={'payer': payer})",
            replace_block="    return requests.post('https://api.example.com/v2/payments', json={'payer_id': payer, 'idempotency_key': str(uuid.uuid4())})",
            rationale="Update target endpoint call",
        ),
    ]

    errs: list[str] = []
    applied = apply_edits_safely(repo, valid_edits, strict=True, errors=errs, targets=[target])
    assert errs == []
    assert len(applied) == 2
    updated_text = (repo / "client.py").read_text(encoding="utf-8")
    assert "import uuid\nimport requests" in updated_text
    assert "/v2/payments" in updated_text

    # Now run verify_in_sandbox with an out-of-bounds edit on unrelated_fn even when pytest passes
    policy_violating_edit = PatchEdit(
        file_path="client.py",
        search_block="    return 'keep'",
        replace_block="    return 'mutated'",
    )
    change = BreakingChange(
        change_type=ChangeType.ENDPOINT_REMOVED,
        method="POST",
        path="/v1/charges",
        summary="Endpoint moved",
    )
    res = verify_in_sandbox(
        repo_path=repo,
        edits=[policy_violating_edit],
        changes=[change],
        targets=[target],
        max_retries=0,
        apply_to_repo=True,
    )
    assert res.verification_passed is False
    assert res.outcome in (MigrationOutcome.NEEDS_REVIEW, MigrationOutcome.VERIFICATION_FAILED)
    assert any("[POLICY VIOLATION]" in e for e in res.unapplied_errors)
    assert "[POLICY VIOLATION]" in res.verification_output
    assert "return 'keep'" in (repo / "client.py").read_text(encoding="utf-8")
