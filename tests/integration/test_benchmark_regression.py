"""Deterministic migration accuracy and latency regression benchmarks."""

import math
import os
from pathlib import Path
import time

import pytest

from patchpr.differ import diff_openapi_specs, load_spec_with_sha256
from patchpr.locator import locate_affected_targets
from patchpr.models import ChangeType

pytestmark = pytest.mark.benchmark


def _benchmark_time_multiplier() -> float:
    """Returns timing multiplier from PATCHPR_BENCHMARK_TIME_MULTIPLIER, or 4.0 on CI, else 1.0."""
    raw = os.getenv("PATCHPR_BENCHMARK_TIME_MULTIPLIER", "").strip()
    if raw:
        value = float(raw)
        if not math.isfinite(value) or value <= 0:
            raise ValueError(
                f"PATCHPR_BENCHMARK_TIME_MULTIPLIER must be a positive finite number, got {raw!r}"
            )
        return value
    return 4.0 if os.getenv("CI") == "true" else 1.0


def test_benchmark_time_multiplier_resolution(monkeypatch: pytest.MonkeyPatch):
    """Verifies local, CI=true, explicit override, and invalid multiplier handling."""
    monkeypatch.delenv("PATCHPR_BENCHMARK_TIME_MULTIPLIER", raising=False)
    monkeypatch.delenv("CI", raising=False)
    assert _benchmark_time_multiplier() == 1.0

    monkeypatch.setenv("CI", "true")
    assert _benchmark_time_multiplier() == 4.0

    monkeypatch.setenv("PATCHPR_BENCHMARK_TIME_MULTIPLIER", "2.5")
    assert _benchmark_time_multiplier() == 2.5

    for bad in ("0", "-1", "nan", "abc"):
        monkeypatch.setenv("PATCHPR_BENCHMARK_TIME_MULTIPLIER", bad)
        with pytest.raises(ValueError):
            _benchmark_time_multiplier()


@pytest.mark.parametrize(
    (
        "demo_name",
        "expected_changes",
        "expected_targets",
        "expected_files",
        "expected_change_types",
        "expected_review",
    ),
    # Phase 4 changed expectations (strict differ + JavaScript support):
    # - expected_review is new: changes inferred without an operationId match or by field-name
    #   similarity are requires_review. ts_demo's 2 field renames are inferred (2/3); stripe_demo
    #   has no inferred changes (0/8).
    # - E-1 (Staging Milestone 2): live_demo's v2 keeps operationId createCharge and renames no
    #   fields, so its move is deterministic and none of its 4 changes needs review (0/4). The
    #   inferred-move case is covered by test_inferred_move_is_needs_review_under_strict_policy.
    # - ts_demo targets 5 -> 6: tests/client.test.mjs is now parsed (.mjs support) and is found as
    #   a caller of the affected client, exactly as Python test files already were.
    [
        (
            "live_demo",
            4,
            3,
            {"checkout.py", "client.py", "test_checkout.py"},
            {
                ChangeType.ENDPOINT_REMOVED,
                ChangeType.REQUEST_FIELD_REMOVED,
                ChangeType.REQUIRED_REQUEST_FIELD_ADDED,
            },
            0,
        ),
        (
            "ts_demo",
            3,
            6,
            {"src/aiClient.ts", "src/service.ts", "src/types.ts", "tests/client.test.mjs"},
            {
                ChangeType.REQUEST_FIELD_REMOVED,
                ChangeType.REQUEST_FIELD_RENAMED,
                ChangeType.RESPONSE_FIELD_RENAMED,
            },
            2,
        ),
        (
            "stripe_demo",
            8,
            11,
            {"billing_service.py", "stripe_client.py", "test_billing.py"},
            {
                ChangeType.REQUEST_FIELD_REMOVED,
                ChangeType.RESPONSE_FIELD_TYPE_CHANGED,
            },
            0,
        ),
    ],
)
def test_deterministic_demo_benchmarks(
    demo_name: str,
    expected_changes: int,
    expected_targets: int,
    expected_files: set[str],
    expected_change_types: set[ChangeType],
    expected_review: int,
):
    """Asserts exact breaking-change counts, AST target counts, and latency thresholds across all demos."""
    multiplier = _benchmark_time_multiplier()
    diff_limit = 1.0 * multiplier
    loc_limit = 2.0 * multiplier

    demo_dir = Path("examples") / demo_name
    old_spec, old_sha = load_spec_with_sha256(demo_dir / "openapi_v1.json")
    new_spec, new_sha = load_spec_with_sha256(demo_dir / "openapi_v2.json")

    assert len(old_sha) == 64 and len(new_sha) == 64
    assert old_sha != new_sha

    t0 = time.perf_counter()
    changes = diff_openapi_specs(old_spec, new_spec)
    diff_elapsed = time.perf_counter() - t0

    assert diff_elapsed < diff_limit, (
        f"{demo_name} diff took {diff_elapsed:.4f}s (expected < {diff_limit:.2f}s)"
    )
    assert len(changes) == expected_changes
    assert {c.change_type for c in changes} == expected_change_types
    assert sum(c.requires_review for c in changes) == expected_review

    t1 = time.perf_counter()
    targets = locate_affected_targets(demo_dir / "client_repo", changes)
    loc_elapsed = time.perf_counter() - t1

    assert loc_elapsed < loc_limit, (
        f"{demo_name} AST locator took {loc_elapsed:.4f}s (expected < {loc_limit:.2f}s)"
    )
    assert len(targets) == expected_targets
    assert {t.file_path for t in targets} == expected_files
