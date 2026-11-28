"""Deterministic migration accuracy and latency regression benchmarks."""

from pathlib import Path
import time

import pytest

from patchpr.differ import diff_openapi_specs, load_spec_with_sha256
from patchpr.locator import locate_affected_targets
from patchpr.models import ChangeType

pytestmark = pytest.mark.benchmark


@pytest.mark.parametrize(
    (
        "demo_name",
        "expected_changes",
        "expected_targets",
        "expected_files",
        "expected_change_types",
    ),
    [
        (
            "live_demo",
            6,
            3,
            {"checkout.py", "client.py", "test_checkout.py"},
            {
                ChangeType.ENDPOINT_REMOVED,
                ChangeType.REQUEST_FIELD_REMOVED,
                ChangeType.REQUEST_FIELD_RENAMED,
                ChangeType.REQUIRED_REQUEST_FIELD_ADDED,
                ChangeType.RESPONSE_FIELD_RENAMED,
            },
        ),
        (
            "ts_demo",
            3,
            5,
            {"src/aiClient.ts", "src/service.ts", "src/types.ts"},
            {
                ChangeType.REQUEST_FIELD_REMOVED,
                ChangeType.REQUEST_FIELD_RENAMED,
                ChangeType.RESPONSE_FIELD_RENAMED,
            },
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
        ),
    ],
)
def test_deterministic_demo_benchmarks(
    demo_name: str,
    expected_changes: int,
    expected_targets: int,
    expected_files: set[str],
    expected_change_types: set[ChangeType],
):
    """Asserts exact breaking-change counts, AST target counts, and sub-second diff latency across all demos."""
    demo_dir = Path("examples") / demo_name
    old_spec, old_sha = load_spec_with_sha256(demo_dir / "openapi_v1.json")
    new_spec, new_sha = load_spec_with_sha256(demo_dir / "openapi_v2.json")

    assert len(old_sha) == 64 and len(new_sha) == 64
    assert old_sha != new_sha

    t0 = time.perf_counter()
    changes = diff_openapi_specs(old_spec, new_spec)
    diff_elapsed = time.perf_counter() - t0

    assert diff_elapsed < 1.0, f"{demo_name} diff took {diff_elapsed:.4f}s (expected < 1.0s)"
    assert len(changes) == expected_changes
    assert {c.change_type for c in changes} == expected_change_types

    t1 = time.perf_counter()
    targets = locate_affected_targets(demo_dir / "client_repo", changes)
    loc_elapsed = time.perf_counter() - t1

    assert loc_elapsed < 2.0, f"{demo_name} AST locator took {loc_elapsed:.4f}s (expected < 2.0s)"
    assert len(targets) == expected_targets
    assert {t.file_path for t in targets} == expected_files
