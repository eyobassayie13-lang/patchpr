"""PatchPR: Deterministic OpenAPI 3.x Breaking Change Differ and Self-Maintaining API Engine."""

__version__ = "0.9.0.dev0"

from patchpr.differ import compute_spec_sha256, diff_openapi_specs, load_spec, load_spec_with_sha256
from patchpr.locator import locate_affected_targets
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CheckResult,
    CodeTarget,
    MigrationOutcome,
    MigrationResult,
    PatchBatch,
    PatchEdit,
)
from patchpr.patcher import apply_edits_safely, filter_changes, generate_patches, validate_patch_policy
from patchpr.verifier import verify_in_sandbox

__all__ = [
    "__version__",
    "BreakingChange",
    "ChangeType",
    "CheckResult",
    "CodeTarget",
    "MigrationOutcome",
    "MigrationResult",
    "PatchBatch",
    "PatchEdit",
    "apply_edits_safely",
    "compute_spec_sha256",
    "diff_openapi_specs",
    "filter_changes",
    "generate_patches",
    "load_spec",
    "load_spec_with_sha256",
    "locate_affected_targets",
    "validate_patch_policy",
    "verify_in_sandbox",
]
