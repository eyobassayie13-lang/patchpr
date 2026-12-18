"""Review-flagged changes: NO_IMPACT before review, AI + sandbox but never VERIFIED; npm workspace links."""

import copy
import json
import shutil
from pathlib import Path

import pytest

from patchpr.budget import TokenBudget
from patchpr.models import MigrationOutcome, ProviderCredentials
from patchpr.pipeline import run_pipeline
from patchpr.sandbox.workspace import _validate_node_manifests

LIVE_DEMO = Path(__file__).resolve().parent.parent / "examples" / "live_demo"
FAKE_KEY = "gsk_fake_test_key_not_real_0000"


def _inferred_move_spec(tmp_path: Path) -> Path:
    """live_demo v2 with a different operationId: every change is requires_review=True."""
    spec = json.loads((LIVE_DEMO / "openapi_v2.json").read_text(encoding="utf-8"))
    spec["paths"]["/v2/payments"]["post"]["operationId"] = "createPayment"
    path = tmp_path / "inferred.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


def _no_ai(prompt: str):
    pytest.fail("no AI call expected")


def test_review_flagged_changes_with_no_call_sites_are_no_impact(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        'import httpx\n\n\ndef ping():\n    return httpx.get("https://api.gateway.com/health").json()["status"]\n',
        encoding="utf-8",
    )
    budget = TokenBudget(limit=10_000)
    result = run_pipeline(
        LIVE_DEMO / "openapi_v1.json", _inferred_move_spec(tmp_path), repo, sandbox_mode="local", client=_no_ai,
        creds=ProviderCredentials(groq_key=FAKE_KEY, token_budget=budget),
    )
    assert result.changes and all(c.requires_review for c in result.changes)
    assert result.outcome == MigrationOutcome.NO_IMPACT
    assert result.targets_found == 0 and not result.edits_applied and budget.used == 0


def test_only_unsupported_changes_stay_review_without_ai(tmp_path: Path):
    repo = tmp_path / "repo"
    shutil.copytree(LIVE_DEMO / "client_repo", repo, ignore=shutil.ignore_patterns("__pycache__"))
    old = json.loads((LIVE_DEMO / "openapi_v1.json").read_text(encoding="utf-8"))
    new = copy.deepcopy(old)
    new["paths"]["/v1/charges"]["post"]["requestBody"]["content"]["application/json"]["schema"] = {
        "$ref": "https://schemas.example.com/charge.json"
    }
    result = run_pipeline(old, new, repo, sandbox_mode="local", client=_no_ai)
    assert result.targets_found > 0
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW and not result.edits_applied


def test_failed_verification_on_review_changes_is_never_verified(tmp_path: Path):
    """A review-flagged attempt whose checks fail stays an honest failure (draft-eligible), never VERIFIED."""
    from patchpr.models import PatchBatch, PatchEdit

    repo = tmp_path / "repo"
    shutil.copytree(LIVE_DEMO / "client_repo", repo, ignore=shutil.ignore_patterns("__pycache__"))
    wrong = PatchEdit(file_path="client.py", search_block='"amount": amount,', replace_block='"amount": amount,  # todo')
    result = run_pipeline(
        LIVE_DEMO / "openapi_v1.json", _inferred_move_spec(tmp_path), repo, sandbox_mode="local",
        client=lambda prompt: PatchBatch(edits=[wrong] if "update 'client.py'" in prompt else []),
    )
    assert result.outcome in (MigrationOutcome.NEEDS_REVIEW, MigrationOutcome.VERIFICATION_FAILED)
    assert not result.verification_passed


# --- npm workspace links in package-lock.json ------------------------------------------------------
REGISTRY_TGZ = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"


def _npm_project(tmp_path: Path, packages: dict) -> Path:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text(
        json.dumps({"name": "ws", "private": True, "workspaces": ["packages/*"]}), encoding="utf-8"
    )
    (proj / "package-lock.json").write_text(
        json.dumps({"name": "ws", "lockfileVersion": 3, "packages": packages}), encoding="utf-8"
    )
    return proj


def test_npm_workspace_links_are_allowed(tmp_path: Path):
    proj = _npm_project(tmp_path, {
        "": {"name": "ws", "workspaces": ["packages/*"]},
        "node_modules/@acme/cli": {"resolved": "packages/cli", "link": True},
        "node_modules/@acme/sdk": {"resolved": "packages/nested/sdk", "link": True},
        "node_modules/left-pad": {"version": "1.3.0", "resolved": REGISTRY_TGZ},
        "packages/cli": {"name": "@acme/cli", "version": "1.0.0"},
    })
    assert _validate_node_manifests(proj) is None


@pytest.mark.parametrize(
    "entry",
    [
        {"resolved": "../outside", "link": True},
        {"resolved": "packages/../../outside", "link": True},
        {"resolved": "/etc/passwd", "link": True},
        {"resolved": "~/pkg", "link": True},
        {"resolved": "packages\\cli", "link": True},
        {"resolved": "file:packages/cli", "link": True},
        {"resolved": "git+ssh://git@github.com/a/b.git", "link": True},
        {"resolved": "packages/cli"},  # a relative path without "link": true is not a workspace link
        {"resolved": "packages/cli", "link": "true"},
        {"resolved": "http://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
        {"resolved": "git+https://github.com/a/b.git"},
        {"resolved": "ssh://git@github.com/a/b.git"},
        {"resolved": "file:///tmp/left-pad.tgz"},
        {"resolved": "https://evil.example.com/left-pad-1.3.0.tgz"},
        {"resolved": "https://registry.npmjs.org.evil.example.com/left-pad-1.3.0.tgz"},
        {"resolved": "https://127.0.0.1/left-pad.tgz"},
    ],
)
def test_unsafe_lockfile_entries_are_still_rejected(tmp_path: Path, entry: dict):
    proj = _npm_project(tmp_path, {"": {"name": "ws"}, "node_modules/x": entry})
    result = _validate_node_manifests(proj)
    assert result is not None and not result.complete
    assert result.check_name == "dependency_prep_incomplete"
