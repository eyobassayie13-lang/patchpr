"""VERIFIED must mean a complete migration (audit F1, post-remediation).

On 24dfe08/f548db7 a single effective edit anywhere made the whole run VERIFIED, so a run
with two located breaking changes and one patched ended VERIFIED (and --apply wrote the partial
patch), and a docstring-only edit counted as a code change.
"""

from pathlib import Path

import pytest

from patchpr import pipeline
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CodeTarget,
    MigrationOutcome,
    PatchEdit,
)
from patchpr.verifier import (
    INCOMPLETE_COVERAGE_CHECK,
    NO_EFFECTIVE_CHANGE_CHECK,
    _change_coverage,
    _effective_changed_lines,
    verify_in_sandbox,
)

SRC = (
    "def f():\n"  # 1
    '    """Fetch charges."""\n'  # 2
    "    return call(1, 2)\n"  # 3
    "\n"  # 4
    "def g():\n"  # 5
    "    return 1\n"  # 6
    "\n"  # 7
    "def call(a, b):\n"  # 8
    "    return 1\n"  # 9
)
TEST_SRC = (
    "from mod import f, g\n\n"
    "def test_f():\n    assert f() in (1, 2)\n\n"
    "def test_g():\n    assert g() in (1, 2)\n"
)
CHANGE_F = BreakingChange(
    change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/charges", field_path="amount", summary="a"
)
CHANGE_G = BreakingChange(
    change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/refunds", field_path="total", summary="b"
)
TARGET_F = CodeTarget(file_path="mod.py", language="python", symbol_name="f", start_line=1, end_line=3,
                      imports_header="", snippet="", matched_changes=[CHANGE_F])
TARGET_G = CodeTarget(file_path="mod.py", language="python", symbol_name="g", start_line=5, end_line=6,
                      imports_header="", snippet="", matched_changes=[CHANGE_G])

EDIT_F = PatchEdit(file_path="mod.py", search_block="    return call(1, 2)", replace_block="    return call(1, 3)")
EDIT_G = PatchEdit(file_path="mod.py", search_block="def g():\n    return 1", replace_block="def g():\n    return 2")


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text(SRC, encoding="utf-8")
    (repo / "test_mod.py").write_text(TEST_SRC, encoding="utf-8")
    return repo


def _verify(repo: Path, edits: list[PatchEdit], changes=(CHANGE_F, CHANGE_G), targets=(TARGET_F, TARGET_G)):
    return verify_in_sandbox(repo_path=repo, edits=list(edits), changes=list(changes), targets=list(targets),
                             max_retries=0, apply_to_repo=True, sandbox_mode="local")


def test_two_changes_one_addressed_is_not_verified_and_not_applied(tmp_path: Path):
    repo = _repo(tmp_path)
    result = _verify(repo, [EDIT_F])

    assert result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert result.verification_passed is False
    check = next(c for c in result.checks if c.name == INCOMPLETE_COVERAGE_CHECK)
    assert "/refunds" in check.output_summary and "/charges" not in check.output_summary
    assert (repo / "mod.py").read_text(encoding="utf-8") == SRC  # partial patch never applied


def test_complete_migration_is_verified_and_applied(tmp_path: Path):
    repo = _repo(tmp_path)
    result = _verify(repo, [EDIT_F, EDIT_G])

    assert result.outcome == MigrationOutcome.VERIFIED
    assert result.verification_passed is True
    assert not any(c.name == INCOMPLETE_COVERAGE_CHECK for c in result.checks)
    patched = (repo / "mod.py").read_text(encoding="utf-8")
    assert "call(1, 3)" in patched and "    return 2" in patched


def test_single_change_with_real_edit_is_verified(tmp_path: Path):
    repo = _repo(tmp_path)
    result = _verify(repo, [EDIT_F], changes=[CHANGE_F], targets=[TARGET_F])
    assert result.outcome == MigrationOutcome.VERIFIED


@pytest.mark.parametrize(
    "edit",
    [
        PatchEdit(file_path="mod.py", search_block='    """Fetch charges."""',
                  replace_block='    """Fetch charges (API v2: amount renamed)."""'),
        PatchEdit(file_path="mod.py", search_block="    return call(1, 2)",
                  replace_block="    # migrated to v2\n    return call(1, 2)"),
        PatchEdit(file_path="mod.py", search_block="    return call(1, 2)", replace_block="    return call(1, 2)"),
        PatchEdit(file_path="mod.py", search_block="    return call(1, 2)", replace_block="    return call( 1,  2 )"),
        PatchEdit(file_path="mod.py", search_block="    return call(1, 2)", replace_block="    return (call(1, 2,))"),
    ],
    ids=["docstring-only", "comment-only", "no-op", "whitespace-only", "punctuation-only"],
)
def test_non_migrating_edits_are_not_verified(tmp_path: Path, edit: PatchEdit):
    repo = _repo(tmp_path)
    result = _verify(repo, [edit], changes=[CHANGE_F], targets=[TARGET_F])

    assert result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert {NO_EFFECTIVE_CHANGE_CHECK, INCOMPLETE_COVERAGE_CHECK} & {c.name for c in result.checks}
    assert (repo / "mod.py").read_text(encoding="utf-8") == SRC


def test_edit_outside_the_affected_target_does_not_cover_it(tmp_path: Path):
    """A real change in call() (not a target) cannot stand in for migrating f()."""
    repo = _repo(tmp_path)
    edit = PatchEdit(file_path="mod.py", search_block="def call(a, b):\n    return 1",
                     replace_block="def call(a, b):\n    return 2")
    result = _verify(repo, [edit], changes=[CHANGE_F], targets=[TARGET_F])
    assert result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert any(c.name == INCOMPLETE_COVERAGE_CHECK for c in result.checks)


def test_unlocated_change_is_reported_but_does_not_block(tmp_path: Path):
    repo = _repo(tmp_path)
    result = _verify(repo, [EDIT_F], changes=[CHANGE_F, CHANGE_G], targets=[TARGET_F])
    assert result.outcome == MigrationOutcome.VERIFIED
    assert "matched no code in this repository" in result.verification_output
    assert "/refunds" in result.verification_output


def test_test_file_edit_does_not_cover_a_change_with_client_targets(tmp_path: Path):
    before, after = tmp_path / "a", tmp_path / "b"
    for root in (before, after):
        root.mkdir()
        (root / "mod.py").write_text(SRC, encoding="utf-8")
    (before / "test_mod.py").write_text(TEST_SRC, encoding="utf-8")
    (after / "test_mod.py").write_text(TEST_SRC.replace("(1, 2)", "(1, 2, 3)", 1), encoding="utf-8")
    test_target = CodeTarget(file_path="test_mod.py", language="python", symbol_name="test_f", start_line=3,
                             end_line=4, imports_header="", snippet="", matched_changes=[CHANGE_F],
                             is_caller_reference=True)
    lines = _effective_changed_lines(before, after, [PatchEdit(file_path="test_mod.py", search_block="x", replace_block="y")])

    uncovered, _ = _change_coverage([CHANGE_F], [TARGET_F, test_target], lines)
    assert uncovered == [CHANGE_F]
    uncovered_only_tests, _ = _change_coverage([CHANGE_F], [test_target], lines)
    assert uncovered_only_tests == []


@pytest.mark.parametrize(
    ("name", "old", "new", "effective"),
    [
        ("c.ts", "const a = f(1);\nconst b = 2;\n", "const a = f(1);\nconst b = 3;\n", {2}),
        ("c.ts", "const a = f(1);\n", "// v2\nconst a = f(1); /* note */\n", set()),
        ("c.js", "function f() {\n  return x.amount;\n}\n", "function f() {\n  return x.amount_cents;\n}\n", {2}),
        ("c.mjs", "export const u = '/v1/charges';\n", "export const u = '/v1/charges' ;\n", set()),
        ("m.py", 'def f():\n    """old"""\n    return 1\n', 'def f():\n    """new"""\n    return 1\n', set()),
        ("m.py", "x = 'a#b'\n", "x = 'a#c'\n", {1}),
    ],
)
def test_effective_lines_by_language(tmp_path: Path, name: str, old: str, new: str, effective: set[int]):
    before, after = tmp_path / "a", tmp_path / "b"
    before.mkdir()
    after.mkdir()
    (before / name).write_text(old, encoding="utf-8")
    (after / name).write_text(new, encoding="utf-8")
    lines = _effective_changed_lines(before, after, [PatchEdit(file_path=name, search_block="x", replace_block="y")])
    assert lines.get(name, set()) == effective


def test_requires_review_change_is_never_auto_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A fully covered deterministic change plus a requires_review change ends NEEDS_REVIEW."""
    repo = _repo(tmp_path)
    review = BreakingChange(change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/refunds",
                            field_path="total", summary="inferred rename", requires_review=True)
    target_g_review = TARGET_G.model_copy(update={"matched_changes": [review]})
    monkeypatch.setattr(pipeline, "load_spec_with_sha256", lambda src: ({}, "sha"))
    monkeypatch.setattr(pipeline, "diff_openapi_specs", lambda a, b: [CHANGE_F, review])
    monkeypatch.setattr(pipeline, "locate_affected_targets", lambda repo, changes: [TARGET_F, target_g_review])
    monkeypatch.setattr(pipeline, "generate_patches", lambda *a, **k: [EDIT_F, EDIT_G])

    result = pipeline.run_pipeline("old", "new", repo, apply=True, sandbox_mode="local")

    assert result.outcome == MigrationOutcome.NEEDS_REVIEW
    assert (repo / "mod.py").read_text(encoding="utf-8") == SRC
