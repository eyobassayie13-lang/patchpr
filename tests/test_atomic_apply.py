"""Phase 2 regression tests: applying patches is all-or-nothing (finding 7, N3).

On 5c4c198, apply_edits_safely wrote each file as soon as its edit matched, so when a later
edit failed the customer's repository was left partially patched while the run reported
APPLY_FAILED. The old APPLY_FAILED test used a mock that never wrote files, so it could not
detect this (N3); these tests use the real apply function on real files.
"""

import os
from pathlib import Path

import pytest

from patchpr import patcher, verifier
from patchpr.models import (
    BreakingChange,
    ChangeType,
    CodeTarget,
    MigrationOutcome,
    PatchEdit,
)
from patchpr.patcher import apply_edits_safely

A_SRC = "def a():\n    return 1\n"
B_SRC = "def b():\n    return 2\n"


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text(A_SRC, encoding="utf-8")
    (repo / "b.py").write_text(B_SRC, encoding="utf-8")
    return repo


GOOD_A = PatchEdit(file_path="a.py", search_block="    return 1", replace_block="    return 10")
GOOD_B = PatchEdit(file_path="b.py", search_block="    return 2", replace_block="    return 20")
BAD_B = PatchEdit(file_path="b.py", search_block="    return 999", replace_block="    return 0")


def test_strict_failure_writes_nothing(tmp_path: Path):
    repo = _repo(tmp_path)
    with pytest.raises(ValueError):
        apply_edits_safely(repo, [GOOD_A, BAD_B], strict=True)
    assert (repo / "a.py").read_text(encoding="utf-8") == A_SRC


def test_atomic_failure_writes_nothing_and_reports_errors(tmp_path: Path):
    repo = _repo(tmp_path)
    errors: list[str] = []
    assert apply_edits_safely(repo, [GOOD_A, BAD_B], errors=errors, atomic=True) == []
    assert errors and "Search block not found" in errors[0]
    assert (repo / "a.py").read_text(encoding="utf-8") == A_SRC
    assert (repo / "b.py").read_text(encoding="utf-8") == B_SRC
    assert sorted(p.name for p in repo.iterdir()) == ["a.py", "b.py"]  # no temp files left


def test_atomic_success_applies_all_and_sequential_edits_compose(tmp_path: Path):
    repo = _repo(tmp_path)
    (repo / "a.py").chmod(0o640)
    second_a = PatchEdit(file_path="a.py", search_block="    return 10", replace_block="    return 100")
    applied = apply_edits_safely(repo, [GOOD_A, second_a, GOOD_B], atomic=True)
    assert len(applied) == 3
    assert (repo / "a.py").read_text(encoding="utf-8") == "def a():\n    return 100\n"
    assert (repo / "b.py").read_text(encoding="utf-8") == "def b():\n    return 20\n"
    assert (repo / "a.py").stat().st_mode & 0o777 == 0o640


def test_non_atomic_mode_keeps_partial_semantics_for_sandbox_attempts(tmp_path: Path):
    """The sandbox copy still applies the edits that match (unchanged behaviour)."""
    repo = _repo(tmp_path)
    errors: list[str] = []
    applied = apply_edits_safely(repo, [GOOD_A, BAD_B], errors=errors)
    assert applied == [GOOD_A] and errors
    assert (repo / "a.py").read_text(encoding="utf-8") == "def a():\n    return 10\n"


def test_write_failure_rolls_back_already_written_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = _repo(tmp_path)
    real_replace = os.replace
    calls = {"n": 0}

    def flaky_replace(src, dst):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full")
        return real_replace(src, dst)

    monkeypatch.setattr(patcher.os, "replace", flaky_replace)
    with pytest.raises(OSError, match="disk full"):
        apply_edits_safely(repo, [GOOD_A, GOOD_B], atomic=True)
    assert (repo / "a.py").read_text(encoding="utf-8") == A_SRC
    assert (repo / "b.py").read_text(encoding="utf-8") == B_SRC
    assert sorted(p.name for p in repo.iterdir()) == ["a.py", "b.py"]


def test_real_repo_apply_failure_leaves_repository_untouched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """End-to-end: sandbox verification passes, then the real repo changed before --apply.

    On 5c4c198 a.py was modified while the outcome was APPLY_FAILED.
    """
    repo = _repo(tmp_path)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_ab.py").write_text(
        "from a import a\nfrom b import b\n\ndef test_ab():\n    assert a() + b() == 30\n", encoding="utf-8"
    )
    change = BreakingChange(change_type=ChangeType.RESPONSE_FIELD_RENAMED, method="GET", path="/x", summary="s")
    targets = [
        CodeTarget(file_path=f, language="python", symbol_name=n, start_line=1, end_line=2,
                   imports_header="", snippet=src, matched_changes=[change])
        for f, n, src in (("a.py", "a", A_SRC), ("b.py", "b", B_SRC))
    ]

    real_apply = verifier.apply_edits_safely

    def apply_after_concurrent_change(work_dir, edits, **kwargs):
        if Path(work_dir).resolve() == repo.resolve():
            # Someone edits b.py between sandbox verification and the real apply.
            (repo / "b.py").write_text("def b():\n    return 3\n", encoding="utf-8")
        return real_apply(work_dir, edits, **kwargs)

    monkeypatch.setattr(verifier, "apply_edits_safely", apply_after_concurrent_change)

    result = verifier.verify_in_sandbox(
        repo_path=repo,
        edits=[GOOD_A, GOOD_B],
        changes=[change],
        targets=targets,
        max_retries=0,
        apply_to_repo=True,
        sandbox_mode="local",
    )
    assert result.outcome == MigrationOutcome.APPLY_FAILED
    assert (repo / "a.py").read_text(encoding="utf-8") == A_SRC
    assert any("Search block not found" in e for e in result.unapplied_errors)
