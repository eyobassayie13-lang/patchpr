"""Pull request formatting and creation on GitHub."""

from typing import Optional

from patchpr.integrations.github.client import GitHubClient, redact_secret
from patchpr.models import (
    BASELINE_COVERAGE_CAVEAT,
    BASELINE_FAILED_BEFORE_PASSED_AFTER,
    BASELINE_PASSED_BEFORE_AND_AFTER,
    BASELINE_REGRESSED,
    BASELINE_STILL_FAILING,
    BreakingChange,
    CheckResult,
    MigrationResult,
    PatchEdit,
)

PR_TITLE = "fix(api): automated migration for breaking OpenAPI changes"
DRAFT_TITLE_PREFIX = "[Draft / Needs Review] "
PERMISSIONS_FOOTER = (
    "Opened by PatchPR with repository contents and pull-request permissions only. "
    "PatchPR cannot approve PRs, bypass branch protection, or merge code."
)
_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_MAX_TEXT = 300
_MAX_OUTPUT = 1500
_VERDICT_LABELS = {
    BASELINE_FAILED_BEFORE_PASSED_AFTER: "✅ Failed before → passed after (the patch fixed failing checks)",
    BASELINE_PASSED_BEFORE_AND_AFTER: "✅ Passed before and after (no regressions)",
    BASELINE_STILL_FAILING: "❌ Failing before and still failing after",
    BASELINE_REGRESSED: "❌ Passed before, failing after (the patch introduced failures)",
}
_STATUS_ICONS = {"passed": "✅ passed", "failed": "❌ failed", "timed_out": "⏱️ timed out", "skipped": "⏭️ skipped"}


def _text(value: str | None, limit: int = _MAX_TEXT) -> str:
    """Single-line, bounded text that cannot @-mention people, close tables or inject HTML."""
    cleaned = " ".join(str(value or "").split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1] + "…"
    return (
        cleaned.replace("@", "@\u200b")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _code(value: str | None, limit: int = _MAX_TEXT) -> str:
    """Inline code span that cannot be broken out of."""
    cleaned = " ".join(str(value or "").split())[:limit].replace("`", "'").replace("|", "\\|")
    return f"`{cleaned}`" if cleaned else "—"


def _block(output: str | None) -> str:
    """Fenced block for (already redacted) check output."""
    text = (output or "").strip()
    if len(text) > _MAX_OUTPUT:
        text = text[:_MAX_OUTPUT] + "\n…[truncated]"
    return "~~~text\n" + text.replace("~~~", "~ ~ ~") + "\n~~~"


def openapi_pointer(change: BreakingChange) -> str | None:
    """JSON pointer into the OpenAPI document for a change, e.g. #/paths/~1v1~1charges/post."""
    def escape(segment: str) -> str:
        return segment.replace("~", "~0").replace("/", "~1")

    method = (change.method or "").strip().lower()
    path = (change.path or "").strip()
    if method == "schema" and path.startswith("components.schemas."):
        return "#/components/schemas/" + escape(path[len("components.schemas."):])
    if path.startswith("/"):
        pointer = "#/paths/" + escape(path)
        return f"{pointer}/{method}" if method in _HTTP_METHODS else pointer
    return None


def _operation(change: BreakingChange) -> str:
    method = (change.method or "").strip()
    if method.upper() == "SCHEMA":
        return f"schema {change.path}"
    return f"{method.upper()} {change.path}".strip()


def _change_line(change: BreakingChange) -> str:
    pointer = openapi_pointer(change)
    field = f" field {_code(change.field_path)}" if change.field_path else ""
    review = " — ⚠️ **requires human review**" if change.requires_review else ""
    return (
        f"{_code(change.change_type.value)} {_code(_operation(change))}{field}"
        f"{f' ({_code(pointer)})' if pointer else ''}{review}"
    )


def _check_row(label: str, check: CheckResult | None) -> str:
    if check is None:
        return f"| {label} | — | not run | — |"
    duration = f"{check.duration_seconds:.1f}s" if check.duration_seconds is not None else "—"
    status = _STATUS_ICONS.get(check.status, check.status)
    return f"| {label} | {_code(check.command or check.name)} | {status} | {duration} |"


def _verification_section(result: MigrationResult | None, test_cmd: str | None, draft: bool) -> list[str]:
    lines = ["", "### 🧪 Verification proof"]
    if result is None:
        # Legacy callers (e.g. resuming PR creation for an already verified job).
        lines += [
            f"- **Post-patch sandbox run:** {'Not verified ❌' if draft else 'Passed ✅'}",
            f"- **Verification command:** {_code(test_cmd or 'auto-detected')}",
        ]
        return lines
    commands = [c for c in result.checks if c.command]
    baseline_by_cmd = {c.command: c for c in result.baseline_checks if c.command}
    lines += ["", "| Run | Command | Status | Duration |", "|---|---|---|---|"]
    if result.baseline_checks:
        for check in result.baseline_checks:
            lines.append(_check_row("Pre-patch baseline", check))
    else:
        lines.append(_check_row("Pre-patch baseline", None))
    for check in result.checks:
        lines.append(_check_row("Post-patch sandbox", check))
    lines.append("")
    if result.baseline_verdict:
        lines.append(f"**Before → After:** {_VERDICT_LABELS.get(result.baseline_verdict, _text(result.baseline_verdict))}")
        if result.baseline_summary:
            lines.append(f"> {_text(result.baseline_summary, 500)}")
        if result.baseline_verdict == BASELINE_PASSED_BEFORE_AND_AFTER and result.baseline_summary != BASELINE_COVERAGE_CAVEAT:
            lines.append(f"> {BASELINE_COVERAGE_CAVEAT}")
    elif result.baseline_summary:
        lines.append(f"**Before → After:** not available. {_text(result.baseline_summary, 500)}")
    else:
        lines.append("**Before → After:** no pre-patch baseline was recorded for this run.")
    unmatched = [c for c in commands if c.command not in baseline_by_cmd]
    if result.baseline_checks and unmatched:
        lines.append(
            "> Note: some post-patch commands had no identical pre-patch run, so they are not "
            "compared directly."
        )
    lines.append(f"- **Overall:** {'Passed ✅' if result.verification_passed else 'Not verified ❌'}")
    return lines


def _files_section(changes: list[BreakingChange], edits: list[PatchEdit], result: MigrationResult | None) -> list[str]:
    files = list(dict.fromkeys(e.file_path for e in edits))
    lines = ["", f"### 📝 Changes by file ({len(files)})"]
    links = result.file_change_links if result is not None else {}
    for path in files:
        lines.append(f"- {_code(path)}")
        indices = [i for i in links.get(path, []) if 0 <= i < len(changes)]
        for i in indices:
            lines.append(f"  - Addresses: {_change_line(changes[i])}")
        if not indices and result is not None:
            lines.append("  - Addresses: no breaking change was located in this file by the AST locator")
        rationales = [e.rationale for e in edits if e.file_path == path and e.rationale.strip()]
        for rationale in rationales:
            lines.append(f"  - Edit: {_text(rationale)}")
    return lines


def _whats_left(changes: list[BreakingChange], result: MigrationResult | None) -> list[str]:
    lines = ["", "### 📋 What's left before merging"]
    items: list[str] = []
    for change in changes:
        if change.requires_review:
            items.append(f"- [ ] Review manually: {_change_line(change)} — {_text(change.summary)}")
    failing = [c for c in (result.checks if result else []) if c.status in ("failed", "timed_out", "skipped")]
    for check in failing:
        label = _code(check.command or check.name)
        items.append(f"- [ ] Fix or explain post-patch check {label} ({check.status.replace('_', ' ')})")
    for error in (result.unapplied_errors if result else [])[:10]:
        items.append(f"- [ ] Edit not applied: {_text(error)}")
    items.append("- [ ] Run the project's own test suite locally and review every hunk in this diff")
    items.append("- [ ] Mark this PR as ready for review only once the items above are resolved")
    lines += items
    outputs = [c for c in failing if c.output_summary]
    if outputs:
        lines += ["", "<details><summary>Failing check output (redacted)</summary>", ""]
        for check in outputs[:3]:
            lines += [f"**{_code(check.command or check.name)}**", "", _block(check.output_summary), ""]
        lines.append("</details>")
    return lines


def build_pr_body(
    changes: list[BreakingChange],
    edits: list[PatchEdit],
    test_cmd: Optional[str] = None,
    *,
    migration_result: MigrationResult | None = None,
    draft: bool = False,
) -> str:
    """Builds the Markdown PR description: changes with OpenAPI pointers, per-file citations,
    before/after verification proof, a checklist for drafts, and the permissions footer."""
    lines = ["## 🤖 PatchPR Automated Migration", ""]
    if draft:
        lines += [
            "> [!WARNING]",
            "> **Draft — needs human review.** PatchPR applied these edits but could not fully verify",
            "> the migration. Do not merge until every item under *What's left before merging* is done.",
            "",
        ]
    lines.append(
        "This pull request updates client code and callers to maintain compatibility with recent "
        "OpenAPI breaking changes."
    )
    lines += ["", f"### ⚠️ Detected Breaking Changes ({len(changes)})"]
    for change in changes:
        lines.append(f"- {_change_line(change)} — {_text(change.summary)}")
    lines += _files_section(changes, edits, migration_result)
    lines += _verification_section(migration_result, test_cmd, draft)
    if draft:
        lines += _whats_left(changes, migration_result)
    elif migration_result and migration_result.unapplied_errors:
        lines += [
            "",
            "### ⚠️ Proposed edits that were not applied",
            "Their search text matched nothing. The checks went from failing to passing without them.",
            "Check that no call site was missed:",
            "",
        ]
        lines += [f"- {_text(error)}" for error in migration_result.unapplied_errors[:10]]
    lines += ["", "---", f"*{PERMISSIONS_FOOTER}*"]
    return "\n".join(lines)


def create_or_find_pull_request(
    client: GitHubClient,
    repo_slug: str,
    migration_branch: str,
    base_branch: str,
    changes: list[BreakingChange],
    edits: list[PatchEdit],
    test_cmd: Optional[str] = None,
    pr_title_override: Optional[str] = None,
    *,
    migration_result: MigrationResult | None = None,
    draft: bool = False,
    secrets_to_redact: list[str | None] | None = None,
) -> tuple[int, str]:
    """Finds existing open PR on migration_branch or opens a new PR (a draft when `draft`).

    Returns:
        (pr_number, pr_url)
    """
    owner = repo_slug.split("/")[0] if "/" in repo_slug else ""
    head_filter = f"{owner}:{migration_branch}" if owner else migration_branch

    existing = client.list_pull_requests(repo_slug, head=head_filter, base=base_branch)
    for pr in existing:
        if (
            isinstance(pr, dict)
            and pr.get("state", "open") == "open"
            and isinstance(pr.get("head"), dict)
            and pr["head"].get("ref") == migration_branch
        ):
            return int(pr["number"]), str(pr["html_url"])

    title = pr_title_override or PR_TITLE
    if draft and not title.startswith(DRAFT_TITLE_PREFIX):
        title = DRAFT_TITLE_PREFIX + title
    body = build_pr_body(
        changes=changes, edits=edits, test_cmd=test_cmd, migration_result=migration_result, draft=draft
    )
    if secrets_to_redact:
        body = redact_secret(body, secrets_to_redact)

    # draft is only sent when set, so the verified-PR request is unchanged.
    pr_data = client.create_pull_request(
        repo_slug=repo_slug,
        title=title,
        head=migration_branch,
        base=base_branch,
        body=body,
        **({"draft": True} if draft else {}),
    )

    pr_number = int(pr_data.get("number", 0))
    pr_url = str(pr_data.get("html_url", ""))
    return pr_number, pr_url
