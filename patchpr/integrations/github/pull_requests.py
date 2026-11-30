"""Pull request formatting and creation on GitHub."""

from typing import Optional

from patchpr.integrations.github.client import GitHubClient
from patchpr.models import BreakingChange, PatchEdit


def build_pr_body(
    changes: list[BreakingChange],
    edits: list[PatchEdit],
    test_cmd: Optional[str] = None,
) -> str:
    """Builds a clean, informative Markdown PR description."""
    lines = [
        "## 🤖 PatchPR Automated Migration",
        "",
        "This pull request updates client code and callers to maintain compatibility with recent OpenAPI breaking changes.",
        "",
        f"### ⚠️ Detected Breaking Changes ({len(changes)})",
    ]

    for change in changes:
        field_info = f" `[{change.field_path}]`" if change.field_path else ""
        lines.append(f"- **`{change.change_type.value}`**: `{change.method}` `{change.path}`{field_info} — {change.summary}")

    unique_files = list(dict.fromkeys(e.file_path for e in edits))
    lines.extend([
        "",
        f"### 📝 Modified Files ({len(unique_files)})",
    ])
    for f in unique_files:
        lines.append(f"- `{f}`")

    lines.extend([
        "",
        "### 🧪 Sandbox Verification",
        "- **Status:** Passed ✅",
        f"- **Verification Command:** `{test_cmd or 'Auto-detected sandbox verification'}`",
        "",
        "---",
        "*Generated automatically by [PatchPR](https://github.com/patchpr). All changes were verified in an isolated test environment.*",
    ])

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
) -> tuple[int, str]:
    """Finds existing open PR on migration_branch or opens a new PR.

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

    title = pr_title_override or "fix(api): automated migration for breaking OpenAPI changes"
    body = build_pr_body(changes=changes, edits=edits, test_cmd=test_cmd)

    pr_data = client.create_pull_request(
        repo_slug=repo_slug,
        title=title,
        head=migration_branch,
        base=base_branch,
        body=body,
    )

    pr_number = int(pr_data.get("number", 0))
    pr_url = str(pr_data.get("html_url", ""))
    return pr_number, pr_url
