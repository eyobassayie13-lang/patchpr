"""CLI entry point for PatchPR self-maintaining API engine."""

import argparse
from pathlib import Path
import sys
from typing import Optional

from patchpr.pipeline import run_pipeline

RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"

__all__ = ["run_pipeline", "build_parser", "main"]


def build_parser() -> argparse.ArgumentParser:
    """Builds CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="patchpr",
        description="Self-maintaining API engine: OpenAPI diff, AST call-site locator, and verified patching.",
    )
    subparsers = parser.add_subparsers(dest="command")

    run_parser = subparsers.add_parser("run", help="Run full OpenAPI migration pipeline")
    for p in (parser, run_parser):
        p.add_argument("--old", required=False, help="Path or YAML/JSON string for baseline OpenAPI spec")
        p.add_argument("--new", required=False, help="Path or YAML/JSON string for updated OpenAPI spec")
        p.add_argument("--repo", required=False, help="Path to repository to inspect and patch")
        p.add_argument("--test-cmd", default=None, help="Custom test/typecheck verification command")
        p.add_argument("--apply", action="store_true", help="Apply verified patches to repo (default: dry-run sandbox only)")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Main CLI execution handler."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.old or not args.new or not args.repo:
        parser.print_help()
        return 2

    try:
        result = run_pipeline(
            old_spec_source=args.old,
            new_spec_source=args.new,
            repo_path=args.repo,
            test_cmd=args.test_cmd,
            apply=args.apply,
        )
        return 0 if result.verification_passed else 1
    except Exception as exc:
        print(f"{RED}{BOLD}Error: {exc}{RESET}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
