"""Command-line interface for extracting review-only issue specification candidates."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .miner import mine_spec_candidates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        type=Path,
        help="Read issue description from a UTF-8 text file",
    )
    parser.add_argument(
        "--github-event",
        type=Path,
        help="Read issue body from GitHub Actions event JSON",
    )
    args = parser.parse_args(argv)
    if args.file and args.github_event:
        parser.error("choose --file or --github-event, not both")

    if args.github_event:
        event = json.loads(args.github_event.read_text(encoding="utf-8"))
        issue = event.get("issue") or {}
        issue_text = issue.get("body") or ""
        payload = {
            "issue_number": issue.get("number"),
            "issue_title": issue.get("title"),
            "candidates": mine_spec_candidates(issue_text),
        }
    else:
        issue_text = (
            args.file.read_text(encoding="utf-8") if args.file else sys.stdin.read()
        )
        payload = {"candidates": mine_spec_candidates(issue_text)}

    json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
