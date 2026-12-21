"""Command-line entry point for trustdiff-agent."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .reviewer import review
from .schemas import FindingGraph


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustdiff-agent")
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser("analyze", help="triage a FindingGraph")
    analyze.add_argument("--input", required=True, type=Path)
    analyze.add_argument("--out", required=True, type=Path)
    analyze.add_argument("--offline", action="store_true", default=True)
    analyze.add_argument("--model")
    analyze.add_argument("--base-url")
    args = parser.parse_args(argv)

    graph = FindingGraph.model_validate_json(args.input.read_text())
    verdict = review(graph, offline=args.offline, model=args.model, base_url=args.base_url)
    args.out.write_text(json.dumps(verdict.model_dump(mode="json", exclude_none=True), indent=2))
    return 1 if verdict.gate.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
