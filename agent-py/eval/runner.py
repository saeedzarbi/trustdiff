"""Benchmark harness for seeded example diffs."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class EvalReport:
    failed: int
    messages: list[str]


def _trustdiff_binary(repo_root: Path) -> Path:
    for name in ("trustdiff", "trustdiff.exe"):
        p = repo_root / "bin" / name
        if p.is_file():
            return p
    raise FileNotFoundError(f"missing trustdiff binary under {repo_root / 'bin'}")


def _scan_diff(trustdiff_bin: Path, diff: Path) -> list[dict]:
    proc = subprocess.run(
        [str(trustdiff_bin), "scan", "--diff", str(diff), "--format", "json", "--offline"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(proc.stderr or proc.stdout)
    # JSON is printed to stdout; exit 1 means gate failed but graph is still valid.
    graph = json.loads(proc.stdout)
    findings = graph.get("findings") or []
    return findings


def run_eval(repo_root: Path) -> EvalReport:
    cases_path = repo_root / "agent-py" / "eval" / "cases.yaml"
    bin_path = _trustdiff_binary(repo_root)
    data = yaml.safe_load(cases_path.read_text())
    messages: list[str] = []
    failed = 0
    for case in data["cases"]:
        diff = repo_root / case["diff"]
        findings = _scan_diff(bin_path, diff)
        cats = {f["category"] for f in findings}
        expected = case["expected"]
        if not expected:
            if findings:
                failed += 1
                messages.append(f"{diff.name}: expected 0 findings, got {len(findings)}")
            continue
        for exp in expected:
            if exp["category"] not in cats:
                failed += 1
                messages.append(f"{diff.name}: missing category {exp['category']}, got {sorted(cats)}")
    return EvalReport(failed=failed, messages=messages)


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    rep = run_eval(root)
    for m in rep.messages:
        print(m)
    raise SystemExit(rep.failed)