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
    cases_total: int = 0
    true_positive: int = 0
    false_positive: int = 0
    precision: float = 0.0
    recall: float = 0.0


def _scan_diff(trustdiff_bin: Path, diff: Path, *, use_agent: bool) -> list[dict]:
    cmd = [str(trustdiff_bin), "scan", "--diff", str(diff), "--format", "json", "--offline"]
    if use_agent:
        cmd.append("--agent")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode == 2:
        raise RuntimeError(proc.stderr or proc.stdout)
    if proc.returncode not in (0, 1):
        raise RuntimeError(proc.stderr or proc.stdout)
    graph = json.loads(proc.stdout)
    findings = graph.get("findings") or []
    return findings


def run_eval(repo_root: Path, trustdiff_bin: Path | None = None) -> EvalReport:
    if trustdiff_bin is None:
        for name in ("trustdiff", "trustdiff.exe"):
            p = repo_root / "bin" / name
            if p.is_file():
                trustdiff_bin = p
                break
    if trustdiff_bin is None or not trustdiff_bin.is_file():
        raise FileNotFoundError("missing trustdiff binary")

    cases_path = repo_root / "agent-py" / "eval" / "cases.yaml"
    data = yaml.safe_load(cases_path.read_text())
    messages: list[str] = []
    failed = 0
    tp = fp = fn = tn = 0
    cases = data["cases"]
    for case in cases:
        diff = repo_root / case["diff"]
        use_agent = bool(case.get("agent", False))
        findings = _scan_diff(trustdiff_bin, diff, use_agent=use_agent)
        cats = {f["category"] for f in findings}
        expected = case["expected"]
        if not expected:
            if findings:
                failed += 1
                fp += 1
                messages.append(f"{diff.name}: expected 0 findings, got {len(findings)}")
            else:
                tn += 1
            continue
        matched = 0
        for exp in expected:
            if exp["category"] in cats:
                matched += 1
            else:
                failed += 1
                fn += 1
                messages.append(f"{diff.name}: missing category {exp['category']}, got {sorted(cats)}")
        if matched == len(expected) and matched > 0:
            tp += 1
    pos_pred = tp + fp
    precision = tp / pos_pred if pos_pred else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return EvalReport(
        failed=failed,
        messages=messages,
        cases_total=len(cases),
        true_positive=tp,
        false_positive=fp,
        precision=round(precision, 3),
        recall=round(recall, 3),
    )


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    rep = run_eval(root)
    for m in rep.messages:
        print(m)
    print(f"cases={rep.cases_total} precision={rep.precision} recall={rep.recall}")
    raise SystemExit(rep.failed)