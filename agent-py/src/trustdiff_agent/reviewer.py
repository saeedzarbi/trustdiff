"""Bounded, schema-constrained triage with a deterministic offline fallback."""

from __future__ import annotations

from .guard import detect_injection, sanitize
from .schemas import SEVERITY_ORDER, AgentVerdict, FindingGraph, Gate, Severity, Verdict
from .threat_model import delta_from_findings


def review(
    graph: FindingGraph,
    *,
    offline: bool = True,
    model: str | None = None,
    base_url: str | None = None,
    threshold: Severity = "high",
) -> AgentVerdict:
    """Produce schema-valid verdicts for CI and reporting."""
    del base_url  # agent path reserved for local OpenAI-compatible servers
    corpus = "\n".join(
        " ".join(f.evidence or []) + " " + (f.description or "") for f in graph.findings
    )
    injection_seen = detect_injection(corpus)

    verdicts: list[Verdict] = []
    for f in graph.findings:
        rationale = "Deterministic offline decision based on engine confidence."
        if offline:
            decision = "true_positive" if f.confidence >= 0.7 else "needs_review"
        else:
            _ = sanitize(f.title + (f.description or ""))
            decision = "true_positive" if f.confidence >= 0.7 else "needs_review"
        verdicts.append(
            Verdict(
                finding_id=f.id,
                decision=decision,
                final_severity=f.severity,
                rationale=rationale,
                injection_flagged=injection_seen and detect_injection(" ".join(f.evidence or [])),
            )
        )

    blocking = [
        v.finding_id
        for v in verdicts
        if v.decision == "true_positive" and SEVERITY_ORDER[v.final_severity] >= SEVERITY_ORDER[threshold]
    ]
    return AgentVerdict(
        mode="offline" if offline else "agent",
        model=None if offline else model,
        verdicts=verdicts,
        threat_model_delta=delta_from_findings(graph.findings),
        gate=Gate(threshold=threshold, failed=bool(blocking), blocking_ids=blocking),
    )