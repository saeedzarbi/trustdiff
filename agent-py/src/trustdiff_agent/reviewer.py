"""Bounded, schema-constrained triage with a deterministic offline fallback."""

from __future__ import annotations

from .schemas import SEVERITY_ORDER, AgentVerdict, FindingGraph, Gate, Severity, Verdict


def review(
    graph: FindingGraph,
    *,
    offline: bool = True,
    model: str | None = None,
    base_url: str | None = None,
    threshold: Severity = "high",
) -> AgentVerdict:
    """Produce verdicts. Only the offline path is implemented so far."""
    verdicts = [
        Verdict(
            finding_id=f.id,
            decision="true_positive" if f.confidence >= 0.7 else "needs_review",
            final_severity=f.severity,
            rationale="Deterministic offline decision based on engine confidence.",
        )
        for f in graph.findings
    ]
    blocking = [
        v.finding_id
        for v in verdicts
        if v.decision == "true_positive" and SEVERITY_ORDER[v.final_severity] >= SEVERITY_ORDER[threshold]
    ]
    return AgentVerdict(
        mode="offline" if offline else "agent",
        model=None if offline else model,
        verdicts=verdicts,
        gate=Gate(threshold=threshold, failed=bool(blocking), blocking_ids=blocking),
    )
