"""Build trust-model delta entries from findings."""

from __future__ import annotations

from .schemas import Finding, ThreatModelChange

_BOUNDARY_BY_CATEGORY = {
    "authz": "Internet -> API",
    "k8s_privilege": "Workloads -> node",
    "rbac": "Workload -> Kubernetes API",
    "ssrf": "API -> external network",
    "injection": "Service -> database",
    "command_exec": "Service -> host OS",
}


def delta_from_findings(findings: list[Finding]) -> list[ThreatModelChange]:
    """Group findings into concise threat-model deltas."""
    buckets: dict[tuple[str, str], list[str]] = {}
    for f in findings:
        boundary = f.trust_boundary or _BOUNDARY_BY_CATEGORY.get(f.category, "application")
        key = (boundary, f.category)
        buckets.setdefault(key, []).append(f.id)
    out: list[ThreatModelChange] = []
    for (boundary, cat), ids in sorted(buckets.items()):
        change = "weakened" if cat in {"authz", "rbac", "k8s_privilege"} else "added"
        out.append(
            ThreatModelChange(
                boundary=boundary,
                change=change,
                summary=f"Findings indicate a {cat} change at this boundary.",
                finding_ids=ids,
            )
        )
    return out