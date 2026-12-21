"""Bounded, schema-constrained triage with a deterministic offline fallback."""

from __future__ import annotations

import json
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .guard import injection_flagged_for_text, wrap_for_llm
from .schemas import (
    SEVERITY_ORDER,
    AgentVerdict,
    Finding,
    FindingGraph,
    Gate,
    Severity,
    Verdict,
    VerdictMetadata,
)
from .threat_model import delta_from_findings

DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_MAX_FINDINGS_BUDGET = 20
DEFAULT_MODEL = "qwen2.5-coder:7b"


class _LLMSingleVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    decision: Literal["true_positive", "false_positive", "needs_review"]
    final_severity: Severity
    rationale: str = Field(max_length=2000)
    remediation: str | None = None


def _offline_verdicts(graph: FindingGraph, threshold: Severity) -> AgentVerdict:
    verdicts = [
        Verdict(
            finding_id=f.id,
            decision="true_positive" if f.confidence >= 0.7 else "needs_review",
            final_severity=f.severity,
            rationale="Deterministic offline decision based on engine confidence.",
            injection_flagged=injection_flagged_for_text(_finding_corpus(f)),
        )
        for f in graph.findings
    ]
    blocking = [
        v.finding_id
        for v in verdicts
        if v.decision == "true_positive" and SEVERITY_ORDER[v.final_severity] >= SEVERITY_ORDER[threshold]
    ]
    return AgentVerdict(
        mode="offline",
        model=None,
        verdicts=verdicts,
        threat_model_delta=delta_from_findings(graph.findings),
        gate=Gate(threshold=threshold, failed=bool(blocking), blocking_ids=blocking),
        metadata=VerdictMetadata(fallback_used=False, llm_findings_budget=0),
    )


def _finding_corpus(f: Finding) -> str:
    parts = [f.title, f.description or "", " ".join(f.evidence or []), f.location.snippet or ""]
    return "\n".join(p for p in parts if p)


def _chat_completion(
    client: httpx.Client,
  *,
    base_url: str,
    model: str,
    prompt: str,
) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    payload: dict[str, Any] = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a security triage assistant. Respond with a single JSON object only, "
                    "matching keys: finding_id, decision, final_severity, rationale, remediation."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "temperature": 0,
        "response_format": {"type": "json_object"},
    }
    resp = client.post(url, json=payload)
    resp.raise_for_status()
    data = resp.json()
    return data["choices"][0]["message"]["content"]


def _llm_verdict_for_finding(
    client: httpx.Client,
    *,
    base_url: str,
    model: str,
    finding: Finding,
) -> Verdict:
    prompt = wrap_for_llm(_finding_corpus(finding))
    raw = _chat_completion(client, base_url=base_url, model=model, prompt=prompt)
    parsed = _LLMSingleVerdict.model_validate_json(raw)
    if parsed.finding_id != finding.id:
        raise ValueError("finding_id mismatch in LLM response")
    return Verdict(
        finding_id=parsed.finding_id,
        decision=parsed.decision,
        final_severity=parsed.final_severity,
        rationale=parsed.rationale,
        remediation=parsed.remediation,
        injection_flagged=injection_flagged_for_text(_finding_corpus(finding)),
    )


def review(
    graph: FindingGraph,
    *,
    offline: bool = True,
    model: str | None = None,
    base_url: str | None = None,
    threshold: Severity = "high",
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    max_findings_budget: int = DEFAULT_MAX_FINDINGS_BUDGET,
    http_client: httpx.Client | None = None,
) -> AgentVerdict:
    """Produce schema-valid verdicts for CI and reporting."""
    if offline or not graph.findings:
        return _offline_verdicts(graph, threshold)

    use_model = model or DEFAULT_MODEL
    base = base_url or "http://localhost:11434/v1"
    budget = min(max_findings_budget, len(graph.findings))
    targets = graph.findings[:budget]

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=httpx.Timeout(timeout_seconds))
    verdicts: list[Verdict] = []
    fallback_reason: str | None = None
    fallback_used = False

    try:
        for f in targets:
            try:
                verdicts.append(_llm_verdict_for_finding(client, base_url=base, model=use_model, finding=f))
            except (httpx.HTTPError, json.JSONDecodeError, ValidationError, ValueError, KeyError, IndexError) as exc:
                fallback_used = True
                fallback_reason = f"per-finding schema/HTTP failure: {exc}"
                verdicts.append(
                    Verdict(
                        finding_id=f.id,
                        decision="true_positive" if f.confidence >= 0.7 else "needs_review",
                        final_severity=f.severity,
                        rationale="Fallback to deterministic offline decision after LLM/schema failure.",
                        injection_flagged=injection_flagged_for_text(_finding_corpus(f)),
                    )
                )
        for f in graph.findings[budget:]:
            verdicts.append(
                Verdict(
                    finding_id=f.id,
                    decision="needs_review",
                    final_severity=f.severity,
                    rationale="Skipped LLM triage due to per-run findings budget.",
                    injection_flagged=injection_flagged_for_text(_finding_corpus(f)),
                )
            )
    except httpx.HTTPError as exc:
        if owns_client:
            client.close()
        offline_out = _offline_verdicts(graph, threshold)
        offline_out.mode = "agent"
        offline_out.model = use_model
        offline_out.metadata = VerdictMetadata(
            fallback_used=True,
            fallback_reason=f"connection error: {exc}",
            llm_findings_budget=budget,
        )
        return offline_out
    finally:
        if owns_client:
            client.close()

    blocking = [
        v.finding_id
        for v in verdicts
        if v.decision == "true_positive" and SEVERITY_ORDER[v.final_severity] >= SEVERITY_ORDER[threshold]
    ]
    return AgentVerdict(
        mode="agent",
        model=use_model,
        verdicts=verdicts,
        threat_model_delta=delta_from_findings(graph.findings),
        gate=Gate(threshold=threshold, failed=bool(blocking), blocking_ids=blocking),
        metadata=VerdictMetadata(
            fallback_used=fallback_used,
            fallback_reason=fallback_reason,
            llm_findings_budget=budget,
        ),
    )