"""Pydantic v2 models mirroring contracts/*.schema.json."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanInfo(_Strict):
    tool_version: str
    generated_at: datetime
    offline: bool
    base_ref: str | None = None
    head_ref: str | None = None


class Location(_Strict):
    path: str
    start_line: int = Field(ge=1)
    end_line: int | None = Field(default=None, ge=1)
    snippet: str | None = None


class ChangedFile(_Strict):
    path: str
    language: Literal["go", "python", "kubernetes", "other"]
    status: Literal["added", "modified", "deleted", "renamed"]
    added_lines: list[int] = []
    removed_lines: list[int] = []


class Finding(_Strict):
    id: str
    rule_id: str
    category: Literal["authz", "injection", "ssrf", "command_exec", "k8s_privilege", "rbac", "secrets", "other"]
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    title: str
    description: str | None = None
    location: Location
    source: Literal["astgo", "k8s", "policy", "sarif", "ast_py"]
    cwe: str | None = Field(default=None, pattern=r"^CWE-[0-9]+$")
    trust_boundary: str | None = None
    evidence: list[str] = []


class Edge(_Strict):
    from_: str = Field(alias="from")
    to: str
    kind: Literal["same_symbol", "data_flow", "crosses_boundary", "duplicate_of"]


class FindingGraph(_Strict):
    schema_version: Literal["1.0"]
    scan: ScanInfo
    files: list[ChangedFile]
    findings: list[Finding]
    edges: list[Edge] = []


class Verdict(_Strict):
    finding_id: str
    decision: Literal["true_positive", "false_positive", "needs_review"]
    final_severity: Severity
    rationale: str = Field(max_length=2000)
    remediation: str | None = None
    injection_flagged: bool = False


class ThreatModelChange(_Strict):
    boundary: str
    change: Literal["added", "weakened", "strengthened", "removed"]
    summary: str | None = None
    finding_ids: list[str]


class Gate(_Strict):
    threshold: Severity
    failed: bool
    blocking_ids: list[str]


class VerdictMetadata(_Strict):
    fallback_used: bool = False
    fallback_reason: str | None = None
    llm_findings_budget: int = 0


class AgentVerdict(_Strict):
    schema_version: Literal["1.0"] = "1.0"
    mode: Literal["offline", "agent"]
    model: str | None = None
    verdicts: list[Verdict]
    threat_model_delta: list[ThreatModelChange] = []
    metadata: VerdictMetadata | None = None
    gate: Gate
