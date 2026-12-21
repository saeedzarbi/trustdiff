"""Enrich FindingGraph with Python AST findings from a unified diff."""

from __future__ import annotations

from pathlib import Path

from .ast_py import analyze_source
from .schemas import ChangedFile, Finding, FindingGraph, Location


def enrich_from_diff(graph: FindingGraph, diff_path: Path) -> FindingGraph:
    """Parse python hunks in diff and append ast_py findings to the graph."""
    py_chunks = _python_added_chunks(diff_path.read_text(encoding="utf-8"))
    findings = list(graph.findings)
    known_paths = {f.path for f in graph.files}
    for path, source in py_chunks.items():
        wrapped = _wrap_py(source)
        for issue in analyze_source(wrapped):
            cat = "authz" if "authz" in issue.rule_id else "other"
            sev = "high" if cat == "authz" else "medium"
            findings.append(
                Finding(
                    id=f"PY-{path}-{issue.line}-{issue.rule_id}",
                    rule_id=issue.rule_id,
                    category=cat,
                    severity=sev,
                    confidence=0.88 if cat == "authz" else 0.75,
                    title=issue.message,
                    location=Location(path=path, start_line=issue.line),
                    source="ast_py",
                    trust_boundary="Internet -> API",
                )
            )
        if path not in known_paths:
            graph.files.append(ChangedFile(path=path, language="python", status="modified"))
    return graph.model_copy(update={"findings": findings})


def _python_added_chunks(diff: str) -> dict[str, str]:
    chunks: dict[str, list[str]] = {}
    current = ""
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current = line.removeprefix("+++ b/").strip()
            if not current.endswith(".py"):
                current = ""
            elif current not in chunks:
                chunks[current] = []
            continue
        if current and line.startswith("+") and not line.startswith("+++"):
            chunks[current].append(line[1:])
    return {path: "\n".join(lines) for path, lines in chunks.items() if lines}


def _wrap_py(src: str) -> str:
    if "def " in src and "import " not in src and not src.lstrip().startswith("from "):
        return "from fastapi import APIRouter\nrouter = APIRouter()\n" + src
    return src