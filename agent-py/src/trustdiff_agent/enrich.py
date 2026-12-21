"""Enrich FindingGraph with Python AST findings from a unified diff."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .ast_py import analyze_source
from .schemas import ChangedFile, Finding, FindingGraph, Location

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class _PyLine:
    file_line: int
    text: str


def enrich_from_diff(graph: FindingGraph, diff_path: Path) -> FindingGraph:
    """Parse python hunks in diff and append ast_py findings to the graph."""
    py_chunks = _python_added_chunks(diff_path.read_text(encoding="utf-8"))
    findings = list(graph.findings)
    known_paths = {f.path for f in graph.files}
    for path, lines in py_chunks.items():
        source, line_map = _build_source(lines)
        for issue in analyze_source(source):
            file_line = _map_ast_line(issue.line, line_map)
            cat = "authz" if "authz" in issue.rule_id else "other"
            sev = "high" if cat == "authz" else "medium"
            findings.append(
                Finding(
                    id=f"PY-{path}-{file_line}-{issue.rule_id}",
                    rule_id=issue.rule_id,
                    category=cat,
                    severity=sev,
                    confidence=0.88 if cat == "authz" else 0.75,
                    title=issue.message,
                    location=Location(path=path, start_line=file_line),
                    source="ast_py",
                    trust_boundary="Internet -> API",
                )
            )
        if path not in known_paths:
            graph.files.append(ChangedFile(path=path, language="python", status="modified"))
    return graph.model_copy(update={"findings": findings})


def _python_added_chunks(diff: str) -> dict[str, list[_PyLine]]:
    chunks: dict[str, list[_PyLine]] = {}
    current = ""
    new_line = 1
    for raw in diff.splitlines():
        if raw.startswith("@@"):
            m = _HUNK.match(raw)
            new_line = int(m.group(1)) if m else 1
            continue
        if raw.startswith("+++ b/"):
            current = raw.removeprefix("+++ b/").strip()
            if not current.endswith(".py"):
                current = ""
            elif current not in chunks:
                chunks[current] = []
            continue
        if not current:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            chunks[current].append(_PyLine(file_line=new_line, text=raw[1:]))
            new_line += 1
        elif raw.startswith(" "):
            new_line += 1
    return chunks


def _build_source(lines: list[_PyLine]) -> tuple[str, list[int]]:
    """Return wrapped source and a map from 1-based source line -> file line."""
    body = "\n".join(ln.text for ln in lines)
    if "def " in body and "import " not in body and not body.lstrip().startswith("from "):
        prefix = "from fastapi import APIRouter\nrouter = APIRouter()\n"
        source = prefix + body
        offset = 2
    else:
        source = body
        offset = 0
    file_by_src_line: list[int] = []
    for i in range(1, len(source.splitlines()) + 1):
        frag_idx = i - offset - 1
        if 0 <= frag_idx < len(lines):
            file_by_src_line.append(lines[frag_idx].file_line)
        elif lines:
            file_by_src_line.append(lines[-1].file_line)
        else:
            file_by_src_line.append(i)
    return source, file_by_src_line


def _map_ast_line(ast_line: int, line_map: list[int]) -> int:
    idx = ast_line - 1
    if 0 <= idx < len(line_map):
        return line_map[idx]
    return ast_line