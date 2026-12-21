"""Python AST analyzer for FastAPI and Django code (starter)."""

from __future__ import annotations

import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class PyIssue:
    rule_id: str
    line: int
    message: str


UNSAFE_CALLS = {"eval", "exec"}


def analyze_source(source: str) -> list[PyIssue]:
    """Return issues found in a Python source string."""
    issues: list[PyIssue] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in UNSAFE_CALLS:
            issues.append(PyIssue("py.unsafe-eval", node.lineno, f"call to {node.func.id}()"))
    return issues
