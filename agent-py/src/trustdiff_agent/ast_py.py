"""Python AST analyzer for FastAPI and Django code."""

from __future__ import annotations

import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class PyIssue:
    rule_id: str
    line: int
    message: str


UNSAFE_CALLS = {"eval", "exec"}
SUBPROCESS_FUNCS = {"run", "call", "Popen", "check_output"}


def analyze_source(source: str) -> list[PyIssue]:
    """Return issues found in a Python source string."""
    tree = ast.parse(source)
    issues: list[PyIssue] = []
    route_funcs: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _is_route_handler(node):
                route_funcs.add(node.name)
                if not _has_auth_dependency(node):
                    issues.append(
                        PyIssue(
                            "py.authz.missing-dependency",
                            node.lineno,
                            f"route handler {node.name} lacks an auth dependency or decorator",
                        )
                    )
        if isinstance(node, ast.Call):
            issues.extend(_check_call(node))

    return issues


def _is_route_handler(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    http_methods = {"get", "post", "put", "patch", "delete"}
    for dec in node.decorator_list:
        target = dec
        if isinstance(dec, ast.Call):
            target = dec.func
        if isinstance(target, ast.Attribute) and target.attr in http_methods:
            return True
        if isinstance(target, ast.Name) and target.id in http_methods:
            return True
    return False


def _has_auth_dependency(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id in {"login_required", "permission_required"}:
            return True
        if isinstance(dec, ast.Attribute) and dec.attr in {"login_required", "requires_auth"}:
            return True
    for arg in node.args.args:
        if arg.annotation is None:
            continue
        ann = ast.unparse(arg.annotation) if hasattr(ast, "unparse") else ""
        if "Depends" in ann and ("auth" in ann.lower() or "current_user" in ann):
            return True
    return False


def _check_call(node: ast.Call) -> list[PyIssue]:
    issues: list[PyIssue] = []
    func = node.func
    if isinstance(func, ast.Name) and func.id in UNSAFE_CALLS:
        issues.append(PyIssue("py.unsafe-eval", node.lineno, f"call to {func.id}()"))
    if isinstance(func, ast.Attribute):
        name = func.attr
        if name in SUBPROCESS_FUNCS and isinstance(func.value, ast.Name) and func.value.id == "subprocess":
            issues.append(PyIssue("py.command_exec.subprocess", node.lineno, f"subprocess.{name}() in changed code"))
        if name in {"get", "post"} and isinstance(func.value, ast.Name) and func.value.id == "requests":
            issues.append(PyIssue("py.ssrf.requests", node.lineno, "requests HTTP call without visible URL allowlist"))
    if isinstance(func, ast.Attribute) and func.attr == "execute" and _looks_like_sql_format(node):
        issues.append(PyIssue("py.injection.sql-format", node.lineno, "SQL built with string formatting"))
    return issues


def _looks_like_sql_format(node: ast.Call) -> bool:
    if node.args:
        arg = node.args[0]
        if isinstance(arg, ast.JoinedStr):
            return True
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
            return True
    return False