"""
Layer 0 / Objective 1: static + data-flow analysis engine.

Walks a Python source file's AST, resolves imports so we can recognize
crypto calls regardless of how they were imported (`import rsa`,
`from Crypto.PublicKey import RSA`, aliasing, etc.), finds classical-crypto
key-generation calls, and does a simple forward data-flow pass to find
what *operations* (sign/verify/encrypt/decrypt/exchange) are later performed
on the resulting key objects within the same function scope.

This is deliberately a single-function-scope, best-effort analysis for the
MVP — see docs/LIMITATIONS.md for what Phase 2/3 need to add (cross-function
tracing, aliasing through containers, class attributes, etc.).
"""

import ast
from dataclasses import dataclass, field
from pathlib import Path

from analysis_engine.crypto_registry import (
    ALL_KEYGEN_APIS, OPERATION_METHODS, OPERATION_SEVERITY_MODIFIER,
    LIFETIME_HINTS, Algorithm, Category, CryptoAPI,
)


@dataclass
class Finding:
    file: str
    line: int
    variable: str
    algorithm: Algorithm
    category: Category
    severity: int
    qualified_call: str
    context_note: str = ""


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)

    def to_dict(self):
        return {
            "findings": [
                {
                    "file": f.file,
                    "line": f.line,
                    "variable": f.variable,
                    "algorithm": f.algorithm.value,
                    "category": f.category.value,
                    "severity": f.severity,
                    "qualified_call": f.qualified_call,
                    "context_note": f.context_note,
                }
                for f in self.findings
            ]
        }


class ImportResolver(ast.NodeVisitor):
    """Builds a map from local name -> fully-qualified dotted path, so that
    `from Crypto.PublicKey import RSA as R` and `R.generate(...)` still
    resolves to `Crypto.PublicKey.RSA.generate`.
    """

    def __init__(self):
        self.name_map = {}  # local name -> fully qualified module/object path

    def visit_Import(self, node):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self.name_map[local] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module is None:
            self.generic_visit(node)
            return
        for alias in node.names:
            local = alias.asname or alias.name
            self.name_map[local] = f"{node.module}.{alias.name}"
        self.generic_visit(node)


def _resolve_call_path(call_node, name_map):
    """Turn a Call node's func (possibly `a.b.c(...)`) into a best-effort
    fully-qualified dotted string, using the import name_map for the root."""
    parts = []
    node = call_node.func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        root = name_map.get(node.id, node.id)
        parts.append(root)
    else:
        return None
    return ".".join(reversed(parts))


KEYGEN_BY_PATH = {api.qualified_name: api for api in ALL_KEYGEN_APIS}


class CryptoFlowScanner(ast.NodeVisitor):
    """Per-function-scope forward data-flow: assignment from a known keygen
    call taints the target variable; later attribute-call method names on
    that variable (sign/verify/encrypt/decrypt/exchange) become findings."""

    def __init__(self, filename, name_map):
        self.filename = filename
        self.name_map = name_map
        self.results = []
        self.tainted = {}  # var name -> (CryptoAPI, source_line)
        self.function_stack = []  # enclosing function names, innermost last

    def visit_FunctionDef(self, node):
        # Fresh taint scope per function (MVP simplification, see LIMITATIONS.md)
        outer_tainted = self.tainted
        self.tainted = {}
        self.function_stack.append(node.name)
        self.generic_visit(node)
        self.function_stack.pop()
        self.tainted = outer_tainted

    visit_AsyncFunctionDef = visit_FunctionDef

    def _current_scope_name(self):
        # The lifetime heuristic keys off the innermost enclosing function's
        # name, not the filename: a `negotiate_session_key` function is
        # short-lived regardless of which file it happens to live in. Fall
        # back to the filename only for module-level (no enclosing function)
        # crypto usage.
        if self.function_stack:
            return self.function_stack[-1]
        return Path(self.filename).stem

    def _apply_lifetime_adjustment(self, severity):
        adjustment = _lifetime_adjustment(self._current_scope_name())
        if not adjustment:
            return severity, ""
        adjusted = max(1, min(10, severity + adjustment))
        return adjusted, f" (lifetime-heuristic adjustment: {adjustment:+d})"

    def visit_Assign(self, node):
        if isinstance(node.value, ast.Call):
            qual = _resolve_call_path(node.value, self.name_map)
            api = KEYGEN_BY_PATH.get(qual)
            if api and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                var_name = node.targets[0].id
                self.tainted[var_name] = (api, node.lineno)
                severity, note = self._apply_lifetime_adjustment(api.base_severity)
                self.results.append(Finding(
                    file=self.filename, line=node.lineno, variable=var_name,
                    algorithm=api.algorithm, category=api.category,
                    severity=severity, qualified_call=qual,
                    context_note=f"key/parameter generation{note}",
                ))
        self.generic_visit(node)

    def visit_Call(self, node):
        # Looking for <tainted_var>.<operation_method>(...)
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            var_name = node.func.value.id
            method = node.func.attr
            if var_name in self.tainted and method in OPERATION_METHODS:
                api, _ = self.tainted[var_name]
                category = OPERATION_METHODS[method]
                modifier = OPERATION_SEVERITY_MODIFIER.get(category, 0)
                severity = max(1, min(10, api.base_severity + modifier))
                severity, note = self._apply_lifetime_adjustment(severity)
                self.results.append(Finding(
                    file=self.filename, line=node.lineno, variable=var_name,
                    algorithm=api.algorithm, category=category,
                    severity=severity, qualified_call=f"{var_name}.{method}(...)",
                    context_note=f"operation on key from line {self.tainted[var_name][1]}{note}",
                ))
        self.generic_visit(node)


def _lifetime_adjustment(scope_name: str) -> int:
    lower = scope_name.lower()
    bump = 0
    for keyword, delta in LIFETIME_HINTS.items():
        if keyword in lower:
            bump += delta
    return bump


def scan_file(path: str) -> ScanResult:
    source = Path(path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=path)

    resolver = ImportResolver()
    resolver.visit(tree)

    scanner = CryptoFlowScanner(filename=path, name_map=resolver.name_map)
    scanner.visit(tree)

    return ScanResult(findings=scanner.results)


def scan_paths(paths) -> ScanResult:
    combined = ScanResult()
    for p in paths:
        p = Path(p)
        files = [p] if p.is_file() else sorted(p.rglob("*.py"))
        for f in files:
            try:
                combined.findings.extend(scan_file(str(f)).findings)
            except SyntaxError as e:
                print(f"[warn] skipping {f}: {e}")
    return combined
