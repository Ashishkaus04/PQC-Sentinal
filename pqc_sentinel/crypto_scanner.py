"""
Static detector for quantum-vulnerable public-key crypto in Python code.

How it works
------------
The scanner is a small, flow-insensitive abstract interpreter over the AST of a
whole project (or a single file). Every expression evaluates to a set of
abstract values:

    ("t", type_name, origin)   a tracked crypto object (see crypto_registry.KEY_TYPES);
                               origin is the call site that created/loaded it
    ("inst", class) / ("cls", class)      an instance / the class object of a project class
    ("func", qualname) / ("bound", qualname, class)   project functions and methods
    ("mod", module)            a project module
    ("ext", "dotted.path")     anything outside the project, after import resolution
    ("tuple", (vals, ...))     tuples, so `pub, priv = rsa.newkeys(...)` works
    ("str", "...")             string constants (JWT algorithm names, Noise protocol names)

Values flow through local variables, tuple unpacking, `self.x` / class attributes
(including inherited ones), function and method parameters (from every call site in
the project, plus type annotations and defaults), return values, `cls(...)` in
classmethods, `isinstance()` narrowing and `typing.cast()`. The analysis iterates to a
fixed point, then does one last pass that reports findings at:

  * calls to registry SOURCES (key generation / loading / one-shot operations),
  * method calls and property reads on tracked objects that the registry marks as an
    operation (sign, verify, encrypt, decrypt, exchange, load),
  * `.sign/.verify/.encrypt/.decrypt/.exchange` calls on an untyped receiver when an
    argument proves the algorithm (an RSA padding, `ec.ECDSA(...)`, `ec.ECDH()`),
  * three-argument `pow()` (hand-rolled finite-field DH / RSA),
  * config strings such as `jwt.encode(..., algorithm="RS256")`.

Calls into the project's own wrapper functions are never findings: the primitive
call inside the wrapper is.

See docs/LIMITATIONS.md for what this does not do.
"""

from __future__ import annotations

import ast
import functools
import io
import os
import re
import tokenize
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from pqc_sentinel.crypto_registry import (
    BASE_SEVERITY, CLASS_TYPES, CONFIG_CALLS, EVIDENCE_METHODS, JOSE_ALGS, KEY_TYPES,
    LIFETIME_HINTS, NAME_ARG_ALGORITHMS, OPERATION_NAME, OPERATION_SEVERITY_MODIFIER,
    CLI_ALGS, CLI_RULES, CLI_TOOLS, JWT_CALLS, JWT_METHODS, JWT_SYMMETRIC_RE, PQ_PREFIXES, SOURCES,
    STR_ARG_METHODS, STR_ARG_SOURCES, STRING_PASSTHROUGH, SUBPROCESS_SINKS, Algorithm, Category,
    FALLBACK_ALG_HINTS, FALLBACK_GENERATE_RE, FALLBACK_KEY_KWARGS, FALLBACK_KEYCLASS_METHOD_RE,
    FALLBACK_KEYCTOR_RE, FALLBACK_KEYED_OP_WORDS, FALLBACK_KEYFN_RE, FALLBACK_OP_WORDS, FALLBACK_PKG_SUBSTR,
    FALLBACK_PKG_WORDS, FALLBACK_SKIP_PREFIXES, FALLBACK_SYMMETRIC_RE,
    ARG_EVIDENCE_SOURCES, COMMAND_RUNNER_RE, NATIVE_CALLS, SYMMETRIC_KWARG, Effect,
)
import builtins as _builtins
import sys as _sys

_CLI_TOOL_RES = {t: re.compile(r, re.I) for t, r in CLI_TOOLS.items()}
_CLI_RULE_RES = [(t, re.compile(r), op) for t, r, op in CLI_RULES]
_CLI_ALG_RES = [(re.compile(r, re.I), a) for r, a in CLI_ALGS]
_COMMAND_RUNNER = re.compile(COMMAND_RUNNER_RE)
_JWT_SYM_RE = re.compile(JWT_SYMMETRIC_RE, re.I)


def classify_cli(text: str):
    """(tool, operation, algorithm) for a crypto CLI command line, or None."""
    for tool, tre in _CLI_TOOL_RES.items():
        if not tre.search(text):
            continue
        for t, rre, op in _CLI_RULE_RES:
            if t != tool or not rre.search(" " + text):
                continue
            if op is None:
                break
            alg = next((a for are, a in _CLI_ALG_RES if are.search(text)), "ANY")
            if alg == "PQ":
                return None
            return tool, op, alg
    return None


def _effect_evidence(eff, node, args, kws):
    """Apply an Effect's argument evidence. Returns (report?, algorithm or None)."""
    if not eff.arg_algs and not eff.str_algs:
        return True, None
    found = []
    for vals in list(args) + list(kws.values()):
        for v in vals:
            if v[0] == "ext" and eff.arg_algs:
                last = v[1].rsplit(".", 1)[-1]
                for rx, a in eff.arg_algs:
                    if re.search(rx, last):
                        found.append(a)
                        break
            elif v[0] == "str" and eff.str_algs:
                for rx, a in eff.str_algs:
                    if re.search(rx, v[1], re.I):
                        found.append(a)
                        break
    classical = {a for a in found if a not in (None, "PQ")}
    if not classical:
        if found or eff.need_evidence:     # symmetric / post-quantum / nothing to go on
            return False, None
        return True, None
    return True, classical.pop() if len(classical) == 1 else "ANY"

# ---------------------------------------------------------------- structural fallback
_FB_SYM = re.compile(FALLBACK_SYMMETRIC_RE, re.I)
_FB_KEYCTOR = re.compile(FALLBACK_KEYCTOR_RE)
_FB_KEYFN = re.compile(FALLBACK_KEYFN_RE)
_FB_KEYCLASS_METHOD = re.compile(FALLBACK_KEYCLASS_METHOD_RE)
_FB_GENERATE = re.compile(FALLBACK_GENERATE_RE)
_FB_KEY_KW = re.compile(FALLBACK_KEY_KWARGS, re.I)
_FB_ALG_HINTS = [(re.compile(r, re.I), a) for r, a in FALLBACK_ALG_HINTS]
_STDLIB = set(getattr(_sys, "stdlib_module_names", ())) | set(dir(_builtins)) | {"__future__"}


def _fb_words(name):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", name.lower()) if w]


def fallback_eligible(path: str) -> bool:
    """True if `path` is an external call the registry does not model, outside the stdlib."""
    if "." not in path:
        return False
    root = path.split(".", 1)[0]
    if root in _STDLIB or root.startswith("_"):
        return False
    for pre in FALLBACK_SKIP_PREFIXES:
        if path == pre or path.startswith(pre + "."):
            return False
    return not _FB_SYM.search(path)


def fallback_crypto_named(parts) -> bool:
    """Does any package/module/class component name asymmetric crypto?"""
    for comp in parts:
        low = comp.lower()
        if any(sub in low for sub in FALLBACK_PKG_SUBSTR):
            return True
        if any(w in FALLBACK_PKG_WORDS for w in _fb_words(comp)):
            return True
    return False


def fallback_op(name, keyed=False):
    words = _fb_words(name)
    for w in words:
        if w in FALLBACK_OP_WORDS:
            return FALLBACK_OP_WORDS[w]
    if keyed:
        for w in words:
            if w in FALLBACK_KEYED_OP_WORDS:
                return FALLBACK_KEYED_OP_WORDS[w]
    return None


def fallback_alg(path, key_vals=()):
    algs = {KEY_TYPES[v[1]].algorithm for v in key_vals} - {"ANY", "PQ"}
    if len(algs) == 1:
        a = algs.pop()
        return "ECDSA" if a == "EC" else a if a in ("ECDSA", "ECDH", "RSA", "DSA", "X25519", "BLS") else \
            "EdDSA" if a in ("Ed25519", "Ed448", "EdDSA") else "ANY"
    for rx, a in _FB_ALG_HINTS:
        if rx.search(path):
            return a
    return "ANY"


_PQ_PREFIX_ITEMS = sorted(PQ_PREFIXES.items(), key=lambda kv: -len(kv[0]))


def pq_prefix_type(path: str):
    """'pq.kem' / 'pq.sig' if the dotted path lives in a post-quantum-only package."""
    for pre, t in _PQ_PREFIX_ITEMS:
        if path == pre or path.startswith(pre + "."):
            return t
    return None

EMPTY = frozenset()
MAX_SET = 24           # cap on abstract-value set size (keeps the fixed point cheap)
MAX_STR_SET = 24       # cap on the string constants within a set
MAX_FAMILY_SET = 64    # cap on instances/classes of one class family (see _FAMILY)
MAX_ITERATIONS = 10

# Directories never worth scanning: virtualenvs, caches, build output, VCS metadata.
SKIP_DIR_NAMES = {
    ".git", ".hg", ".svn", "__pycache__", ".tox", ".nox", ".venv", "venv", "env", ".env",
    "virtualenv", "site-packages", "dist-packages", "node_modules", "build", "dist", ".eggs",
    ".mypy_cache", ".pytest_cache", ".ruff_cache",
}
TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$")


# ======================================================================================
# Public data model
# ======================================================================================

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
    column: int = 0
    end_line: int = 0
    library: str = ""
    evidence: str = ""        # how the scanner knows: "registry", "type-flow", "argument", ...
    function: str = ""
    hybrid: bool = False      # classical half of a hybrid with a PQ algorithm: no action needed
    confidence_override: str = ""   # set by low-confidence registry entries

    @property
    def status(self) -> str:
        return "hybrid_ok" if self.hybrid else "vulnerable"

    @property
    def confidence(self) -> str:
        if self.confidence_override:
            return self.confidence_override
        return {"registry": "high", "type-flow": "high", "config-string": "high",
                "argument": "medium", "builtin": "low", "fallback": "low"}.get(self.evidence, "medium")

    @property
    def operation(self) -> str:
        return OPERATION_NAME[self.category]


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)       # files that could not be parsed
    files_scanned: int = 0
    files: list = field(default_factory=list)        # paths of every file scanned

    def to_dict(self):
        return {
            "files_scanned": self.files_scanned,
            "findings": [
                {
                    "file": f.file, "line": f.line, "end_line": f.end_line, "column": f.column,
                    "variable": f.variable, "algorithm": f.algorithm.value,
                    "category": f.category.value, "operation": f.operation,
                    "severity": f.severity, "qualified_call": f.qualified_call,
                    "library": f.library, "evidence": f.evidence, "confidence": f.confidence,
                    "function": f.function, "status": f.status,
                    "context_note": f.context_note,
                }
                for f in self.findings
            ],
            "errors": self.errors,
        }


# ======================================================================================
# Loading source files
# ======================================================================================

def read_source(path: str) -> str:
    """Decode a Python file the way the interpreter would (PEP 263 coding cookie,
    BOM), falling back to latin-1 so odd encodings never crash a scan."""
    raw = Path(path).read_bytes()
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    except SyntaxError:
        encoding = "utf-8"
    try:
        return raw.decode(encoding)
    except (UnicodeDecodeError, LookupError):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")


def _is_virtualenv(d: Path) -> bool:
    return (d / "pyvenv.cfg").is_file()


def iter_python_files(root: Path, include_tests: bool = True):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        dirnames[:] = sorted(
            n for n in dirnames
            if n not in SKIP_DIR_NAMES and not n.endswith(".egg-info") and not _is_virtualenv(d / n)
        )
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                p = d / fn
                if not include_tests and TEST_PATH_RE.search(p.relative_to(root).as_posix()):
                    continue
                yield p


def module_name_for(path: Path) -> tuple[str, bool]:
    """Dotted module name from the nearest chain of packages (__init__.py)."""
    path = path.resolve()
    is_pkg = path.name == "__init__.py"
    parts = [] if is_pkg else [path.stem]
    d = path.parent
    while (d / "__init__.py").is_file():
        parts.append(d.name)
        if d.parent == d:
            break
        d = d.parent
    if not parts:
        parts = [path.parent.name or "module"]
    return ".".join(reversed(parts)), is_pkg


# ======================================================================================
# Project model
# ======================================================================================

@dataclass
class ModuleInfo:
    name: str
    path: str
    tree: ast.Module
    is_pkg: bool
    imports: dict = field(default_factory=dict)       # local name -> dotted target
    star_imports: list = field(default_factory=list)
    defs: dict = field(default_factory=dict)          # top-level name -> ("func"|"cls", qualname)
    aliases: dict = field(default_factory=dict)       # top-level name -> [value exprs] (type aliases)


@dataclass
class FuncInfo:
    qname: str
    node: ast.AST
    module: ModuleInfo
    cls: str | None            # owning class qualname for methods
    kind: str                  # function | method | staticmethod | classmethod | property
    parent: str | None         # enclosing function qualname for nested functions
    params: list = field(default_factory=list)    # positional parameter names in order
    kwonly: list = field(default_factory=list)
    locals: set = field(default_factory=set)


@dataclass
class ClassInfo:
    qname: str
    node: ast.ClassDef
    module: ModuleInfo
    methods: dict = field(default_factory=dict)   # name -> function qualname
    base_nodes: list = field(default_factory=list)
    init_fields: list = field(default_factory=list)  # attrs/dataclass: [(init param, attribute)]


_ATTRS_DECORATORS = {"attrs", "s", "define", "frozen", "mutable", "dataclass", "attributes"}
_ATTRS_FIELD_CALLS = {"attrib", "ib", "field", "attr"}


def _decorator_name(d):
    if isinstance(d, ast.Call):
        d = d.func
    return d.id if isinstance(d, ast.Name) else d.attr if isinstance(d, ast.Attribute) else ""


def _synth_init_fields(node: ast.ClassDef):
    """Fields that an attrs/dataclass-generated __init__ assigns, in order."""
    if not any(_decorator_name(d) in _ATTRS_DECORATORS for d in node.decorator_list):
        return []
    out = []
    for s in node.body:
        if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name) \
                and isinstance(s.value, ast.Call) and _decorator_name(s.value.func) in _ATTRS_FIELD_CALLS:
            if any(k.arg == "init" and isinstance(k.value, ast.Constant) and k.value.value is False
                   for k in s.value.keywords):
                continue
            name = s.targets[0].id
            out.append((name.lstrip("_"), name))
        elif isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
            ann = ast.unparse(s.annotation)
            if "ClassVar" in ann:
                continue
            name = s.target.id
            out.append((name.lstrip("_") if _decorator_name(node.decorator_list[0]) != "dataclass" else name, name))
    return out


@functools.lru_cache(maxsize=1 << 16)
def _vkey(x):
    """A sort key for abstract values that does not depend on PYTHONHASHSEED. repr() of a
    frozenset lists its members in hash order, so sorting by repr kept a different subset per
    seed (different results) and could get very slow on nested sets (asyncssh: 8 s to 60+ s)."""
    if isinstance(x, frozenset):
        return ("F",) + tuple(sorted(_vkey(e) for e in x))
    if isinstance(x, tuple):
        return ("T",) + tuple(_vkey(e) for e in x)
    return ("S", type(x).__name__, str(x))


def _namedtuple_fields(node):
    """Field names of `namedtuple("N", "a b")` / `namedtuple("N", ["a", "b"])`, if literal."""
    spec = node.args[1] if len(node.args) > 1 else next(
        (k.value for k in node.keywords if k.arg in ("field_names", "fields")), None)
    if isinstance(spec, ast.Constant) and isinstance(spec.value, str):
        names = spec.value.replace(",", " ").split()
    elif isinstance(spec, (ast.List, ast.Tuple)) and all(
            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in spec.elts):
        names = [e.value for e in spec.elts]
    else:
        return None
    return tuple(names[:16]) if names and all(n.isidentifier() for n in names) else None


# Project class -> its project base classes, set while a project is analysed. A set of instances
# or classes of one family (jwcrypto's ~45 JWA algorithm classes behind one registry dict, all
# subclasses of a common base) may grow to MAX_FAMILY_SET, so dispatch through such a registry
# reaches every algorithm; any other set keeps MAX_SET. A global cap that high made Twisted 60% slower.
_FAMILY: dict = {}


def _one_family(vals):
    common = None
    for v in vals:
        bases = _FAMILY.get(v[1])
        if not bases:
            return False
        common = bases if common is None else common & bases
        if not common:
            return False
    return True


def _cap(s):
    if len(s) > MAX_SET:
        fam = [v for v in s if v[0] in ("inst", "cls")]
        if len(fam) > MAX_SET and _one_family(fam):
            fam = sorted(fam, key=_vkey)[:MAX_FAMILY_SET]
            rest = [v for v in s if v[0] not in ("inst", "cls")]
            return frozenset(fam) | _cap(frozenset(rest))
    if len(s) > MAX_STR_SET:
        strs = [v for v in s if v[0] == "str"]
        if len(strs) > MAX_STR_SET:
            # string constants (command fragments, config names) keep the old, smaller cap so
            # unrelated literals do not pile up in shared helpers (Salt's cmd.run argv)
            drop = set(sorted(strs, key=_vkey)[MAX_STR_SET:])
            s = [v for v in s if v not in drop]
    if len(s) > MAX_SET:
        # keep crypto values preferentially; they are what we report on
        s = frozenset(sorted(s, key=lambda v: (v[0] != "t", _vkey(v)))[:MAX_SET])
    return frozenset(s)


def _assigned_names(body):
    names = set()
    stack = list(body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
            continue
        if isinstance(n, ast.Lambda):
            continue
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            names.add(n.id)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                names.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
        stack.extend(ast.iter_child_nodes(n))
    return names


def _split_words(name: str):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", name.lower()) if w]


def _lifetime_adjustment(scope_name: str) -> int:
    """Severity bump from whole words in the enclosing function's name."""
    words = set(_split_words(scope_name))
    return sum(delta for kw, delta in LIFETIME_HINTS.items() if kw in words)


class Project:
    def __init__(self):
        self.modules: dict[str, ModuleInfo] = {}
        self.funcs: dict[str, FuncInfo] = {}
        self.classes: dict[str, ClassInfo] = {}
        self.errors: list = []
        # fixed-point state
        self.params = defaultdict(lambda: defaultdict(frozenset))
        self.rets = defaultdict(frozenset)
        self.fields = defaultdict(lambda: defaultdict(frozenset))
        self.globals = defaultdict(lambda: defaultdict(frozenset))
        self.func_envs = {}
        self.changed = False
        # results
        self.findings: dict = {}           # site key -> Finding
        self.finding_origin: dict = {}     # site key -> origin key (for refinement)
        self.refine = defaultdict(set)     # origin -> algorithms learnt from cast()/isinstance
        self.uses = defaultdict(set)       # origin -> Categories performed on it
        self.narrowed = defaultdict(set)   # origin -> algorithms it was isinstance()-narrowed to
        self.pq_kem_scopes = set()         # classes/functions that also run ML-KEM (hybrid kex)
        # scope -> {(function qname or None, branch path)} of each ML-KEM call in it
        self.pq_kem_sites = defaultdict(set)
        self._branch_cache = {}
        self.site_nodes = {}               # site -> call node (crypto argv passed to a helper)
        self.returned_cli = set()          # sites of crypto argv literals a command-builder function returns
        self.site_ctx = {}
        self._mro_cache = {}
        self.own_packages = set()

    # ---------------------------------------------------------------- loading
    def add_file(self, path: Path, display: str):
        try:
            source = read_source(str(path))
            tree = ast.parse(source, filename=str(path))
        except (SyntaxError, ValueError, RecursionError) as e:
            self.errors.append({"file": display, "error": f"{type(e).__name__}: {e}"})
            return
        except OSError as e:
            self.errors.append({"file": display, "error": f"{type(e).__name__}: {e}"})
            return
        name, is_pkg = module_name_for(path)
        if name in self.modules:   # duplicate module name (e.g. two setup.py): keep both
            name = f"{name}@{display}"
        mod = ModuleInfo(name=name, path=display, tree=tree, is_pkg=is_pkg)
        if "." in name or is_pkg:
            self.own_packages.add(name.split(".")[0])
        self.modules[name] = mod
        self._index_module(mod)

    def _resolve_relative(self, mod: ModuleInfo, level: int, module: str | None):
        if level == 0:
            return module or ""
        pkg_parts = mod.name.split(".") if mod.is_pkg else mod.name.split(".")[:-1]
        if level - 1 > 0:
            pkg_parts = pkg_parts[: len(pkg_parts) - (level - 1)]
        base = ".".join(pkg_parts)
        if module:
            return f"{base}.{module}" if base else module
        return base

    def _index_module(self, mod: ModuleInfo):
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        mod.imports[a.asname] = a.name
                    else:
                        top = a.name.split(".")[0]
                        mod.imports.setdefault(top, top)
            elif isinstance(node, ast.ImportFrom):
                base = self._resolve_relative(mod, node.level, node.module)
                for a in node.names:
                    if a.name == "*":
                        mod.star_imports.append(base)
                    else:
                        mod.imports[a.asname or a.name] = f"{base}.{a.name}" if base else a.name

        def top_level(stmts):
            for s in stmts:
                if isinstance(s, (ast.If, ast.Try)):
                    top_level(s.body)
                    top_level(getattr(s, "orelse", []))
                    for h in getattr(s, "handlers", []):
                        top_level(h.body)
                    top_level(getattr(s, "finalbody", []))
                elif isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
                    mod.aliases.setdefault(s.targets[0].id, []).append(s.value)
                elif isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name) and s.value is not None:
                    mod.aliases.setdefault(s.target.id, []).append(s.value)
                elif hasattr(ast, "TypeAlias") and isinstance(s, getattr(ast, "TypeAlias")):
                    mod.aliases.setdefault(s.name.id, []).append(s.value)
                elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    mod.defs[s.name] = ("func", f"{mod.name}.{s.name}")
                elif isinstance(s, ast.ClassDef):
                    mod.defs[s.name] = ("cls", f"{mod.name}.{s.name}")

        top_level(mod.tree.body)
        self._index_scope(mod, mod.tree.body, prefix=mod.name, cls=None, parent=None)

    def _index_scope(self, mod, body, prefix, cls, parent):
        stack = list(body)
        while stack:
            s = stack.pop(0)
            if isinstance(s, (ast.If, ast.Try, ast.With, ast.For, ast.While)) and cls is None:
                stack[0:0] = list(getattr(s, "body", [])) + list(getattr(s, "orelse", [])) + \
                    [x for h in getattr(s, "handlers", []) for x in h.body] + list(getattr(s, "finalbody", []))
                continue
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qn = f"{prefix}.{s.name}"
                kind = "function"
                if cls is not None:
                    kind = "method"
                    for d in s.decorator_list:
                        dn = d.id if isinstance(d, ast.Name) else d.attr if isinstance(d, ast.Attribute) else ""
                        if dn in ("staticmethod", "classmethod"):
                            kind = dn
                        elif dn in ("property", "cached_property") and kind == "method":
                            kind = "property"
                a = s.args
                fi = FuncInfo(qn, s, mod, cls, kind, parent,
                              params=[p.arg for p in a.posonlyargs + a.args],
                              kwonly=[p.arg for p in a.kwonlyargs])
                fi.locals = _assigned_names(s.body) | set(fi.params) | set(fi.kwonly) | \
                    ({a.vararg.arg} if a.vararg else set()) | ({a.kwarg.arg} if a.kwarg else set())
                if qn in self.funcs:          # redefinition / @overload: keep the last body
                    if any(isinstance(d, ast.Name) and d.id == "overload" or
                           isinstance(d, ast.Attribute) and d.attr == "overload" for d in s.decorator_list):
                        continue
                self.funcs[qn] = fi
                if cls is not None and (s.name not in self.classes[cls].methods or kind != "method" or True):
                    self.classes[cls].methods[s.name] = qn
                self._index_scope(mod, s.body, prefix=qn, cls=None, parent=qn)
            elif isinstance(s, ast.ClassDef):
                qn = f"{prefix}.{s.name}"
                self.classes[qn] = ClassInfo(qn, s, mod, base_nodes=list(s.bases),
                                             init_fields=_synth_init_fields(s))
                self._index_scope(mod, s.body, prefix=qn, cls=qn, parent=parent)

    # ---------------------------------------------------------------- name resolution
    def resolve_dotted(self, dotted: str, depth=0) -> frozenset:
        if depth > 12:
            return EMPTY
        parts = dotted.split(".")
        for i in range(len(parts), 0, -1):
            m = ".".join(parts[:i])
            if m in self.modules:
                vals = frozenset({("mod", m)})
                for attr in parts[i:]:
                    vals = self.attr_of_vals(vals, attr, depth + 1)
                return vals
        if parts[0] in self.own_packages:
            # part of the scanned package that we did not load (partial scan): it is the
            # project's own code, never a third-party API
            return EMPTY
        return frozenset({("ext", dotted)})

    def module_attr(self, modname: str, name: str, depth=0) -> frozenset:
        if depth > 12:
            return EMPTY
        mod = self.modules[modname]
        if name in mod.defs:
            kind, qn = mod.defs[name]
            return frozenset({(kind, qn)})
        if name in mod.imports:
            return self.resolve_dotted(mod.imports[name], depth + 1)
        if f"{modname}.{name}" in self.modules:
            return frozenset({("mod", f"{modname}.{name}")})
        g = self.globals[modname].get(name)
        if g:
            return g
        for star in mod.star_imports:
            if star in self.modules:
                r = self.module_attr(star, name, depth + 1)
                if r:
                    return r
            else:
                # can't see inside an external star import; best effort
                pass
        return EMPTY

    def mro(self, cq: str) -> list:
        if cq in self._mro_cache:
            return self._mro_cache[cq]
        self._mro_cache[cq] = [cq]          # break cycles
        out, seen = [cq], {cq}
        ci = self.classes.get(cq)
        if ci:
            for b in ci.base_nodes:
                for v in self.eval_static(b, ci.module):
                    if v[0] == "cls" and v[1] not in seen:
                        for x in self.mro(v[1]):
                            if x not in seen:
                                seen.add(x)
                                out.append(x)
        self._mro_cache[cq] = out
        return out

    def ext_bases(self, cq: str) -> list:
        out = []
        for c in self.mro(cq):
            ci = self.classes.get(c)
            if ci:
                for b in ci.base_nodes:
                    for v in self.eval_static(b, ci.module):
                        if v[0] == "ext":
                            out.append(v[1])
        return out

    def eval_static(self, node, mod: ModuleInfo) -> frozenset:
        """Resolve a Name/Attribute chain at module level (bases, decorators, annotations)."""
        if isinstance(node, ast.Name):
            if node.id in mod.defs or node.id in mod.imports:
                return self.module_attr(mod.name, node.id)
            if any(c.qname == f"{mod.name}.{node.id}" for c in []):
                pass
            r = self.module_attr(mod.name, node.id)
            return r or frozenset({("ext", node.id)})
        if isinstance(node, ast.Attribute):
            return self.attr_of_vals(self.eval_static(node.value, mod), node.attr)
        return EMPTY

    def attr_of_vals(self, vals, attr, depth=0) -> frozenset:
        out = set()
        for v in vals:
            out |= self.attr_of(v, attr, depth)
        return frozenset(out)

    def attr_of(self, v, attr, depth=0) -> frozenset:
        k = v[0]
        if k == "ext":
            return frozenset({("ext", f"{v[1]}.{attr}")})
        if k == "mod":
            return self.module_attr(v[1], attr, depth)
        if k == "nt":
            return v[2][v[1].index(attr)] if attr in v[1] else EMPTY
        if k in ("inst", "cls"):
            out = set()
            for c in self.mro(v[1]):
                ci = self.classes.get(c)
                if not ci:
                    continue
                if attr in ci.methods:
                    fq = ci.methods[attr]
                    fi = self.funcs[fq]
                    if fi.kind == "property":
                        if k == "inst":
                            out |= self.rets[fq]
                    elif fi.kind == "staticmethod":
                        out.add(("func", fq))
                    elif fi.kind == "classmethod":
                        out.add(("bound", fq, v[1]))
                    elif k == "inst":
                        out.add(("bound", fq, v[1]))
                    else:
                        out.add(("func", fq))
                    break
                out |= self.fields[c].get(attr, EMPTY)
            # nested classes
            nested = f"{v[1]}.{attr}"
            if nested in self.classes:
                out.add(("cls", nested))
            if not out and k == "cls":
                for b in self.ext_bases(v[1]):
                    out.add(("ext", f"{b}.{attr}"))
            return frozenset(out)
        return EMPTY

    # ---------------------------------------------------------------- annotations
    def annotation_types(self, node, mod: ModuleInfo, depth=0) -> frozenset:
        if node is None or depth > 8:
            return EMPTY
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                return self.annotation_types(ast.parse(node.value, mode="eval").body, mod, depth + 1)
            except SyntaxError:
                return EMPTY
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.annotation_types(node.left, mod, depth + 1) | self.annotation_types(node.right, mod, depth + 1)
        if isinstance(node, (ast.Tuple, ast.List)):
            out = set()
            for e in node.elts:
                out |= self.annotation_types(e, mod, depth + 1)
            return frozenset(out)
        if isinstance(node, ast.Subscript):
            base = self.eval_static(node.value, mod)
            names = {b[1].rsplit(".", 1)[-1] for b in base if b[0] == "ext"}
            if names & {"Union", "Optional", "Annotated", "Final", "ClassVar"}:
                inner = node.slice
                if names & {"Annotated"} and isinstance(inner, ast.Tuple):
                    inner = inner.elts[0]
                return self.annotation_types(inner, mod, depth + 1)
            return EMPTY
        if isinstance(node, (ast.Name, ast.Attribute)):
            # local type alias?
            if isinstance(node, ast.Name) and node.id in mod.aliases and node.id not in mod.defs \
                    and node.id not in mod.imports:
                return self._alias_types(mod, node.id, depth)
            out = set()
            for v in self.eval_static(node, mod):
                if v[0] == "ext" and v[1] in CLASS_TYPES:
                    out |= {("t", t, None) for t in CLASS_TYPES[v[1]]}
                elif v[0] == "cls":
                    out.add(("inst", v[1]))
            if not out and isinstance(node, ast.Name) and node.id in mod.imports:
                # alias defined in another project module
                target = mod.imports[node.id]
                m, _, nm = target.rpartition(".")
                if m in self.modules and nm in self.modules[m].aliases:
                    return self._alias_types(self.modules[m], nm, depth)
            return frozenset(out)
        return EMPTY

    def _alias_types(self, mod, name, depth):
        out = set()
        for value in mod.aliases[name]:
            out |= self.annotation_types(value, mod, depth + 1)
        return frozenset(out)

    # ---------------------------------------------------------------- state updates
    def _merge(self, table, key, vals):
        if not vals:
            return
        old = table[key]
        new = old | vals
        if len(new) != len(old):
            table[key] = _cap(new)
            if table[key] != old:
                self.changed = True

    # ---------------------------------------------------------------- running
    def analyze(self):
        _FAMILY.clear()
        for cq in self.classes:
            bases = frozenset(self.mro(cq)[1:])
            if bases:
                _FAMILY[cq] = bases
        try:
            for _ in range(MAX_ITERATIONS):
                self.changed = False
                self._pass(emit=False)
                if not self.changed:
                    break
            self._pass(emit=True)
            return self._finalize()
        finally:
            _FAMILY.clear()

    def _pass(self, emit):
        for mod in list(self.modules.values()):
            ctx = Ctx(self, mod, None, emit)
            env = {}
            try:
                ctx.walk(mod.tree.body, env, toplevel=True)
                ctx.walk(mod.tree.body, env, toplevel=True, final=True)
            except RecursionError:
                pass
            for k, v in env.items():
                self._merge(self.globals[mod.name], k, v)
        for ci in list(self.classes.values()):
            ctx = Ctx(self, ci.module, None, emit, cls=ci.qname)
            env = {}
            try:
                ctx.walk(ci.node.body, env, toplevel=True, final=True)
            except RecursionError:
                pass
            for k, v in env.items():
                self._merge(self.fields[ci.qname], k, v)
        for fi in list(self.funcs.values()):
            ctx = Ctx(self, fi.module, fi, emit, cls=fi.cls)
            try:
                env = ctx.seed_env()
                ctx.walk(fi.node.body, env)
                ctx.walk(fi.node.body, env, final=True)
            except RecursionError:
                continue
            old = self.func_envs.get(fi.qname, {})
            merged = {k: _cap(old.get(k, EMPTY) | v) for k, v in env.items()}
            if merged != old:
                self.func_envs[fi.qname] = merged
                self.changed = True

    # ---------------------------------------------------------------- reporting
    def emit(self, ctx, node, op, algorithm, call, library, evidence, origin=None, variable="", note="",
             confidence=""):
        key = (ctx.mod.path, node.lineno, node.col_offset, op)
        if key in self.findings:
            f = self.findings[key]
            if f._algs is not None:
                f._algs.add(algorithm)
            # Several calls can reach the same site (a variable that may hold an Ed25519 or an
            # Ed448 class). Which one is evaluated first depends on set order, i.e. on
            # PYTHONHASHSEED; keep the smallest so the report and its fingerprints are stable.
            rank = lambda c, lib, ev, n: (not c, c, lib, ev, not n, n)  # non-empty first, then smallest
            if rank(call, library, evidence, note) < rank(f.qualified_call, f.library, f.evidence, f.context_note):
                f.qualified_call, f.library, f.evidence, f.context_note = call, library, evidence, note
                f.confidence_override = confidence
                if variable:
                    f.variable = variable
            return
        fname = ctx.func.node.name if ctx.func else ""
        f = Finding(
            file=ctx.mod.path, line=node.lineno, variable=variable, algorithm=Algorithm.ANY,
            category=op, severity=0, qualified_call=call, context_note=note,
            column=node.col_offset, end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
            library=library, evidence=evidence, function=fname, confidence_override=confidence,
        )
        f._algs = {algorithm}
        f._origin = origin
        f._scopes = ctx.scope_keys()
        f._func_qname = ctx.func.qname if ctx.func else None
        f._branch = self.branch_path(ctx.func.node if ctx.func else None, node)
        f._node = node
        f._mod = ctx.mod
        self.findings[key] = f

    def _final_algorithm(self, f):
        """The finding's algorithm, or None if it is not a classical usage after all."""
        algs = set(f._algs)
        origin = f._origin
        learned = set(self.refine.get(origin, set())) if origin else set()
        narrowed = self.narrowed.get(origin, set()) if origin else set()
        uses = self.uses.get(origin, set()) if origin else set()
        # A generic loader (load_pem_public_key...) whose result is only ever cast/narrowed
        # to post-quantum types, and never used classically, is post-quantum code.
        if algs == {"ANY"} and f.category == Category.KEY_LOADING and (learned | narrowed) and \
                (learned | narrowed) <= {"PQ"} and not uses:
            return None
        learned.discard("PQ")
        if "ANY" in algs and len(algs) > 1:
            algs.discard("ANY")
        if algs == {"ANY"} and learned:
            algs = set(learned)
        resolved = set()
        for a in algs:
            if a == "EC":
                if f.category == Category.KEY_EXCHANGE or (Category.KEY_EXCHANGE in uses and not
                                                         uses & {Category.SIGNING, Category.VERIFICATION}):
                    a = "ECDH"
                elif learned & {"ECDH"}:
                    a = "ECDH"
                else:
                    a = "ECDSA"
            resolved.add(a)
        if len(resolved) == 1:
            return Algorithm(resolved.pop())
        if resolved and resolved <= {"Ed25519", "Ed448", "EdDSA"}:
            return Algorithm.EdDSA
        return Algorithm.ANY

    # ------------------------------------------------ post-quantum branch guards (round 4)
    def _pq_table_names(self):
        """Names bound anywhere in the project to a container literal of PQ types/ids,
        e.g. signxml's `_public_key_types = {SignatureMethod.ML_DSA_44: mldsa.MLDSA44PublicKey}`."""
        if getattr(self, "_pq_tables", None) is None:
            names = set()
            for mod in self.modules.values():
                for n in ast.walk(mod.tree):
                    if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and \
                            isinstance(n.value, (ast.Dict, ast.Set, ast.List, ast.Tuple)):
                        tgts = n.targets if isinstance(n, ast.Assign) else [n.target]
                        elems = (n.value.values if isinstance(n.value, ast.Dict) else n.value.elts)
                        if elems and all(_PQ_NAME_RE.search(_short(e, 200)) for e in elems):
                            for t in tgts:
                                if isinstance(t, ast.Name):
                                    names.add(t.id)
                                elif isinstance(t, ast.Attribute):
                                    names.add(t.attr)
            self._pq_tables = names
        return self._pq_tables

    def _parents(self, mod):
        cache = self.__dict__.setdefault("_parent_cache", {})
        if mod.path not in cache:
            pm = {}
            for n in ast.walk(mod.tree):
                for c in ast.iter_child_nodes(n):
                    pm[c] = n
            cache[mod.path] = pm
        return cache[mod.path]

    def _pq_guarded(self, f):
        """True if a sign/verify call can only run on a post-quantum key, judged from the
        branch it sits in. Three cheap, syntactic cases (all seen in signxml):
          1. a positive branch whose test uses a PQ lookup table, or a local taken from one
             (`if alg in _private_key_types:`, `t = _public_key_types.get(a); if t is not None:`);
          2. a positive `isinstance(<receiver>, C)` branch where C is a project class that is
             not a key type (the call goes to the project's own wrapper);
          3. the final `else` of an if/elif chain that isinstance-checks the receiver against
             RSA and EC (and maybe DSA) when the project has PQ lookup tables."""
        if f.category not in (Category.SIGNING, Category.VERIFICATION):
            return False
        node, mod = getattr(f, "_node", None), getattr(f, "_mod", None)
        if node is None or not isinstance(getattr(node, "func", None), ast.Attribute):
            return False
        recv = _short(node.func.value, 200)
        tables = self._pq_table_names()
        parents = self._parents(mod)
        # 4. inside a function or class named only for a PQ scheme (jwcrypto's `class _RawMLDSA`
        #    whose `sign` gets a key from a generic `get_op_key()` that can return any type)
        up = node
        while up in parents:
            up = parents[up]
            if isinstance(up, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and \
                    _PQ_NAME_RE.search(up.name) and not _CLASSICAL_NAME_RE.search(up.name):
                return True
        derived = set()
        cur, child = node, None
        chain = []
        while cur in parents:
            child, cur = cur, parents[cur]
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for n in ast.walk(cur):     # locals read out of a PQ table
                    if isinstance(n, ast.Assign) and _mentions(n.value, tables):
                        derived |= {t.id for t in n.targets if isinstance(t, ast.Name)}
                break
            if isinstance(cur, ast.If):
                chain.append((cur, child in cur.body))
        for ifn, positive in chain:
            if positive:
                if tables and _mentions(ifn.test, tables | derived):
                    return True
                for c in _isinstance_tests(ifn.test):
                    if _short(c.args[0], 200) == recv and self._is_project_class(c.args[1], mod):
                        return True
            elif tables and not (len(ifn.orelse) == 1 and isinstance(ifn.orelse[0], ast.If)):
                # final else of a chain: walk back up the elif chain collecting tests
                fams, top = set(), ifn
                while True:
                    tests = _isinstance_tests(top.test)
                    if not tests or any(_short(t.args[0], 200) != recv for t in tests):
                        fams = set()
                        break
                    for t in tests:
                        fams |= set(re.findall(r"\b(rsa|ec|dsa)\.", _short(t.args[1], 200)))
                    up = parents.get(top)
                    if isinstance(up, ast.If) and up.orelse == [top]:
                        top = up
                        continue
                    break
                if {"rsa", "ec"} <= fams:
                    return True
        return False

    def _is_project_class(self, node, mod):
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return False
        name = node.id if isinstance(node, ast.Name) else node.attr
        if self.p_types_of(node, mod):
            return False
        return any(q.rsplit(".", 1)[-1] == name for q in self.classes)

    def p_types_of(self, node, mod):
        try:
            return {t for t in self.annotation_types(node, mod) if t[0] == "t"}
        except Exception:
            return set()

    def branch_path(self, func_node, node):
        if func_node is None or node is None:
            return ()
        paths = self._branch_cache.get(id(func_node))
        if paths is None:
            paths = self._branch_cache[id(func_node)] = (func_node, _branch_paths(func_node))
        return paths[1].get(id(node), ())

    def _is_hybrid_half(self, f):
        """A classical key exchange is the classical half of a hybrid only when ML-KEM runs whenever
        it runs. In the same function: an ML-KEM call must sit in the same branch or an enclosing one
        (aioquic's KeyExchange runs X25519MLKEM768 in one `if` branch and plain X25519/X448/P-256 in
        the others; only the first is hybrid). A function with no ML-KEM of its own borrows from its
        class only if the class runs ML-KEM unconditionally somewhere (e.g. in __init__)."""
        own = [p for q, p in self.pq_kem_sites.get(("func", f._func_qname), ())] if f._func_qname else []
        if own:
            return any(f._branch[:len(p)] == p for p in own)
        for k in f._scopes:
            if k[0] == "cls" and any(p == () for _, p in self.pq_kem_sites.get(k, ())):
                return True
        return False

    def _finalize(self):
        out = []
        for f in self.findings.values():
            alg = self._final_algorithm(f)
            if alg is None:
                continue
            if self._pq_guarded(f):
                continue
            f.algorithm = alg
            sev = BASE_SEVERITY.get(f.algorithm.value, 6) + OPERATION_SEVERITY_MODIFIER.get(f.category, 0)
            note = f.context_note
            if f.function:
                adj = _lifetime_adjustment(f.function)
            else:
                adj = _lifetime_adjustment(Path(f.file).stem)
            if adj:
                note = (note + "; " if note else "") + f"lifetime-heuristic adjustment {adj:+d}"
            f.severity = max(1, min(10, sev + adj))
            if f._scopes & self.pq_kem_scopes and f.algorithm.value in _HYBRID_KEX_ALGS and \
                    f.category in (Category.KEY_GENERATION, Category.KEY_LOADING, Category.KEY_EXCHANGE) and \
                    self._is_hybrid_half(f):
                f.hybrid = True
                f.severity = 1
                note = (note + "; " if note else "") + \
                    "classical half of a hybrid key exchange with ML-KEM in the same class/function: no action needed"
            f.context_note = note
            del f._algs
            del f._origin
            del f._scopes
            f.__dict__.pop("_func_qname", None)
            f.__dict__.pop("_branch", None)
            f.__dict__.pop("_node", None)
            f.__dict__.pop("_mod", None)
            out.append(f)
        out.sort(key=lambda f: (f.file, f.line, f.column))
        return out


def _branch_paths(root):
    """id(node) -> the if/elif/else, conditional-expression and match-case branches it sits in,
    outermost first, as a tuple of (id(branching node), branch)."""
    out = {}
    stack = [(root, ())]
    while stack:
        n, path = stack.pop()
        out[id(n)] = path
        if isinstance(n, (ast.If, ast.IfExp)):
            stack.append((n.test, path))
            body = n.body if isinstance(n.body, list) else [n.body]
            orelse = n.orelse if isinstance(n.orelse, list) else [n.orelse]
            stack.extend((c, path + ((id(n), "body"),)) for c in body)
            stack.extend((c, path + ((id(n), "else"),)) for c in orelse)
        elif isinstance(n, getattr(ast, "Match", ())):
            stack.append((n.subject, path))
            for i, case in enumerate(n.cases):
                stack.append((case, path + ((id(n), i),)))
        else:
            stack.extend((c, path) for c in ast.iter_child_nodes(n))
    return out


_HYBRID_KEX_ALGS = {"X25519", "X448", "ECDH", "DH", "ANY"}
_PQ_NAME_RE = re.compile(r"(?i)ml_?dsa|ml_?kem|slh_?dsa")
_CLASSICAL_NAME_RE = re.compile(r"(?i)rsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|eddsa|hybrid|composite")


def _mentions(node, names):
    return any((isinstance(n, ast.Name) and n.id in names) or (isinstance(n, ast.Attribute) and n.attr in names)
               for n in ast.walk(node))


def _isinstance_tests(test):
    """isinstance(...) calls that must all hold for `test` to be true."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return [c for v in test.values for c in _isinstance_tests(v)]
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance" \
            and len(test.args) == 2:
        return [test]
    return []


def _exits(body):
    """True if a block always leaves the enclosing block (return/raise/continue/break)."""
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))


def _expr_key(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


def _short(node, limit=60):
    try:
        s = ast.unparse(node)
    except Exception:
        return ""
    return s if len(s) <= limit else s[: limit - 3] + "..."


class Ctx:
    """Evaluation context for one function / module body / class body."""

    def __init__(self, project: Project, mod: ModuleInfo, func: FuncInfo | None, emit: bool, cls=None):
        self.p = project
        self.mod = mod
        self.func = func
        self.emit_on = emit
        self.cls = cls
        self.final = False

    def scope_keys(self):
        keys = set()
        if self.cls:
            keys.add(("cls", self.cls))
        if self.func is not None:
            keys.add(("func", self.func.qname))
        return frozenset(keys)

    def _note_pq(self, types, node=None):
        if "pq.kem" in types:
            keys = self.scope_keys()
            self.p.pq_kem_scopes |= keys
            qname = self.func.qname if self.func else None
            path = self.p.branch_path(self.func.node if self.func else None, node)
            for k in keys:
                self.p.pq_kem_sites[k].add((qname, path))

    # ---------------------------------------------------------------- environment
    def seed_env(self):
        fi = self.func
        env = {n: EMPTY for n in fi.locals}
        a = fi.node.args
        all_params = a.posonlyargs + a.args
        defaults = [None] * (len(all_params) - len(a.defaults)) + list(a.defaults)
        for i, (p, d) in enumerate(zip(all_params, defaults)):
            vals = set(self.p.params[fi.qname].get(p.arg, EMPTY))
            vals |= self.p.annotation_types(p.annotation, self.mod)
            if d is not None:
                vals |= self.ev(d, {})
            if i == 0 and fi.cls and fi.kind in ("method", "property"):
                vals.add(("inst", fi.cls))
            if i == 0 and fi.cls and fi.kind == "classmethod":
                vals.add(("cls", fi.cls))
            env[p.arg] = _cap(vals)
        for p, d in zip(a.kwonlyargs, a.kw_defaults):
            vals = set(self.p.params[fi.qname].get(p.arg, EMPTY))
            vals |= self.p.annotation_types(p.annotation, self.mod)
            if d is not None:
                vals |= self.ev(d, {})
            env[p.arg] = _cap(vals)
        return env

    def lookup(self, name, env):
        if name in env:
            return env[name]
        fi = self.func
        while fi is not None and fi.parent:
            penv = self.p.func_envs.get(fi.parent, {})
            if name in penv:
                return penv[name]
            fi = self.p.funcs.get(fi.parent)
        r = self.p.module_attr(self.mod.name, name)
        if r:
            return r
        if name in self.mod.defs or name in self.mod.imports or name in self.mod.aliases:
            return EMPTY
        return frozenset({("ext", name)})      # builtins

    # ---------------------------------------------------------------- statements
    def walk(self, stmts, env, toplevel=False, final=False):
        prev = self.final
        self.final = final or self.final
        for s in stmts:
            self.stmt(s, env, toplevel)
        self.final = prev

    def stmt(self, s, env, toplevel=False):
        ev = self.ev
        if isinstance(s, ast.Assign):
            v = ev(s.value, env)
            for t in s.targets:
                self.assign(t, v, env)
        elif isinstance(s, ast.AnnAssign):
            v = ev(s.value, env) if s.value is not None else EMPTY
            if not any(x[0] == "t" for x in v):
                v = v | self.p.annotation_types(s.annotation, self.mod)
            self.assign(s.target, v, env)
        elif isinstance(s, ast.AugAssign):
            ev(s.value, env)
        elif isinstance(s, ast.Expr):
            ev(s.value, env)
        elif isinstance(s, ast.Return):
            if s.value is not None:
                v = ev(s.value, env)
                self.p.returned_cli.update(x[2] for x in v if x[0] == "cli" and not x[3])
                if self.func is not None:
                    self.p._merge(self.p.rets, self.func.qname, v)
        elif isinstance(s, ast.If) and self.final:
            # Flow-sensitive in the final walk: each branch starts from the same state and
            # the states are joined afterwards (a branch that always exits is dropped).
            narrowed = self.narrowings(s.test, env)
            ev(s.test, env)
            env_b = dict(env)
            env_b.update(narrowed)
            self.walk(s.body, env_b, toplevel)
            for k, v in narrowed.items():
                if env_b.get(k) is v:      # not reassigned: the narrowing ends with the branch
                    env_b[k] = env.get(k, EMPTY)
            env_o = dict(env)
            self.walk(s.orelse, env_o, toplevel)
            self._join(env, [e for e, body in ((env_b, s.body), (env_o, s.orelse)) if not _exits(body)]
                       or [env_b, env_o])
        elif isinstance(s, ast.If):
            narrowed = self.narrowings(s.test, env)
            ev(s.test, env)
            if narrowed:
                env2 = dict(env)
                env2.update(narrowed)
                self.walk(s.body, env2, toplevel)
                for k, v in env2.items():
                    if k not in narrowed:
                        env[k] = _cap(env.get(k, EMPTY) | v)
            else:
                self.walk(s.body, env, toplevel)
            self.walk(s.orelse, env, toplevel)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            it = ev(s.iter, env)
            elems = set()
            for v in it:
                if v[0] == "tuple":
                    for e in v[1]:
                        elems |= e
                elif v[0] == "seq":
                    elems |= v[1]
            if self.final:
                env_l = dict(env)
                self.assign(s.target, frozenset(elems), env_l)
                self.walk(s.body, env_l, toplevel)
                self._join(env, [env, env_l])      # the loop may run zero times
            else:
                self.assign(s.target, frozenset(elems), env)
                self.walk(s.body, env, toplevel)
            self.walk(s.orelse, env, toplevel)
        elif isinstance(s, ast.While):
            ev(s.test, env)
            if self.final:
                env_l = dict(env)
                self.walk(s.body, env_l, toplevel)
                self._join(env, [env, env_l])
            else:
                self.walk(s.body, env, toplevel)
            self.walk(s.orelse, env, toplevel)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = ev(item.context_expr, env)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, v, env)
            self.walk(s.body, env, toplevel)
        elif isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))) and self.final:
            env_t = dict(env)
            self.walk(s.body, env_t, toplevel)
            self.walk(s.orelse, env_t, toplevel)
            outs = [env_t]
            for h in s.handlers:
                env_h = dict(env)
                self._join(env_h, [env, env_t])    # an exception can come from anywhere in body
                if h.type is not None:
                    ev(h.type, env_h)
                self.walk(h.body, env_h, toplevel)
                if not _exits(h.body):
                    outs.append(env_h)
            self._join(env, outs)
            self.walk(s.finalbody, env, toplevel)
        elif isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            self.walk(s.body, env, toplevel)
            for h in s.handlers:
                if h.type is not None:
                    ev(h.type, env)
                self.walk(h.body, env, toplevel)
            self.walk(s.orelse, env, toplevel)
            self.walk(s.finalbody, env, toplevel)
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # analysed on their own; a nested def/class still binds its name locally
            if self.func is not None:
                qn = f"{self.func.qname}.{s.name}"
                if qn in self.p.funcs:
                    env[s.name] = frozenset({("func", qn)})
                elif qn in self.p.classes:
                    env[s.name] = frozenset({("cls", qn)})
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            # function-local (lazy) imports: `import jwt` / `from sigstore.verify import Verifier`;
            # at module level this keeps an import in a `try:` joined with the `except ImportError:`
            # fallback that rebinds the name (jwcrypto's `Ed25519PrivateKey = Unimplemented...`)
            for al in s.names:
                if al.name == "*":
                    continue
                if isinstance(s, ast.Import):
                    local = al.asname or al.name.split(".")[0]
                    target = al.name if al.asname else al.name.split(".")[0]
                else:
                    base = self.p._resolve_relative(self.mod, s.level, s.module)
                    local = al.asname or al.name
                    target = f"{base}.{al.name}" if base else al.name
                vals = self.p.resolve_dotted(target)
                if vals:
                    self.assign(ast.Name(id=local, ctx=ast.Store()), vals, env)
        elif isinstance(s, ast.Raise):
            if s.exc is not None:
                ev(s.exc, env)
        elif isinstance(s, ast.Assert):
            ev(s.test, env)
        elif hasattr(ast, "Match") and isinstance(s, ast.Match):
            ev(s.subject, env)
            if self.final:
                outs = []
                for c in s.cases:
                    env_c = dict(env)
                    self.walk(c.body, env_c, toplevel)
                    outs.append(env_c)
                self._join(env, outs + [dict(env)])
            else:
                for c in s.cases:
                    self.walk(c.body, env, toplevel)
        elif isinstance(s, ast.Delete):
            pass

    @staticmethod
    def _join(env, envs):
        """env := union of the given states (in place)."""
        keys = set()
        for e in envs:
            keys |= e.keys()
        for k in keys:
            env[k] = _cap(frozenset().union(*(e.get(k, EMPTY) for e in envs)))

    def assign(self, target, v, env):
        if isinstance(target, ast.Name):
            if self.final:
                # strong update: in the final (reporting) walk a plain name holds what was
                # last assigned on this path, so `key = cast(MLDSA44PublicKey, ...)` in one
                # branch no longer inherits RSA/EC types from sibling branches.
                env[target.id] = _cap(v)
            else:
                env[target.id] = _cap(env.get(target.id, EMPTY) | v)
        elif isinstance(target, ast.Attribute):
            base = self.ev(target.value, env)
            for b in base:
                if b[0] in ("inst", "cls"):
                    self.p._merge(self.p.fields[b[1]], target.attr, v)
                elif b[0] == "mod":
                    self.p._merge(self.p.globals[b[1]], target.attr, v)
        elif isinstance(target, (ast.Tuple, ast.List)):
            elts = target.elts
            per = [set() for _ in elts]
            if not any(isinstance(e, ast.Starred) for e in elts):
                for x in v:
                    if x[0] == "tuple" and len(x[1]) == len(elts):
                        for i, e in enumerate(x[1]):
                            per[i] |= e
            for e, vals in zip(elts, per):
                self.assign(e.value if isinstance(e, ast.Starred) else e, frozenset(vals), env)
        elif isinstance(target, ast.Subscript):
            self.ev(target.slice, env)
            self._add_to_container(target.value, v, env)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, EMPTY, env)

    def _add_to_container(self, node, v, env):
        """`c[k] = v`, `c.append(v)`, `c.add(v)`: remember element types on container c."""
        crypto = frozenset(x for x in v if x[0] in ("t", "inst", "tuple", "ext", "cls"))
        if not crypto:
            self.ev(node, env)
            return
        if isinstance(node, ast.Name) and node.id in env:
            env[node.id] = _cap(env[node.id] | {("seq", crypto)})
        elif isinstance(node, ast.Attribute):
            for b in self.ev(node.value, env):
                if b[0] in ("inst", "cls"):
                    self.p._merge(self.p.fields[b[1]], node.attr, frozenset({("seq", crypto)}))

    # ---------------------------------------------------------------- narrowing
    def narrowings(self, test, env):
        out = {}
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            for v in test.values:
                out.update(self.narrowings(v, env))
            return out
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance" \
                and len(test.args) == 2:
            key = _expr_key(test.args[0])
            if key is None:
                return out
            types = self.p.annotation_types(test.args[1], self.mod)
            types = frozenset(t for t in types if t[0] == "t")
            if not types:
                return out
            cur = self.ev(test.args[0], env)
            out[key] = self.combine(cur, types)
            for v in cur:
                if v[0] == "t" and v[2] is not None:
                    self.p.narrowed[v[2]] |= {KEY_TYPES[t[1]].algorithm for t in types}
        return out

    def combine(self, cur, types):
        """Narrow/cast `cur` to `types`, keeping origins of compatible values."""
        out = set()
        for t in types:
            if t[0] != "t":
                out.add(t)
                continue
            tn = t[1]
            origins = set()
            for v in cur:
                if v[0] == "t" and (v[1] == tn or v[1].startswith("pyca.any") or
                                    KEY_TYPES[v[1]].library == KEY_TYPES[tn].library and
                                    KEY_TYPES[v[1]].algorithm in ("ANY", KEY_TYPES[tn].algorithm)):
                    origins.add(v[2])
            if origins:
                out |= {("t", tn, o) for o in origins}
            else:
                out.add(("t", tn, None))
        return _cap(out)

    # ---------------------------------------------------------------- expressions
    def ev(self, node, env) -> frozenset:
        if node is None:
            return EMPTY
        m = getattr(self, "ev_" + type(node).__name__, None)
        if m is not None:
            return m(node, env)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.ev(child, env)
            elif isinstance(child, ast.comprehension):
                self.ev(child.iter, env)
                for c in child.ifs:
                    self.ev(c, env)
            elif isinstance(child, ast.keyword):
                self.ev(child.value, env)
        return EMPTY

    def ev_Constant(self, node, env):
        v = node.value
        if isinstance(v, bytes):
            try:
                v = v.decode("ascii")
            except UnicodeDecodeError:
                return EMPTY
        if isinstance(v, str) and len(v) <= 200:
            return frozenset({("str", v)}) | (self._cli_value(v, node) if " " in v else EMPTY)
        return EMPTY

    def ev_JoinedStr(self, node, env):
        """f-strings: constant parts kept, each placeholder replaced by its possible string
        values joined with '|' (or '{}'), so f"{gpg_command()} --detach-sign" is visible."""
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            else:
                vals = self.ev(v.value if isinstance(v, ast.FormattedValue) else v, env)
                strs = sorted(x[1] for x in vals if x[0] == "str")
                parts.append("|".join(strs) if strs else "{}")
        text = "".join(parts)[:300]
        return frozenset({("str", text)}) | self._cli_value(text, node)

    def ev_Name(self, node, env):
        if isinstance(node.ctx, ast.Store):
            return EMPTY
        return self.lookup(node.id, env)

    def ev_Attribute(self, node, env):
        key = _expr_key(node)
        if key is not None and key in env:
            return env[key]
        base = self.ev(node.value, env)
        out = set()
        for v in base:
            if v[0] == "t" and v[1].startswith("fb.key."):
                if "key" in node.attr.lower():
                    out.add(v)
                continue
            if v[0] == "t":
                kt = KEY_TYPES.get(v[1])
                eff = kt.props.get(node.attr) if kt else None
                if eff is not None:
                    origin = v[2]
                    if eff.op is not None:
                        origin = self._site(node) if eff.op in (Category.KEY_LOADING, Category.KEY_GENERATION) else v[2]
                        self._report_op(node, eff.op, kt, v, f"{_short(node.value)}.{node.attr}", "type-flow")
                    out |= {("t", r, origin) for r in eff.returns}
            else:
                out |= self.p.attr_of(v, node.attr)
        return _cap(out)

    def ev_Tuple(self, node, env):
        elems = tuple(self.ev(e, env) for e in node.elts[:24])
        out = {("tuple", elems)} if len(node.elts) <= 8 else set()
        strs = {x[1] for e in elems for x in e if x[0] == "str"}
        if any(_CLI_TOOL_RES[t].search(f) for f in strs for t in _CLI_TOOL_RES):
            text = " ".join(next(iter(sorted(x[1] for x in e if x[0] == "str")), "{}") for e in elems)
            out |= self._cli_value(text, node)
        return frozenset(out)

    ev_List = ev_Tuple

    def ev_Dict(self, node, env):
        vals = set()
        for k in node.keys:
            if k is not None:
                self.ev(k, env)
        for v in node.values:
            vals |= self.ev(v, env)
        kept = frozenset(x for x in vals if x[0] in ("t", "inst", "tuple", "ext", "cls", "nt"))
        return frozenset({("seq", kept)}) if kept else EMPTY

    def _children(self, node, env):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.ev(child, env)
        return EMPTY

    def ev_IfExp(self, node, env):
        narrowed = self.narrowings(node.test, env)
        self.ev(node.test, env)
        if narrowed:
            env2 = dict(env)
            env2.update(narrowed)
            a = self.ev(node.body, env2)
        else:
            a = self.ev(node.body, env)
        return _cap(a | self.ev(node.orelse, env))

    def ev_BoolOp(self, node, env):
        out = set()
        for v in node.values:
            out |= self.ev(v, env)
        return _cap(out)

    def ev_Subscript(self, node, env):
        base = self.ev(node.value, env)
        self.ev(node.slice, env)
        idx = node.slice
        out = set()
        for v in base:
            if v[0] == "tuple":
                if isinstance(idx, ast.Constant) and isinstance(idx.value, int):
                    if -len(v[1]) <= idx.value < len(v[1]):
                        out |= v[1][idx.value]
                elif not isinstance(idx, ast.Slice):
                    for e in v[1]:
                        out |= e
            elif v[0] == "seq":
                out |= v[1]
        return _cap(out)

    def ev_Await(self, node, env):
        return self.ev(node.value, env)

    def ev_NamedExpr(self, node, env):
        v = self.ev(node.value, env)
        self.assign(node.target, v, env)
        return v

    def ev_Starred(self, node, env):
        self.ev(node.value, env)
        return EMPTY

    def ev_Lambda(self, node, env):
        env2 = dict(env)
        for a in node.args.args:
            env2[a.arg] = EMPTY
        self.ev(node.body, env2)
        return EMPTY

    # ---------------------------------------------------------------- calls
    def _site(self, node):
        return (self.mod.path, node.lineno, node.col_offset)

    def _report(self, node, op, algorithm, call, library, evidence, origin=None, variable="", note="",
                confidence=""):
        if self.emit_on and self.final and op is not None:
            self.p.emit(self, node, op, algorithm, call, library, evidence, origin, variable, note, confidence)

    def _report_op(self, node, op, kt, v, call, evidence, note="", confidence="", alg=None):
        origin = v[2]
        if origin is not None:
            self.p.uses[origin].add(op)
        self._report(node, op, alg or kt.algorithm, call, kt.library, evidence, origin=origin,
                     note=note or (f"on key from {Path(origin[0]).name}:{origin[1]}" if origin else ""),
                     confidence=confidence)

    def ev_Call(self, node, env):
        args = [self.ev(a, env) for a in node.args]
        kws = {k.arg: self.ev(k.value, env) for k in node.keywords}
        out = set()
        func = node.func
        if isinstance(func, ast.Attribute):
            recv = self._ext_base_types(self.ev(func.value, env), func.attr)
            meth = func.attr
            typed_hit = False
            for v in recv:
                if v[0] == "t" and v[1].startswith("fb.key."):
                    out |= self._fallback_method(v, meth, node, args, kws)
                    continue
                if v[0] == "t":
                    kt = KEY_TYPES.get(v[1])
                    sm = STR_ARG_METHODS.get((v[1], meth))
                    if sm:
                        out |= {("t", sm[x[1]], self._site(node)) for x in (args[0] if args else EMPTY)
                                if x[0] == "str" and x[1] in sm}
                    if (v[1], meth) in JWT_METHODS:
                        self._jwt_call(JWT_METHODS[(v[1], meth)], f"{v[1]}.{meth}", node, args, kws, env)
                    eff = kt.methods.get(meth) if kt else None
                    if eff is None:
                        continue
                    typed_hit = typed_hit or eff.op is not None
                    origin = v[2]
                    ok, ev_a = _effect_evidence(eff, node, args, kws)
                    if eff.op is not None and ok:
                        alg = ev_a or kt.algorithm
                        if eff.op in (Category.KEY_LOADING, Category.KEY_GENERATION):
                            origin = self._site(node)
                            self._report(node, eff.op, alg, f"{_short(func.value)}.{meth}()", kt.library,
                                         "type-flow", origin=origin, variable=_short(func.value, 40),
                                         confidence=eff.confidence)
                        else:
                            self._report_op(node, eff.op, kt, v, f"{_short(func.value)}.{meth}()", "type-flow",
                                            confidence=eff.confidence, alg=ev_a)
                            if eff.op == Category.KEY_EXCHANGE:
                                self._mark_args_exchange(args, kws)
                            ev_alg = self._evidence_alg(args, kws)
                            if ev_alg and kt.algorithm in ("ANY", "EC"):
                                self._report(node, eff.op, ev_alg, "", kt.library, "type-flow")
                                if v[2] is not None:
                                    self.p.refine[v[2]].add(ev_alg)
                    out |= {("t", r, origin) for r in eff.returns}
                elif v[0] == "str":
                    if meth in ("encode", "decode", "upper", "lower", "strip"):
                        out.add(v)
                elif v[0] in ("seq", "tuple"):
                    if meth in ("pop", "get", "popleft", "setdefault"):
                        out |= v[1] if v[0] == "seq" else frozenset().union(*v[1]) if v[1] else EMPTY
                else:
                    out |= self.call_value(self.p.attr_of(v, meth), node, args, kws, env)
            if meth in NATIVE_CALLS and not typed_hit and not any(
                    v[0] in ("func", "bound", "cls", "inst") or v[0] == "t" and KEY_TYPES[v[1]].methods.get(meth)
                    for v in recv):
                nop, nalg = NATIVE_CALLS[meth]
                self._report(node, nop, nalg, f"{_short(func.value)}.{meth}()", "OpenSSL (native)", "native",
                             note="native OpenSSL call through cffi/ctypes", confidence="medium")
            if meth in ("append", "add", "appendleft", "insert") and node.args:
                self._add_to_container(func.value, args[-1], env)
            elif meth == "extend" and node.args:
                elems = set()
                for v in args[0]:
                    if v[0] == "tuple":
                        for e in v[1]:
                            elems |= e
                    elif v[0] == "seq":
                        elems |= v[1]
                self._add_to_container(func.value, frozenset(elems), env)
            if not typed_hit and meth in EVIDENCE_METHODS:
                alg = self._evidence_alg(args, kws)
                if alg:
                    op = EVIDENCE_METHODS[meth]
                    for v in recv:
                        if v[0] == "t" and v[2] is not None:
                            self.p.uses[v[2]].add(op)
                            if KEY_TYPES[v[1]].algorithm in ("EC", "ANY"):
                                self.p.refine[v[2]].add(alg)
                    if op == Category.KEY_EXCHANGE:
                        self._mark_args_exchange(args, kws)
                    self._report(node, op, alg, f"{_short(func.value)}.{meth}()", "pyca/cryptography",
                                 "argument", variable=_short(func.value, 40),
                                 note="algorithm inferred from the padding/scheme argument")
            if not recv and _COMMAND_RUNNER.search(func.attr):
                self._subprocess(func.attr, node, args, kws)
        elif isinstance(func, ast.Name) and func.id == "super" and not node.args and "super" not in env:
            return self._super()
        else:
            fvals = self.ev(func, env)
            out |= self.call_value(fvals, node, args, kws, env)
            runner = func.id if isinstance(func, ast.Name) else \
                func.slice.value if isinstance(func, ast.Subscript) and isinstance(func.slice, ast.Constant) and \
                isinstance(func.slice.value, str) else ""
            if runner and not fvals and _COMMAND_RUNNER.search(runner):
                self._subprocess(runner, node, args, kws)
        return _cap(out)

    def _ext_base_types(self, recv, meth):
        """A project subclass of an external key class (conda-content-trust's
        `class PrivateKey(MixinKey, Ed25519PrivateKey)`): a method the project does not define
        is the external class's, so the instance also counts as that tracked type."""
        extra = set()
        for v in recv:
            if v[0] != "inst" or self.p.attr_of(v, meth):
                continue
            for b in self.p.ext_bases(v[1]):
                extra |= {("t", t, None) for t in CLASS_TYPES.get(b, ())}
        return recv | extra if extra else recv

    def _super(self):
        """`super()` inside a method of a project class with external bases: those bases, so
        `super().from_private_bytes(b)` resolves to the external classmethod."""
        cq = self.func.cls if self.func is not None else None
        if not cq:
            return EMPTY
        return frozenset(("ext", b) for b in self.p.ext_bases(cq))

    # ---------------------------------------------------------------- crypto CLIs
    def _subprocess(self, path, node, args, kws):
        cmd = args[0] if args else kws.get("args", kws.get("cmd", EMPTY))
        texts, clis = set(), set()

        def collect(vals, depth=0):
            for v in vals:
                if v[0] == "str":
                    texts.add(v[1])
                elif v[0] == "cli":
                    clis.add(v)
                elif v[0] == "tuple" and depth < 3:
                    parts = []          # argv list: classify the joined command line only
                    for e in v[1]:
                        clis.update(x for x in e if x[0] == "cli")
                        strs = sorted(x[1] for x in e if x[0] == "str")
                        parts.append(strs[0] if len(strs) == 1 else "|".join(strs) if strs else "{}")
                    texts.add(" ".join(parts))
                elif v[0] == "seq" and depth < 3:
                    collect(v[1], depth + 1)
        collect(cmd)
        if path.startswith("asyncio.create_subprocess_exec") and len(args) > 1:
            texts.add(" ".join(sorted(x[1] for a in args for x in a if x[0] == "str")))
        reported = False
        for _, (tool, op, alg), site, at_call in sorted(clis, key=repr):
            # at_call: literal handed to a project helper, reported at that call. A literal that a
            # command-builder function returns (securesystemslib's gpg_sign_command()) is reported
            # where the command runs; any other literal (an argv list built and then run here or
            # passed down to a runner helper) is reported where it is written.
            if not at_call and site in self.p.returned_cli:
                self._report(node, op, alg, f"{path}: {tool}", tool, "cli",
                             note="crypto CLI argv built by a helper function", confidence="medium")
            else:
                self._report_at(site, op, alg, f"{tool} (via subprocess)", tool, "cli")
            reported = True
        if reported:
            return
        for text in sorted(texts):
            hit = classify_cli(text)
            if hit:
                tool, op, alg = hit
                self._report(node, op, alg, f"{path}: {tool}", tool, "cli",
                             note=f"crypto CLI in subprocess: {text[:80]}", confidence="medium")
                return

    def _report_at(self, site, op, alg, call, library, evidence):
        """Report at a recorded call site (a project helper called with a crypto argv)."""
        if not (self.emit_on and self.final):
            return
        node = self.p.site_nodes.get(site)
        if node is None:
            return
        ctx = self.p.site_ctx.get(site, self)
        self.p.emit(ctx, node, op, alg, call, library, evidence, None, "", "crypto CLI argv passed to a helper "
                    "that runs it in a subprocess", "medium")

    def _cli_value(self, text, node):
        hit = classify_cli(text)
        if not hit:
            return EMPTY
        site = self._site(node)
        self.p.site_nodes.setdefault(site, node)
        self.p.site_ctx.setdefault(site, self)
        return frozenset({("cli", hit, site, False)})

    def _rehome_cli(self, vals, argnode, callnode):
        """An argv literal passed straight into a project function: report at this call."""
        if not isinstance(argnode, (ast.List, ast.Tuple, ast.Constant, ast.JoinedStr, ast.BinOp)):
            return vals
        out = set()
        for v in vals:
            if v[0] == "cli" and not v[3]:
                site = self._site(callnode)
                self.p.site_nodes[site] = callnode
                self.p.site_ctx[site] = self
                out.add(("cli", v[1], site, True))
            else:
                out.add(v)
        return frozenset(out)

    # ---------------------------------------------------------------- JWT
    def _jwt_call(self, spec, path, node, args, kws, env):
        op, kw, pos = spec
        expr = next((k.value for k in node.keywords if k.arg == kw), None)
        if expr is None and pos is not None and pos < len(node.args):
            expr = node.args[pos]
        if expr is None:
            return       # library default (HS256 for encode); decode without algorithms fails
        opts = next((k.value for k in node.keywords if k.arg == "options"), None)
        if isinstance(opts, ast.Dict):
            for k, v in zip(opts.keys, opts.values):
                if isinstance(k, ast.Constant) and k.value == "verify_signature" and \
                        isinstance(v, ast.Constant) and v.value is False:
                    return
        vals = kws.get(kw, EMPTY) if expr is not None and any(k.arg == kw for k in node.keywords) else \
            (args[pos] if pos is not None and pos < len(args) else EMPTY)
        strs = {v[1] for v in vals if v[0] == "str"}
        for v in vals:
            if v[0] == "tuple":
                for e in v[1]:
                    strs |= {x[1] for x in e if x[0] == "str"}
        if any(s_ in JOSE_ALGS for s_ in strs):
            return       # a literal classical algorithm: the CONFIG_CALLS finding covers it
        if strs and all(_JWT_SYM_RE.match(s_) for s_ in strs) and not self._runtime_expr(expr):
            return       # HMAC only
        if any(any(w in s_.lower() for w in ("ml-dsa", "mldsa", "slh-dsa")) for s_ in strs) and \
                not self._runtime_expr(expr):
            return
        self._report(node, op, "ANY", path, path.split(".")[0], "config-string",
                     note="JWT algorithm chosen at runtime (" + _short(expr, 40) +
                          "); classical if configured as RS*/PS*/ES*/EdDSA, symmetric if HS*",
                     confidence="low")

    def _runtime_expr(self, expr):
        """True if an algorithm argument is not a literal or a module-level constant."""
        if isinstance(expr, ast.Constant):
            return False
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            return any(self._runtime_expr(e) for e in expr.elts)
        if isinstance(expr, ast.Name):
            return self.func is not None and expr.id in self.func.locals
        return True

    def _evidence_alg(self, args, kws):
        algs = set()
        for vals in list(args) + list(kws.values()):
            for v in vals:
                if v[0] == "t" and KEY_TYPES[v[1]].marker:
                    algs.add(KEY_TYPES[v[1]].algorithm)
        return algs.pop() if len(algs) == 1 else None

    def _mark_args_exchange(self, args, kws):
        for vals in list(args) + list(kws.values()):
            for v in vals:
                if v[0] == "t" and v[2] is not None:
                    self.p.uses[v[2]].add(Category.KEY_EXCHANGE)

    def _bind(self, fq, args, kws, offset, implicit=None):
        fi = self.p.funcs.get(fq)
        if fi is None:
            return
        table = self.p.params[fq]
        if implicit is not None and fi.params:
            self.p._merge(table, fi.params[0], frozenset({implicit}))
        for i, vals in enumerate(args):
            j = i + offset
            if j < len(fi.params):
                self.p._merge(table, fi.params[j], vals)
        for k, vals in kws.items():
            if k is not None and (k in fi.params or k in fi.kwonly):
                self.p._merge(table, k, vals)

    def _bind_synth_init(self, cq, args, kws):
        fields_ = []
        for c in reversed(self.p.mro(cq)):
            ci = self.p.classes.get(c)
            if ci:
                fields_ += ci.init_fields
        if not fields_:
            return
        table = self.p.fields[cq]
        for (param, attr), vals in zip(fields_, args):
            self.p._merge(table, attr, vals)
        by_param = dict(fields_)
        for k, vals in kws.items():
            if k in by_param:
                self.p._merge(table, by_param[k], vals)

    def call_value(self, fvals, node, args, kws, env):
        out = set()
        if any(f[0] in ("func", "bound", "cls") for f in fvals):
            # a crypto argv literal handed to a project helper is reported at this call
            args = [self._rehome_cli(a, n, node) for a, n in zip(args, node.args)] + list(args[len(node.args):])
        for f in fvals:
            k = f[0]
            if k == "ext" and f[1] in ("collections.namedtuple", "typing.NamedTuple"):
                fields = _namedtuple_fields(node)
                if fields:
                    out.add(("ntdef", fields))
            elif k == "ntdef":
                elems = [EMPTY] * len(f[1])
                for i, a in enumerate(args[:len(f[1])]):
                    elems[i] = a
                for name, a in kws.items():
                    if name in f[1]:
                        elems[f[1].index(name)] = a
                out.add(("nt", f[1], tuple(_cap(e) for e in elems)))
            elif k == "ext":
                out |= self.call_ext(f[1], node, args, kws)
            elif k == "func":
                self._bind(f[1], args, kws, 0)
                out |= self.p.rets[f[1]]
            elif k == "bound":
                fi = self.p.funcs.get(f[1])
                implicit = ("cls", f[2]) if fi and fi.kind == "classmethod" else ("inst", f[2])
                self._bind(f[1], args, kws, 1, implicit)
                out |= self.p.rets[f[1]]
            elif k == "cls":
                init = None
                for c in self.p.mro(f[1]):
                    ci = self.p.classes.get(c)
                    if ci and "__init__" in ci.methods:
                        init = ci.methods["__init__"]
                        break
                if init:
                    self._bind(init, args, kws, 1, ("inst", f[1]))
                else:
                    self._bind_synth_init(f[1], args, kws)
                out.add(("inst", f[1]))
                # constructing a project subclass of an external crypto class
                for b in self.p.ext_bases(f[1]):
                    if b in SOURCES:
                        out |= self.call_ext(b, node, args, kws)
        return frozenset(out)

    def call_ext(self, path, node, args, kws):
        src = SOURCES.get(path)
        site = self._site(node)
        pq = pq_prefix_type(path)
        if pq is not None and (src is None or not src.op):
            # post-quantum primitive: never a finding; remember it for hybrid detection
            self._note_pq({pq}, node)
            return frozenset({("t", pq, site)})
        if src is not None and path in SYMMETRIC_KWARG:
            kw, rx = SYMMETRIC_KWARG[path]
            strs = {v[1] for v in kws.get(kw, EMPTY) if v[0] == "str"}
            if strs and len(kws.get(kw, EMPTY)) == len(strs) and all(re.search(rx, x) for x in strs):
                return EMPTY        # symmetric key (JWK kty="oct")
        if src is not None:
            alg = src.algorithm
            first = next((r for r in src.returns if r and r != "tuple"), None)
            if alg is None:
                alg = KEY_TYPES[first].algorithm if first else "ANY"
            if path in NAME_ARG_ALGORITHMS:
                names = {v[1] for vals in list(args[:1]) + [kws.get("name", EMPTY)] for v in vals if v[0] == "str"}
                for sub, a in NAME_ARG_ALGORITHMS[path]:
                    if any(sub in n for n in names):
                        alg = a
                        break
            lib = src.library or (KEY_TYPES[first].library if first else "")
            has_arg = not src.requires_arg or len(node.args) > src.requires_arg[0] or \
                any(k.arg == src.requires_arg[1] or src.requires_arg[1] == "*" for k in node.keywords)
            self._note_pq(set(src.returns), node)
            op = src.op
            if src.keygen_unless_arg and not (len(node.args) > src.keygen_unless_arg[0] or
                                              any(k.arg == src.keygen_unless_arg[1] for k in node.keywords)):
                op = Category.KEY_GENERATION
            if op is not None and has_arg:
                self._report(node, op, alg, path, lib, "registry", origin=site, note=src.note,
                             confidence=src.confidence)
            if src.returns and src.returns[0] == "tuple":
                elems = tuple(frozenset({("t", r, site)}) if r else EMPTY for r in src.returns[1:])
                return frozenset({("tuple", elems)})
            return frozenset({("t", r, site) for r in src.returns})
        if path in ARG_EVIDENCE_SOURCES:
            aop, arg_algs, alib = ARG_EVIDENCE_SOURCES[path]
            ok, aalg = _effect_evidence(Effect(aop, arg_algs=arg_algs, need_evidence=True), node, args, kws)
            if ok:
                self._report(node, aop, aalg or "ANY", path, alib, "registry",
                             note="algorithm chosen by a constant argument")
            return EMPTY
        if path in STR_ARG_SOURCES:
            table = STR_ARG_SOURCES[path]
            first = args[0] if args else kws.get("service_name", EMPTY)
            return frozenset({("t", table[x[1]], site) for x in first if x[0] == "str" and x[1] in table})
        if path in STRING_PASSTHROUGH:
            return frozenset(x for x in (args[0] if args else EMPTY) if x[0] in ("str", "cli", "tuple"))
        if path in SUBPROCESS_SINKS:
            self._subprocess(path, node, args, kws)
            return EMPTY
        if path in JWT_CALLS:
            self._jwt_call(JWT_CALLS[path], path, node, args, kws, None)
        if path in ("typing.cast", "typing_extensions.cast") and len(node.args) == 2:
            types = frozenset(t for t in self.p.annotation_types(node.args[0], self.mod) if t[0] == "t")
            cur = args[1]
            if not types:
                return cur
            for v in cur:
                if v[0] == "t" and v[2] is not None:
                    for t in types:
                        if t[0] == "t":
                            self.p.refine[v[2]].add(KEY_TYPES[t[1]].algorithm)
            # cast() never changes the runtime value: keep non-key values (class refs etc.)
            return _cap(self.combine(cur, types) | frozenset(v for v in cur if v[0] != "t"))
        if path in ("pow", "builtins.pow") and len(node.args) == 3 and not (
                isinstance(node.args[1], ast.Constant) or
                isinstance(node.args[1], ast.UnaryOp) and isinstance(node.args[1].operand, ast.Constant)):
            first = node.args[0]
            name = first.id if isinstance(first, ast.Name) else first.attr if isinstance(first, ast.Attribute) else ""
            op = Category.KEY_GENERATION if name.lower() in ("g", "gen", "generator") else Category.KEY_EXCHANGE
            self._report(node, op, "DH", "pow(base, exp, mod)", "none (builtin pow)", "builtin",
                         note="three-argument pow(): hand-rolled modular exponentiation (finite-field DH or raw RSA)")
            return EMPTY
        if path in CONFIG_CALLS:
            kwnames, pos = CONFIG_CALLS[path]
            vals = set()
            for kn in kwnames:
                vals |= kws.get(kn, EMPTY)
            if pos is not None and pos < len(args):
                vals |= args[pos]
            strs = {v[1] for v in vals if v[0] == "str"}
            for v in vals:
                if v[0] == "tuple":
                    for e in v[1]:
                        strs |= {x[1] for x in e if x[0] == "str"}
            hit = sorted(JOSE_ALGS[s] for s in strs if s in JOSE_ALGS)
            if hit:
                alg = hit[0] if len(set(hit)) == 1 else "ANY"
                self._report(node, Category.CONFIGURATION, alg, path, path.split(".")[0], "config-string",
                             note="algorithm chosen by name: " + ", ".join(sorted(s for s in strs if s in JOSE_ALGS)))
            return EMPTY
        return self._fallback_call(path, node, args, kws)

    # ---------------------------------------------------------------- structural fallback
    def _fb_keys(self, args, kws):
        out = set()
        for vals in list(args) + list(kws.values()):
            for v in vals:
                if v[0] == "t":
                    kt = KEY_TYPES.get(v[1])
                    if kt and not kt.marker and not kt.holder and kt.algorithm != "PQ":
                        out.add(v)
        return out

    def _fallback_call(self, path, node, args, kws):
        """Unknown external call: low-confidence findings from names and key arguments."""
        if not fallback_eligible(path):
            return EMPTY
        parts = path.split(".")
        # the project's own modules are never "unknown libraries", even if import resolution missed
        # them (e.g. `google.auth.crypt` in a PEP 420 namespace package indexed as `auth.crypt`)
        mods = self.p.modules
        if any(".".join(parts[:i]) in mods for i in range(1, len(parts))) or \
                any(".".join(parts[j:i]) in mods for i in range(2, len(parts)) for j in range(1, i - 1)):
            return EMPTY
        last = parts[-1]
        site = self._site(node)
        keys = self._fb_keys(args, kws)
        key_kw = any(k.arg and _FB_KEY_KW.match(k.arg) for k in node.keywords)
        crypto_pkg = fallback_crypto_named(parts[:-1])
        alg = fallback_alg(path, keys)
        lib = f"{parts[0]} (unknown library, fallback)"
        nargs = len(node.args) + len(node.keywords)
        op = fallback_op(last, keyed=bool(keys or key_kw))
        key_class_method = len(parts) >= 2 and _FB_KEYCTOR.match(parts[-2]) and _FB_KEYCLASS_METHOD.match(last)
        ctor = bool(_FB_KEYCTOR.match(last) or _FB_KEYFN.match(last) or key_class_method)
        for v in keys:
            if v[2] is not None and op is not None:
                self.p.uses[v[2]].add(op)
        if op is not None and (crypto_pkg or keys or key_kw):
            if op == Category.KEY_EXCHANGE and alg == "ECDSA":
                alg = "ECDH"
            self._report(node, op, alg, path, lib, "fallback", origin=site, confidence="low",
                         note="fallback: operation named in a library the registry does not model")
            return EMPTY
        if ctor and (crypto_pkg or key_kw):
            gen = bool(_FB_GENERATE.search(last)) or \
                (nargs == 0 and re.match(r"(Private|Signing|Secret)", last) is not None)
            if nargs or gen:
                self._report(node, Category.KEY_GENERATION if gen else Category.KEY_LOADING, alg, path, lib,
                             "fallback", origin=site, confidence="low",
                             note="fallback: key constructor/loader in a library the registry does not model")
            return frozenset({("t", f"fb.key.{alg}", site)})
        if key_kw and (last[:1].isupper() or _FB_KEYCLASS_METHOD.match(last)):
            self._report(node, Category.KEY_LOADING, alg, path, lib, "fallback", origin=site, confidence="low",
                         note="fallback: key material passed by keyword to a library the registry does not model")
            return frozenset({("t", f"fb.key.{alg}", site)})
        if keys or key_kw:
            # an object built around a key (a signer, a token, a session): keep tracking it
            return frozenset({("t", f"fb.key.{alg}", (keys and next(iter(keys))[2]) or site)})
        return EMPTY

    def _fallback_method(self, v, meth, node, args, kws):
        """Method call on a key object that only the fallback knows about."""
        alg = v[1].split(".", 2)[2]
        op = fallback_op(meth, keyed=bool(self._fb_keys(args, kws)))
        if op is not None:
            if op == Category.KEY_EXCHANGE and alg == "ECDSA":
                alg = "ECDH"
            if v[2] is not None:
                self.p.uses[v[2]].add(op)
            self._report(node, op, alg, f"{_short(node.func.value)}.{meth}()", "unknown library (fallback)",
                         "fallback", origin=v[2], confidence="low", variable=_short(node.func.value, 40),
                         note="fallback: operation on a key object from a library the registry does not model")
            return EMPTY
        if "key" in meth.lower() or _FB_KEYCLASS_METHOD.match(meth):
            return frozenset({v})
        return EMPTY


# ======================================================================================
# Entry points
# ======================================================================================

def _display_path(p: Path, root: Path | None):
    return str(p)


def scan_project(paths, include_tests: bool = True) -> ScanResult:
    """Scan files/directories as ONE project, so data flow can cross modules."""
    project = Project()
    seen = set()
    count = 0
    scanned = []
    for root in paths:
        root = Path(root)
        if not root.exists():
            project.errors.append({"file": str(root), "error": "path does not exist"})
            continue
        for f in iter_python_files(root, include_tests=include_tests):
            rp = f.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            count += 1
            scanned.append(str(f))
            project.add_file(f, str(f))
    findings = project.analyze()
    return ScanResult(findings=findings, errors=project.errors, files_scanned=count, files=scanned)


def scan_file(path: str) -> ScanResult:
    """Scan one file on its own (flow inside the file only)."""
    return scan_project([path])


def scan_paths(paths, include_tests: bool = True) -> ScanResult:
    """Backwards-compatible name for scan_project()."""
    return scan_project(paths, include_tests=include_tests)
