"""
Protocol attribution: which standard does the code around a finding implement, and does it
look like interoperable protocol code at all?

Signals (all structural, none tied to one repo):
  - spec citations in the file (RFC numbers, Internet-Draft names), mapped through
    protocol_specs.SPEC_FAMILIES; neutral citations (primitives, encodings, HTTP) are ignored
  - the same citations in sibling files of the same package (weaker)
  - the file path and protocol names in the file text, from the same family table
  - algorithm identifier tables: a dict or Enum mapping wire identifiers to algorithms
  - wire encoding (struct, int.to_bytes/from_bytes) and network imports

Output per finding: an Attribution with the winning family (or None), whether two families
compete, unknown standards cited, and the generic interop evidence. The classifier turns that
into a class; see migration_rules.RULES ("spec-*" and "interop-unknown").
"""

import ast
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from pqc_sentinel import protocol_specs as S

MIN_SCORE = 3          # below this a family is only a hint, not an attribution
CONFLICT_RATIO = 0.75  # a runner-up this close with a different verdict -> needs review


@lru_cache(maxsize=None)
def _rx(p):
    return re.compile(p)


@dataclass
class FileSignals:
    rfcs: set = field(default_factory=set)
    drafts: set = field(default_factory=set)
    alg_table: str = ""        # name of the identifier table, if any
    wire: bool = False
    network: bool = False
    scopes: list = field(default_factory=list)   # (start, end) of defs/classes, innermost last


def _alg_like(name) -> bool:
    return isinstance(name, str) and _rx(S.ALG_NAME_RX).match(name) is not None


def _expr_name(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return n.attr
    if isinstance(n, ast.Call):
        return _expr_name(n.func)
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    return None


def _alg_table(tree) -> str:
    """A dict literal or Enum class with >= 3 entries, >= 2 of them naming algorithms."""
    for n in ast.walk(tree):
        if isinstance(n, ast.Dict) and len(n.keys) >= 3:
            names = [_expr_name(k) for k in n.keys if k is not None] + [_expr_name(v) for v in n.values]
            if sum(_alg_like(x) for x in names) >= 2:
                return f"dict@{n.lineno}"
        elif isinstance(n, ast.ClassDef) and any(_expr_name(b) and "Enum" in _expr_name(b) or
                                                 _expr_name(b) in ("IntFlag", "Flag") for b in n.bases):
            targets = [t.id for st in n.body if isinstance(st, ast.Assign) for t in st.targets
                       if isinstance(t, ast.Name)]
            if len(targets) >= 3 and sum(_alg_like(t) for t in targets) >= 2:
                return n.name
    return ""


def _wire(tree) -> bool:
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and n.attr in ("pack", "unpack", "unpack_from", "pack_into") \
                and isinstance(n.value, ast.Name) and n.value.id == "struct":
            return True
        if isinstance(n, ast.Attribute) and n.attr in ("from_bytes", "to_bytes"):
            return True
        if isinstance(n, ast.ImportFrom) and n.module == "struct":
            return True
    return False


def file_signals(text: str, imports: set) -> FileSignals:
    fs = FileSignals()
    for m in _rx(S.SPEC_REF_RX).finditer(text):
        fs.rfcs.add(int(m.group(1)))
    fs.drafts = {m.group(0).lower() for m in _rx(S.DRAFT_RX).finditer(text)}
    try:
        tree = ast.parse(text)
    except Exception:
        tree = None
    if tree is not None:
        fs.alg_table = _alg_table(tree)
        fs.wire = _wire(tree)
        fs.scopes = sorted(((n.lineno, n.end_lineno) for n in ast.walk(tree)
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))),
                           key=lambda se: (se[0], -se[1]))
    fs.network = any(m == p or m.startswith(p + ".") for m in imports for p in S.NETWORK_IMPORTS)
    return fs


def _family_of_rfc():
    out = {}
    for fam, d in S.SPEC_FAMILIES.items():
        for r in d["rfcs"]:
            out[r] = fam
    return out


@dataclass
class Attribution:
    family: str = None
    score: int = 0
    evidence: list = field(default_factory=list)
    conflict: str = ""               # runner-up family, if close and different
    unknown_specs: list = field(default_factory=list)
    interop: list = field(default_factory=list)   # generic interop evidence
    unknown_dominant: bool = False   # uncatalogued specs outweigh every known family

    def status(self, kex: bool):
        if not self.family:
            return None
        d = S.SPEC_FAMILIES[self.family]
        if d.get("handled_by_rules"):
            return "handled"
        return d["kex" if kex else "sig"]


class Attributor:
    def __init__(self, files: dict):
        """files: path -> object with .text and .imports (migration_classifier._FileInfo)."""
        self.files = files
        self._sig = {}
        self._rfc_fam = _family_of_rfc()

    def signals(self, path) -> FileSignals:
        if path not in self._sig:
            fi = self.files[path]
            self._sig[path] = file_signals(fi.text, fi.imports)
        return self._sig[path]

    def _dir_rfcs(self, path):
        d = Path(path).parent
        out = set()
        for p in self.files:
            if p != path and Path(p).parent == d:
                out |= self.signals(p).rfcs
        return out

    def _uncatalogued(self, path) -> bool:
        sig = self.signals(path)
        return any(r not in self._rfc_fam and r not in S.NEUTRAL_RFCS for r in sig.rfcs)

    def _interop_siblings(self, path) -> int:
        """Sibling files citing uncatalogued specs, counted only if they are at least a third of the
        package (one stray citation in a big flat package says nothing about this file)."""
        d = Path(path).parent
        sibs = [p for p in self.files if p != path and Path(p).parent == d]
        k = sum(1 for p in sibs if self._uncatalogued(p))
        return k if sibs and k >= 2 and 3 * k >= len(sibs) else 0

    def _scope_text(self, path, line):
        """Source of the innermost function/class around `line` (its docstring and comments
        are the most local statement of which protocol the code implements)."""
        sig = self.signals(path)
        inner = [se for se in sig.scopes if se[0] <= line <= se[1]]
        if not inner:
            return ""
        start, end = min(inner, key=lambda se: se[1] - se[0])
        return "\n".join(self.files[path].text.splitlines()[start - 1:end])

    def attribute(self, path, line=0, library="") -> Attribution:
        fi = self.files[path]
        sig = self.signals(path)
        norm = path.replace("\\", "/")
        scores, ev = Counter(), defaultdict(list)
        lib_fam = S.LIBRARY_FAMILY.get(library)
        if lib_fam:
            scores[lib_fam] += 4
            ev[lib_fam].append(f"uses {library}")
        scope = self._scope_text(path, line) if line else ""
        if scope:
            for r in {int(m.group(1)) for m in _rx(S.SPEC_REF_RX).finditer(scope)}:
                fam = self._rfc_fam.get(r)
                if fam:
                    scores[fam] += 4
                    ev[fam].append(f"enclosing code cites RFC {r}")
            for fam, d in S.SPEC_FAMILIES.items():
                if d.get("text") and _rx(d["text"]).search(scope):
                    scores[fam] += 2
                    ev[fam].append("enclosing code names it")
        for r in sig.rfcs:
            fam = self._rfc_fam.get(r)
            if fam:
                scores[fam] += 3
                ev[fam].append(f"cites RFC {r}")
        for dr in sig.drafts:
            for fam, d in S.SPEC_FAMILIES.items():
                if _rx(d["draft"]).search(dr):
                    scores[fam] += 3
                    ev[fam].append(f"cites {dr}")
        for fam, d in S.SPEC_FAMILIES.items():
            if d.get("path") and _rx(d["path"]).search(norm):
                scores[fam] += 2
                ev[fam].append("path")
            if d.get("text") and _rx(d["text"]).search(fi.text):
                scores[fam] += 2
                ev[fam].append("names it")
        # Uncatalogued standards compete as a pseudo-family "?": if the code cites a spec the table
        # doesn't know more than any known family, don't attribute it to the known one.
        unknown_rfcs = {r for r in sig.rfcs if r not in self._rfc_fam and r not in S.NEUTRAL_RFCS}
        if unknown_rfcs:
            scores["?"] += 3 * len(unknown_rfcs)
            ev["?"].append("cites uncatalogued " + ", ".join(f"RFC {r}" for r in sorted(unknown_rfcs)[:3]))
        if scope:
            local_unknown = {int(m.group(1)) for m in _rx(S.SPEC_REF_RX).finditer(scope)} & unknown_rfcs
            if local_unknown:
                scores["?"] += 4 * len(local_unknown)
        sib = self._interop_siblings(path)
        if sib:
            scores["?"] += min(4, 2 * sib)
            ev["?"].append(f"{sib} sibling file(s) cite uncatalogued specs")
        dir_fams = Counter(self._rfc_fam[r] for r in self._dir_rfcs(path) if r in self._rfc_fam)
        for fam, k in dir_fams.items():
            scores[fam] += min(2, k)
            ev[fam].append("package cites it")

        a = Attribution()
        a.unknown_specs = sorted(f"RFC {r}" for r in sig.rfcs
                                 if r not in self._rfc_fam and r not in S.NEUTRAL_RFCS)
        a.unknown_specs += sorted(dr for dr in sig.drafts
                                  if not any(_rx(d["draft"]).search(dr) for d in S.SPEC_FAMILIES.values()))
        if sig.alg_table:
            a.interop.append(f"algorithm table {sig.alg_table}")
        if sib >= 2:
            a.interop.append(f"package: {sib} sibling files implement an uncatalogued spec")
        if sig.wire:
            a.interop.append("wire encoding")
        if sig.network:
            a.interop.append("network code")
        if a.unknown_specs:
            a.interop.append("cites " + ", ".join(a.unknown_specs[:3]))

        ranked = scores.most_common()
        if ranked and ranked[0][0] == "?":
            # an uncatalogued spec dominates: no family, and hand rules shouldn't claim it either
            a.unknown_dominant = ranked[0][1] >= MIN_SCORE
            a.evidence = ev["?"]
            return a
        if ranked and ranked[0][1] >= MIN_SCORE:
            a.family, a.score = ranked[0]
            a.evidence = ev[a.family]
            for fam, sc in ranked[1:]:
                if sc >= max(MIN_SCORE, CONFLICT_RATIO * a.score) and _verdict(fam) != _verdict(a.family):
                    a.conflict = fam
                    break
        return a


def _verdict(fam):
    if fam == "?":
        return "unknown"
    d = S.SPEC_FAMILIES[fam]
    return "handled" if d.get("handled_by_rules") else (d["sig"], d["kex"])
