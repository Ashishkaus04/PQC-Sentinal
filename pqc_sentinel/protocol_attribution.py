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
import configparser
import os
import re
try:
    import tomllib
except ImportError:          # Python 3.10: no tomllib; fall back to a regex on the description line
    tomllib = None
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from pqc_sentinel import protocol_specs as S

MIN_SCORE = 3          # below this a family is only a hint, not an attribution
META_FILES = ("pyproject.toml", "setup.cfg", "setup.py")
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
    propagated: bool = False         # family taken from the files that import this one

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
        self._file_attr = {}
        self._importers = None

    # ---- import graph (round 6): a key loader or helper often has no protocol evidence of its
    # own; the files that import it do.
    def _module_name(self, path):
        p = Path(path)
        parts = [] if p.name == "__init__.py" else [p.stem]
        d = p.parent
        while (d / "__init__.py").exists() or str(d / "__init__.py") in self.files:
            parts.insert(0, d.name)
            if d.parent == d:
                break
            d = d.parent
        return ".".join(parts)

    def _build_importers(self):
        mods = {path: self._module_name(path) for path in self.files}
        by_mod = {m: path for path, m in mods.items() if m}
        imp = defaultdict(set)
        for path, fi in self.files.items():
            try:
                tree = ast.parse(fi.text)
            except Exception:
                continue
            me = mods[path]
            pkg = me if Path(path).name == "__init__.py" else me.rpartition(".")[0]
            for n in ast.walk(tree):
                names = []
                if isinstance(n, ast.Import):
                    names = [a.name for a in n.names]
                elif isinstance(n, ast.ImportFrom):
                    base = n.module or ""
                    if n.level:
                        up = pkg.split(".") if pkg else []
                        up = up[:len(up) - (n.level - 1)] if n.level > 1 else up
                        base = ".".join(up + ([base] if base else []))
                    names = [base] + [f"{base}.{a.name}" for a in n.names]
                for m in names:
                    if m in by_mod and by_mod[m] != path:
                        imp[by_mod[m]].add(path)
        self._importers = imp

    def importers(self, path, depth=2):
        """Files importing `path`; re-exporting __init__.py files are followed `depth` levels."""
        if self._importers is None:
            self._build_importers()
        out, frontier, seen = set(), {path}, {path}
        for _ in range(depth):
            nxt = set()
            for f in frontier:
                for i in self._importers.get(f, ()):
                    if i in seen:
                        continue
                    seen.add(i)
                    out.add(i)
                    if Path(i).name == "__init__.py":
                        nxt.add(i)
            frontier = nxt
        return out - {path}

    def file_attribution(self, path):
        if path not in self._file_attr:
            self._file_attr[path] = self.attribute(path, 0, "", propagate=False)
        return self._file_attr[path]

    def _via_importers(self, path):
        """The family the importers of this file implement, if they agree (>= 2/3 of the ones
        with a family, at least one, and none dominated by an uncatalogued spec)."""
        fams = Counter()
        for i in self.importers(path):
            a = self.file_attribution(i)
            if a.unknown_dominant:
                return None, 0
            if a.family:
                fams[a.family] += 1
        if not fams:
            return None, 0
        (top, k), total = fams.most_common(1)[0], sum(fams.values())
        d = S.SPEC_FAMILIES[top]
        if d.get("sig") == d.get("kex") == "depends":
            return None, 0       # borrowing "it depends" adds nothing over the file's own rules
        if 3 * k >= 2 * total:
            return top, k
        return None, 0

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

    def attribute(self, path, line=0, library="", propagate=True) -> Attribution:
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
        # Round 8: protocol-specific imports (not the project's own package)
        own_top = self._module_name(path).split(".")[0]
        ext = {m for m in fi.imports if m.split(".")[0] != own_top}
        for fam, mods in S.FAMILY_IMPORTS.items():
            hit = sorted(m for m in ext if any((m == p or m.startswith(p + ".")) and _import_used(p, fi.text)
                                               for p in mods))
            if hit:
                scores[fam] += 3
                ev[fam].append(f"imports {hit[0]}")
        for m in ext:
            mm = _rx(S.RFC_MODULE_RX).match(m)
            if mm and int(mm.group(1)) in self._rfc_fam:
                fam = self._rfc_fam[int(mm.group(1))]
                scores[fam] += 3
                ev[fam].append(f"imports {m}")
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

        # A family that runs over another (webrtc over tls, cms over x509) absorbs its evidence
        # when it has enough of its own: citing DTLS in WebRTC code is evidence for WebRTC.
        for fam, d in S.SPEC_FAMILIES.items():
            if scores.get(fam, 0) >= MIN_SCORE:
                for parent in d.get("within", ()):
                    if parent in scores:
                        scores[fam] += scores.pop(parent)
                        ev[fam].append(f"{parent} evidence (runs over {parent})")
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
        elif propagate:
            fam = None
            if not a.interop:
                # no protocol of its own (at most weak hints): borrow the one of the code that imports it
                fam, k = self._via_importers(path)
                if fam:
                    a.evidence = [f"imported by {k} file(s) implementing {fam}"]
            if not fam:
                # Round 8: what the project says it is (package metadata description)
                fam, why = self._via_identity(path)
                if fam:
                    a.evidence = [why]
            if fam:
                a.family, a.score, a.propagated = fam, MIN_SCORE, True
        return a

    # ---- round 8: project-level protocol evidence, used only when a file has no family of its own
    def _project_root(self, path):
        if not hasattr(self, "_roots"):
            self._roots = {}
        d = Path(path).parent
        chain = []
        while True:
            if d in self._roots:
                root = self._roots[d]
                break
            chain.append(d)
            if any((d / m).is_file() for m in META_FILES):
                root = d
                break
            if d.parent == d:
                root = None
                break
            d = d.parent
        for c in chain:
            self._roots[c] = root
        return root

    @staticmethod
    def _description(root) -> str:
        """The package's one-line description from its metadata (not keywords: they list topics,
        e.g. eciespy's 'bitcoin', not what the package implements)."""
        out = []
        try:
            raw = (root / "pyproject.toml").read_text(encoding="utf-8")
            if tomllib is None:
                out += [m.group(2) for m in re.finditer(r"(?m)^description\s*=\s*([\"'])(.*?)\1\s*$", raw)]
                raise ValueError
            d = tomllib.loads(raw)
            for sec in (d.get("project", {}), d.get("tool", {}).get("poetry", {})):
                if isinstance(sec.get("description"), str):
                    out.append(sec["description"])
        except Exception:
            pass
        try:
            cp = configparser.ConfigParser(interpolation=None)
            cp.read(root / "setup.cfg", encoding="utf-8")
            if cp.has_option("metadata", "description"):
                out.append(cp.get("metadata", "description"))
        except Exception:
            pass
        try:
            m = re.search(r"\bdescription\s*=\s*([\"'])(.{3,300}?)\1", (root / "setup.py").read_text(encoding="utf-8"))
            if m:
                out.append(m.group(2))
        except Exception:
            pass
        return "\n".join(out)

    # ---- round 12: does the project own the formats its crypto produces? Code evidence first.
    def own_system(self, path) -> str:
        """Evidence that the project owns the formats its crypto produces (labeling guide: "the
        project defines the format AND ships both ends"). Round 11 decided this from one English
        sentence (the package description had to say "system", "tool", "service"...). Round 12
        decides it from what the repository contains:

          + it ships programs of its own: two or more console scripts / installed scripts whose
            code lives in the project's own package (not examples, demos, tests or docs). A
            library implementing both ends of someone else's protocol (py-libp2p, HAP-python, the
            AWS Encryption SDK, asyncssh, nkeys, Telethon) ships none;
          - it holds no interface definition for a wire protocol (.proto, .fbs, .tl, .asn1,
            .capnp, .thrift, .avsc): a schema is how a format is shared with other
            implementations (libp2p's protobufs, Autobahn's WAMP flatbuffers, Telegram's .tl);
          - veto only: the package description, when there is one, does not call the project a
            library, implementation, SDK, client, framework or protocol, name an ecosystem, or
            name a protocol family from the spec table. Prose can only take the signal away.

        The per-finding rules add the operation evidence (both halves in the file, or a
        producer plus a consumer elsewhere in the project). Returns a short description of the
        evidence, or ""."""
        root = self._project_root(path)
        if root is None:
            return ""
        if not hasattr(self, "_own"):
            self._own = {}
        if root not in self._own:
            self._own[root] = self._own_evidence(root)
        return self._own[root]

    def _own_evidence(self, root) -> str:
        text = self._description(root).strip()
        if text and _rx(NOT_OWN_RX).search(text):
            return ""
        for fam, d in S.SPEC_FAMILIES.items():
            rx = [d.get("text"), d.get("draft")] + ([rf"(?i)\b{fam}\b"] if "_" not in fam else [])
            if text and (any(r and _rx(r).search(text) for r in rx) or
                         {int(m.group(1)) for m in _rx(S.SPEC_REF_RX).finditer(text)} & set(d["rfcs"])):
                return ""
        progs = _programs(root)
        if len(progs) < MIN_PROGRAMS or _wire_schemas(root):
            return ""
        return f"{len(progs)} programs of its own ({', '.join(progs[:3])}{', ...' if len(progs) > 3 else ''})"

    def _via_identity(self, path):
        root = self._project_root(path)
        if root is None:
            return None, ""
        if not hasattr(self, "_ident"):
            self._ident = {}
        if root not in self._ident:
            text = self._description(root)
            found = []
            for fam, d in S.SPEC_FAMILIES.items():
                rx = [d.get("text"), d.get("draft")] + ([rf"(?i)\b{fam}\b"] if "_" not in fam else [])
                cites = {int(m.group(1)) for m in _rx(S.SPEC_REF_RX).finditer(text)}
                if any(r and _rx(r).search(text) for r in rx) or cites & set(d["rfcs"]):
                    found.append(fam)
            # a family that runs over another one absorbs it (WebRTC over TLS)
            found = [f for f in found if not any(f in S.SPEC_FAMILIES[g].get("within", ()) for g in found)]
            res = (None, "")
            if found and len({_verdict(f) for f in found}) == 1 and not _depends(found[0]):
                res = (found[0], f"package description names {found[0]}: {text.strip()[:80]!r}")
            self._ident[root] = res
        return self._ident[root]


MIN_PROGRAMS = 2
SCHEMA_SUFFIXES = (".proto", ".fbs", ".tl", ".asn", ".asn1", ".capnp", ".thrift", ".avsc")
# entry points and scripts that are not the project's own programs
NOT_PROGRAM_RX = r"(?i)(^|[._/:-])(examples?|demos?|tests?|testing|docs?|benchmarks?|samples?)([._/:-]|$)"
# installed-style files in scripts/ or bin/ that are developer chores, not programs
DEV_SCRIPT_RX = r"(?i)(^|[._-])(release|setup|build|bump|lint|format|ci|dev|gen|generate|update|check|audit|install)([._-]|$)"
SKIP_DIRS = {".git", ".tox", ".nox", "node_modules", "build", "dist", ".venv", "venv", "__pycache__"}


def _top_packages(root):
    """Import names of the project's own top-level packages (flat or src/ layout)."""
    out = set()
    for base in (root, root / "src", root / "lib"):
        try:
            for d in base.iterdir():
                if d.is_dir() and (d / "__init__.py").is_file():
                    out.add(d.name)
        except OSError:
            pass
    return out


def _entry_points(root):
    """name -> "module:func" from pyproject ([project.scripts], [project.gui-scripts],
    [tool.poetry.scripts]), setup.cfg and setup.py console_scripts."""
    eps = {}
    try:
        raw = (root / "pyproject.toml").read_text(encoding="utf-8")
        if tomllib is not None:
            d = tomllib.loads(raw)
            for sec in (d.get("project", {}).get("scripts", {}), d.get("project", {}).get("gui-scripts", {}),
                        d.get("tool", {}).get("poetry", {}).get("scripts", {})):
                eps.update({k: v for k, v in sec.items() if isinstance(v, str)})
        else:                # Python 3.10: read the script tables line by line
            for m in re.finditer(r"(?ms)^\[(?:project\.(?:gui-)?scripts|tool\.poetry\.scripts)\]\s*$(.*?)(?=^\[|\Z)", raw):
                for k, v in re.findall(r"(?m)^\s*[\"']?([\w.-]+)[\"']?\s*=\s*[\"']([^\"']+)[\"']", m.group(1)):
                    eps[k] = v
    except Exception:
        pass
    try:
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(root / "setup.cfg", encoding="utf-8")
        for opt in ("console_scripts", "gui_scripts"):
            if cp.has_option("options.entry_points", opt):
                for ln in cp.get("options.entry_points", opt).splitlines():
                    if "=" in ln:
                        k, v = ln.split("=", 1)
                        eps[k.strip()] = v.strip()
    except Exception:
        pass
    try:
        t = (root / "setup.py").read_text(encoding="utf-8")
        for m in re.finditer(r"[\"']\s*([\w.-]+)\s*=\s*([\w.]+\s*:\s*[\w.]+)\s*[\"']", t):
            eps[m.group(1)] = m.group(2)
    except Exception:
        pass
    return eps


def _programs(root):
    """The project's own programs: entry points whose module is in one of its own packages, plus
    installed-style scripts (no .py suffix, Python shebang) in scripts/ or bin/ that import one of
    its packages (Salt ships salt-master, salt-minion... that way). Examples, demos, tests, docs
    and dev tools don't count."""
    pkgs = _top_packages(root)
    out = set()
    for name, target in _entry_points(root).items():
        mod = target.split(":")[0].strip()
        if mod.split(".")[0] in pkgs and not _rx(NOT_PROGRAM_RX).search(name) and not _rx(NOT_PROGRAM_RX).search(mod):
            out.add(name)
    for sub in ("scripts", "bin"):
        d = root / sub
        if not d.is_dir():
            continue
        for f in sorted(d.iterdir()):
            if not f.is_file() or f.suffix or _rx(NOT_PROGRAM_RX).search(f.name) or _rx(DEV_SCRIPT_RX).search(f.name):
                continue
            try:
                head = f.read_text(encoding="utf-8", errors="ignore")[:4000]
            except OSError:
                continue
            if head.startswith("#!") and "python" in head.splitlines()[0] and any(
                    re.search(rf"(?m)^\s*(from|import)\s+{re.escape(p)}\b", head) for p in pkgs):
                out.add(f.name)
    return sorted(out)


def _wire_schemas(root):
    """Interface-definition files for wire formats (outside tests/examples/docs); stops at the
    first directory that has one."""
    found = []
    for dp, dns, fns in os.walk(root):
        rel = os.path.relpath(dp, root).replace(os.sep, "/")
        dns[:] = [d for d in dns if d not in SKIP_DIRS and not _rx(NOT_PROGRAM_RX).search(d)]
        found += [f"{rel}/{f}" for f in fns if f.endswith(SCHEMA_SUFFIXES)]
        if found:
            break
    return found


NOT_OWN_RX = (r"(?i)\b(librar(y|ies)|implementations?|implements?|bindings?|SDK|clients?|wrappers?|"
              r"framework|protocols?|compliant|specifications?|ecosystem|API)\b")


def _import_used(mod, text) -> bool:
    """False if `mod` is in FAMILY_IMPORT_USE and the file uses none of its protocol API."""
    need = S.FAMILY_IMPORT_USE.get(mod)
    return need is None or _rx(need).search(text) is not None


def _depends(fam):
    d = S.SPEC_FAMILIES[fam]
    return d.get("sig") == d.get("kex") == "depends"


def _verdict(fam):
    if fam == "?":
        return "unknown"
    d = S.SPEC_FAMILIES[fam]
    return "handled" if d.get("handled_by_rules") else (d["sig"], d["kex"])
