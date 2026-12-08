#!/usr/bin/env python3
"""Score a crypto detector against the PQC Sentinel ground-truth labels.

Two ways to feed it findings:
  1. --scanner-root PATH : import PQC Sentinel's pqc_sentinel from PATH and run
     scan_file() on every in-scope file of every repo (no changes to the scanner).
  2. --findings FILE.json : a JSON list (or {"findings": [...]}) of objects with at
     least "repo", "file" (repo-relative), "line"; optional "algorithm". Use this to
     score any other tool.

Matching: a finding matches a label when repo + file are equal and the finding's
line is inside [line, line_end].
  recall    = core labels matched by >= 1 finding / all core labels
  precision = findings that match a core label / (those + findings matching no label)
Findings that land on an "ambiguous" label are ignored (neither right nor wrong).

Usage:
  python evaluate.py --labels labels.yaml --repos-dir ~/gt-repos --scanner-root ..
  (clone each repo into --repos-dir/<clone_dir> at the commit in labels.yaml first;
   see clone_repos.sh)
"""
import argparse, json, re, sys, traceback
from collections import Counter, defaultdict
from pathlib import Path

import yaml

TEST_RE = re.compile(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_test\.py$|_test_common[^/]*\.py$|(^|/)conftest\.py$")


def in_scope_files(repo_dir: Path, scope_dirs):
    for sd in scope_dirs:
        for p in sorted((repo_dir / sd).rglob("*.py")):
            rel = p.relative_to(repo_dir).as_posix()
            if not TEST_RE.search(rel):
                yield p, rel


def run_pqc_scanner(scanner_root, labels_doc, repos_dir, per_file=False, only_repos=None):
    """Run the PQC scanner over every in-scope file of every repo.

    Default: each repo's in-scope files are scanned together as one project
    (scan_project), so data flow can cross modules, which is how the CLI runs.
    --per-file: call scan_file() on each file separately (no cross-file flow).
    """
    sys.path.insert(0, str(Path(scanner_root).resolve()))
    from pqc_sentinel import crypto_scanner  # noqa: E402
    findings, errors = [], []
    for repo, meta in labels_doc["repos"].items():
        if only_repos and repo not in only_repos:
            continue
        rdir = (Path(repos_dir) / meta["clone_dir"]).resolve()
        files = list(in_scope_files(rdir, meta["scope_dirs"]))
        if per_file or not hasattr(crypto_scanner, "scan_project"):
            results = []
            for path, rel in files:
                try:
                    results.append(crypto_scanner.scan_file(str(path)))
                except Exception as e:  # report crashes instead of hiding them
                    errors.append({"repo": repo, "file": rel, "error": f"{type(e).__name__}: {e}"})
        else:
            try:
                results = [crypto_scanner.scan_project([str(p) for p, _ in files])]
            except Exception as e:
                errors.append({"repo": repo, "file": "*", "error": f"{type(e).__name__}: {e}"})
                results = []
        for res in results:
            for e in getattr(res, "errors", []):
                errors.append({"repo": repo, "file": Path(e["file"]).resolve().relative_to(rdir).as_posix()
                               if Path(e["file"]).is_absolute() else e["file"], "error": e["error"]})
            for f in res.findings:
                rel = Path(f.file).resolve().relative_to(rdir).as_posix()
                findings.append({"repo": repo, "file": rel, "line": f.line,
                                 "algorithm": f.algorithm.value, "category": f.category.value,
                                 "call": f.qualified_call, "confidence": getattr(f, "confidence", ""),
                                 "evidence": getattr(f, "evidence", "")})
    return findings, errors


def score(labels, findings):
    by_file = defaultdict(list)
    for l in labels:
        by_file[(l["repo"], l["file"])].append(l)
    matched = defaultdict(list)          # label id -> findings
    fp, ignored, tp_findings = [], [], []
    for f in findings:
        hit = [l for l in by_file.get((f["repo"], f["file"]), []) if l["line"] <= f["line"] <= l["line_end"]]
        if not hit:
            fp.append(f); continue
        core = [l for l in hit if l["scope"] == "core"]
        if core:
            tp_findings.append(f)
            for l in core: matched[l["id"]].append(f)
        else:
            ignored.append(f)
    core = [l for l in labels if l["scope"] == "core"]
    detected = [l for l in core if l["id"] in matched]
    missed = [l for l in core if l["id"] not in matched]
    algo_mismatch = []
    for l in detected:
        for f in matched[l["id"]]:
            if f.get("algorithm") and l["algorithm"] not in ("ANY",) and f["algorithm"] != l["algorithm"]:
                algo_mismatch.append((l, f))
    p_den = len(tp_findings) + len(fp)
    return dict(
        core=len(core), detected=len(detected), missed=missed, fp=fp, ignored=ignored,
        tp_findings=len(tp_findings), algo_mismatch=algo_mismatch,
        recall=len(detected) / len(core) if core else 0.0,
        precision=len(tp_findings) / p_den if p_den else float("nan"),
    )


def fmt_pct(x):
    return "n/a" if x != x else f"{100*x:.1f}%"


def report(labels_doc, findings, errors):
    labels = labels_doc["labels"]
    out = []
    overall = score(labels, findings)
    out.append(f"Overall: precision {fmt_pct(overall['precision'])} "
               f"({overall['tp_findings']} of {overall['tp_findings']+len(overall['fp'])} scored findings correct), "
               f"recall {fmt_pct(overall['recall'])} ({overall['detected']} of {overall['core']} core labels found)\n")
    out.append("| Repo | Core labels | Found | Recall | Findings (scored) | False positives | Precision |")
    out.append("|---|---|---|---|---|---|---|")
    for repo in labels_doc["repos"]:
        s = score([l for l in labels if l["repo"] == repo], [f for f in findings if f["repo"] == repo])
        out.append(f"| {repo} | {s['core']} | {s['detected']} | {fmt_pct(s['recall'])} | "
                   f"{s['tp_findings']+len(s['fp'])} | {len(s['fp'])} | {fmt_pct(s['precision'])} |")
    out.append("")
    act = [l for l in labels if l["scope"] == "core" and l.get("action_needed", True)]
    act_found = [l for l in act if l["id"] not in {m["id"] for m in overall["missed"]}]
    out.append(f"Action-needed recall (core labels excluding already_hybrid): "
               f"{fmt_pct(len(act_found)/len(act) if act else 0)} ({len(act_found)} of {len(act)})\n")
    out.append("Recall by migration class (core labels):\n")
    missed_ids = {m["id"] for m in overall["missed"]}
    for mc, n in Counter(l.get("migration_class") or "unlabeled" for l in labels if l["scope"] == "core").most_common():
        k = sum(1 for l in labels if l["scope"] == "core" and (l.get("migration_class") or "unlabeled") == mc and l["id"] not in missed_ids)
        out.append(f"- {mc}: {k}/{n}")
    out.append("\nRecall by operation (core labels):\n")
    ops = Counter(l["operation"] for l in labels if l["scope"] == "core")
    found_ids = {l["id"] for l in labels if l["scope"] == "core"} - {l["id"] for l in overall["missed"]}
    for op, n in ops.most_common():
        k = sum(1 for l in labels if l["scope"] == "core" and l["operation"] == op and l["id"] in found_ids)
        out.append(f"- {op}: {k}/{n}")
    out.append("\nRecall by algorithm (core labels):\n")
    algs = Counter(l["algorithm"] for l in labels if l["scope"] == "core")
    for a, n in algs.most_common():
        k = sum(1 for l in labels if l["scope"] == "core" and l["algorithm"] == a and l["id"] in found_ids)
        out.append(f"- {a}: {k}/{n}")
    if overall["algo_mismatch"]:
        out.append("\nDetected but with the wrong algorithm:\n")
        for l, f in overall["algo_mismatch"]:
            out.append(f"- {l['id']} {l['file']}:{l['line']} label={l['algorithm']} scanner={f['algorithm']}")
    if overall["fp"]:
        out.append("\nFalse positives:\n")
        for f in overall["fp"]:
            out.append(f"- {f['repo']} {f['file']}:{f['line']} {f.get('algorithm','')} {f.get('category','')} {f.get('call','')}")
    if errors:
        out.append("\nFiles the scanner crashed on:\n")
        for e in errors:
            out.append(f"- {e['repo']} {e['file']}: {e['error']}")
    out.append("\nMissed core labels:\n")
    for l in overall["missed"]:
        out.append(f"- {l['id']} {l['file']}:{l['line']} {l['algorithm']} {l['operation']} ({l['api']})")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True)
    ap.add_argument("--repos-dir", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--scanner-root")
    g.add_argument("--findings")
    ap.add_argument("--dump-findings", help="write the raw findings JSON here")
    ap.add_argument("--per-file", action="store_true", help="scan each file on its own (no cross-file flow)")
    ap.add_argument("--repos", nargs="*", help="only score these repos (e.g. a held-out split)")
    a = ap.parse_args()
    doc = yaml.safe_load(open(a.labels))
    if a.scanner_root:
        findings, errors = run_pqc_scanner(a.scanner_root, doc, a.repos_dir, a.per_file, a.repos)
    else:
        raw = json.load(open(a.findings))
        findings, errors = (raw["findings"] if isinstance(raw, dict) else raw), []
    if a.repos:
        doc = dict(doc, repos={r: m for r, m in doc["repos"].items() if r in a.repos},
                   labels=[l for l in doc["labels"] if l["repo"] in a.repos])
        findings = [f for f in findings if f["repo"] in a.repos]
    if a.dump_findings:
        json.dump({"findings": findings, "errors": errors}, open(a.dump_findings, "w"), indent=2)
    print(report(doc, findings, errors))


if __name__ == "__main__":
    main()
