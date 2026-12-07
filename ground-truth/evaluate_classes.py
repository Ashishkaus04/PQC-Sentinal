#!/usr/bin/env python3
"""Score the stage 3 migration classifier against the labels' migration_class.

For every core label the scanner finds, compare the class of the (first) matching
finding with the label's class. Labels the scanner misses are not counted (that is the
detector's recall, reported by evaluate.py).

Usage:
  python evaluate_classes.py --set v1=labels.yaml:~/gt/v1 --set v2=v2-holdout/labels.yaml:~/gt/v2 \
      --scanner-root .. [--details]
"""
import argparse, os, sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from evaluate import in_scope_files

CLASSES = ["change_code", "upgrade_library", "blocked_protocol", "already_hybrid", "needs_review"]


def run(set_name, labels_path, repos_dir):
    from pqc_sentinel.crypto_scanner import scan_project
    from pqc_sentinel.migration_classifier import classify_findings
    doc = yaml.safe_load(open(labels_path))
    rows = []
    for repo, meta in doc["repos"].items():
        rdir = (Path(os.path.expanduser(repos_dir)) / meta["clone_dir"]).resolve()
        files = [str(p) for p, _ in in_scope_files(rdir, meta["scope_dirs"])]
        res = scan_project(files)
        pairs = classify_findings(res.findings, files=files)
        labels = [l for l in doc["labels"] if l["repo"] == repo and l["scope"] == "core"
                  and l["migration_class"] in CLASSES]
        for l in labels:
            hits = [(f, c) for f, c in pairs
                    if Path(f.file).resolve().relative_to(rdir).as_posix() == l["file"]
                    and l["line"] <= f.line <= l["line_end"]]
            if not hits:
                continue
            f, c = hits[0]
            rows.append(dict(set=set_name, repo=repo, id=l["id"], label=l["migration_class"],
                             pred=c.migration_class, rule=c.rule, provisional="Provisional" in
                             (l.get("migration_note") or ""), note=l.get("migration_note", "")))
    return rows


def table(rows, title):
    out = [f"### {title}", ""]
    n = len(rows)
    ok = sum(r["label"] == r["pred"] for r in rows)
    out.append(f"Agreement: {ok}/{n} = {100*ok/n:.1f}%\n" if n else "No rows\n")
    out.append("| label \\ predicted | " + " | ".join(CLASSES) + " |")
    out.append("|---|" + "---|" * len(CLASSES))
    cm = Counter((r["label"], r["pred"]) for r in rows)
    for a in CLASSES:
        out.append(f"| {a} | " + " | ".join(str(cm[(a, b)]) for b in CLASSES) + " |")
    out.append("")
    per = defaultdict(lambda: [0, 0])
    for r in rows:
        per[r["repo"]][0] += r["label"] == r["pred"]
        per[r["repo"]][1] += 1
    out.append("| Repo | Agree | Total |")
    out.append("|---|---|---|")
    for repo, (a, t) in per.items():
        out.append(f"| {repo} | {a} | {t} |")
    out.append("")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", action="append", required=True, help="name=labels.yaml:repos_dir")
    ap.add_argument("--scanner-root", required=True)
    ap.add_argument("--details", action="store_true")
    a = ap.parse_args()
    sys.path.insert(0, str(Path(a.scanner_root).resolve()))
    rows = []
    for s in a.set:
        name, rest = s.split("=", 1)
        lp, rd = rest.split(":", 1)
        rows += run(name, lp, rd)
    final = [r for r in rows if not r["provisional"]]
    prov = [r for r in rows if r["provisional"]]
    out = table(final, "Labels with a final class")
    if prov:
        out += table(prov, "Labels with a provisional class (v4)")
    out.append("### Disagreements (label -> predicted, rule)\n")
    grp = Counter((r["set"], r["repo"], r["label"], r["pred"], r["rule"], r["provisional"])
                  for r in rows if r["label"] != r["pred"])
    for (s, repo, lab, pred, rule, prov_), k in sorted(grp.items()):
        out.append(f"- {s} {repo}: {k} x {lab} -> {pred} ({rule}){' [provisional label]' if prov_ else ''}")
    if a.details:
        out.append("\n### All rows\n")
        for r in rows:
            out.append(f"- {r['set']} {r['id']}: {r['label']} -> {r['pred']} ({r['rule']})")
    print("\n".join(out))


if __name__ == "__main__":
    main()
