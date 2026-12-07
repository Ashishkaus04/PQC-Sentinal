#!/usr/bin/env python3
"""Score the migration classifier against a class probe (expected_classes.yaml).

Keys are repo:file:line, with `*` globs allowed in file and line (fnmatch). The most specific
matching key wins (longest key). Every scanner finding in scope must match a key; unmatched
findings are listed and counted as missing labels.

`needs_review` is never counted as correct: the truth is always one of the four real classes.
The report gives three numbers: correct, abstained (needs_review), wrong; and precision when
the classifier commits (correct / (correct + wrong)).

Usage:
  python evaluate_probe.py v5-class-probe/expected_classes.yaml ~/gt/v5 --scanner-root ..
      [--drop-family dnssec,oauth1]    # ablation: pretend these protocol families aren't in the table
      [--drop-context NAME,...]        # same for hand contexts in migration_rules.CONTEXTS
"""
import argparse, fnmatch, os, sys
from collections import Counter
from pathlib import Path

import yaml


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("expected")
    ap.add_argument("repos_dir")
    ap.add_argument("--scanner-root", required=True)
    ap.add_argument("--drop-context", default="")
    ap.add_argument("--drop-family", default="", help="ablation: remove these protocol_specs families")
    ap.add_argument("--legacy", action="store_true",
                    help="approximate the stage 3 classifier: no spec-*/interop rules, default change_code")
    a = ap.parse_args()
    sys.path.insert(0, str(Path(a.scanner_root).resolve()))
    from pqc_sentinel import migration_rules as R
    for c in filter(None, a.drop_context.split(",")):
        R.CONTEXTS.pop(c)
        R.RULES[:] = [r for r in R.RULES if c not in r["when"].get("context", []) + r["when"].get("context_all", [])]
    if a.legacy:
        R.RULES[:] = [r for r in R.RULES if not r["id"].startswith(("spec-", "interop-"))]
        R.RULES[-1] = dict(R.RULES[-1], **{"class": "change_code"})
    from pqc_sentinel import protocol_specs as S
    for fam in filter(None, a.drop_family.split(",")):
        S.SPEC_FAMILIES.pop(fam)
    from pqc_sentinel.crypto_scanner import scan_project
    from pqc_sentinel.migration_classifier import classify_findings

    doc = yaml.safe_load(open(a.expected))
    exp = doc["expected"]
    tally = Counter()
    lines = []
    for repo, meta in doc["repos"].items():
        rdir = (Path(os.path.expanduser(a.repos_dir)) / repo).resolve()
        scope = rdir / meta["scope"]
        res = scan_project([str(scope)], include_tests=False)
        pairs = classify_findings(res.findings, files=res.files)
        for f, c in sorted(pairs, key=lambda p: (p[0].file, p[0].line)):
            rel = Path(f.file).resolve().relative_to(rdir).as_posix()
            key = f"{repo}:{rel}:{f.line}"
            keys = [k for k in exp if fnmatch.fnmatchcase(key, k)]
            if not keys:
                tally["unlabeled"] += 1
                lines.append(f"?? {key} (no expected class) -> {c.migration_class} {c.rule}")
                continue
            want = exp[max(keys, key=len)]
            got = c.migration_class
            if want == "scanner_fp":
                tally["fp"] += 1
                lines.append(f"FP {key} (scanner false positive) -> {got} {c.rule}")
                continue
            mark = "OK" if got == want else ("RV" if got == "needs_review" else "XX")
            tally[mark] += 1
            guess = f" guess={c.best_guess}" if got == "needs_review" and getattr(c, "best_guess", "") else ""
            lines.append(f"{mark} {key} {want} -> {got} {c.rule}{guess} {c.contexts}")
    print("\n".join(lines))
    n = tally["OK"] + tally["RV"] + tally["XX"]
    committed = tally["OK"] + tally["XX"]
    print(f"\ncorrect {tally['OK']}/{n} = {100*tally['OK']/max(n,1):.0f}%, "
          f"needs_review {tally['RV']}, wrong {tally['XX']}, "
          f"precision when committed {tally['OK']}/{committed} = {100*tally['OK']/max(committed,1):.0f}%"
          + (f", UNLABELED {tally['unlabeled']}" if tally["unlabeled"] else "")
          + (f"; {tally['fp']} scanner false positives not scored" if tally["fp"] else ""))


if __name__ == "__main__":
    main()
