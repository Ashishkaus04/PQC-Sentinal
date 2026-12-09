# usage: dump.py <scanner_root> <set> <labels_or_expected> <repos_dir> <out.json>
import sys, json, os, yaml
from pathlib import Path
root, sname, lab, rdir, out = sys.argv[1:6]
sys.path.insert(0, '/tmp/PQC-Sentinel/ground-truth'); sys.path.insert(0, root)
from evaluate import in_scope_files
from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings
import os
from pqc_sentinel.protocol_attribution import Attributor
Attributor._description = staticmethod(lambda root: "Remote management system" if os.environ["STRESS_MODE"]=="system" else "")
doc = yaml.safe_load(open(lab)); res = []
for repo, meta in doc['repos'].items():
    base = Path(rdir) / meta.get('clone_dir', repo)
    if 'scope_dirs' in meta:
        files = [str(p) for p, _ in in_scope_files(base.resolve(), meta['scope_dirs'])]
    else:
        sc = base / meta['scope']
        files = [str(sc)] if sc.is_file() else sorted(str(p) for p in sc.rglob('*.py'))
    pairs = classify_findings(scan_project(files).findings, files=files)
    for f, c in pairs:
        res.append(dict(set=sname, repo=repo, file=Path(f.file).resolve().relative_to(base.resolve()).as_posix(),
                        line=f.line, op=f.operation, alg=f.algorithm.value, cls=c.migration_class, rule=c.rule, guess=c.best_guess))
json.dump(res, open(out, 'w'), indent=0)
print(sname, len(res))
