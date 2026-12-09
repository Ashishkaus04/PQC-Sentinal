# fullscan.py <scanner_root> <repo_dir> <out.json>: all non-test .py files
import sys, json, os, re
root, rd, out = sys.argv[1:4]; sys.path.insert(0, root)
from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings
skip = re.compile(r'(^|/)(tests?|testing|docs?|examples?|\.git|\.tox|build|dist|node_modules|venv|\.venv)(/|$)')
files = []
for dp, dns, fns in os.walk(rd):
    rel = os.path.relpath(dp, rd)
    dns[:] = [d for d in dns if not skip.search(d)]
    files += [os.path.join(dp, f) for f in fns if f.endswith('.py') and not f.startswith('test_')]
pairs = classify_findings(scan_project(files).findings, files=files)
json.dump([dict(file=os.path.relpath(f.file, rd), line=f.line, op=f.operation, alg=f.algorithm.value, lib=f.library, cls=c.migration_class, rule=c.rule) for f, c in pairs], open(out, 'w'))
print(rd, len(pairs))
