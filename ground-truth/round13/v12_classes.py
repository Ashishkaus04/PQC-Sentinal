# v12-fresh: same matching as v11-fresh/run1_classifier_script.py: first finding inside a core label's range, classes compared.
import sys, json, yaml
from pathlib import Path
from collections import Counter
sys.path.insert(0, '/home/user/pqc-sentinel/ground-truth'); sys.path.insert(0, '/home/user/pqc-sentinel')
from evaluate import in_scope_files
from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings
doc = yaml.safe_load(open('/mnt/project-files/ground-truth/v12-fresh/labels.yaml'))
rows = []; allf = Counter(); allf_repo = {}
for repo, meta in doc['repos'].items():
    rdir = Path('/tmp/gt/v12')/meta['clone_dir']
    files = [str(p) for p, _ in in_scope_files(rdir, meta['scope_dirs'])]
    pairs = classify_findings(scan_project(files).findings, files=files)
    allf_repo[repo] = Counter(c.migration_class for f, c in pairs)
    for f, c in pairs: allf[c.migration_class] += 1
    for l in doc['labels']:
        if l['repo'] != repo or l['scope'] != 'core': continue
        hits = [(f, c) for f, c in pairs if Path(f.file).resolve().relative_to(rdir.resolve()).as_posix() == l['file'] and l['line'] <= f.line <= l['line_end']]
        if hits:
            f, c = hits[0]; rows.append(dict(repo=repo, id=l['id'], label=l['migration_class'], pred=c.migration_class, rule=c.rule))
json.dump(dict(rows=rows, allf=allf, allf_repo={k: dict(v) for k, v in allf_repo.items()}), open('/tmp/run12branch/run1_classes.json', 'w'), indent=1)
def summ(rs, name):
    n = len(rs)
    if not n: print(f"{name}: n=0"); return
    ok = sum(r['label'] == r['pred'] for r in rs); nr = sum(r['pred'] == 'needs_review' for r in rs); wrong = n-ok-nr; com = n-nr
    print(f"{name}: n={n} correct={ok} ({100*ok/n:.1f}%) needs_review={nr} ({100*nr/n:.1f}%) wrong={wrong} ({100*wrong/n:.1f}%) precision_when_committed={100*ok/com if com else 0:.1f}%")
summ(rows, 'ALL')
for rp in doc['repos']: summ([r for r in rows if r['repo'] == rp], '  '+rp)
for cl in ['change_code','blocked_protocol','upgrade_library']: summ([r for r in rows if r['label']==cl], 'label='+cl)
print('confusion', Counter((r['label'], r['pred']) for r in rows).most_common())
print('all findings classes', allf, 'total', sum(allf.values()))
print('wrong groups:')
for k, v in Counter((r['repo'], r['label'], r['pred'], r['rule']) for r in rows if r['pred'] not in (r['label'], 'needs_review')).most_common(): print(' ', v, k)
print('needs_review groups:')
for k, v in Counter((r['repo'], r['label'], r['rule']) for r in rows if r['pred'] == 'needs_review').most_common(): print(' ', v, k)
# repo-averaged (macro) view
rs = {}
for r in rows: rs.setdefault(r['repo'], []).append(r)
mac = [(sum(x['label']==x['pred'] for x in v)/len(v), sum(x['pred']=='needs_review' for x in v)/len(v)) for v in rs.values()]
print(f"repo-averaged over {len(mac)} repos: correct {100*sum(a for a,_ in mac)/len(mac):.1f}% needs_review {100*sum(b for _,b in mac)/len(mac):.1f}%")
