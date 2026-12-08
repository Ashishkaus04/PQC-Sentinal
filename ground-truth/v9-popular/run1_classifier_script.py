import sys, os, yaml, json
from pathlib import Path
from collections import Counter, defaultdict
sys.path.insert(0, '/mnt/project-files/ground-truth'); sys.path.insert(0, '/home/user/pqcmain')
from evaluate import in_scope_files
from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings
doc=yaml.safe_load(open('v9-popular/labels.yaml'))
rows=[]; allf=Counter(); allf_tier=defaultdict(Counter)
for repo,meta in doc['repos'].items():
    rdir=Path('/home/user/v9')/meta['clone_dir']
    files=[str(p) for p,_ in in_scope_files(rdir, meta['scope_dirs'])]
    pairs=classify_findings(scan_project(files).findings, files=files)
    for f,c in pairs:
        allf[c.migration_class]+=1; allf_tier[meta['tier']][c.migration_class]+=1
    for l in doc['labels']:
        if l['repo']!=repo or l['scope']!='core': continue
        hits=[(f,c) for f,c in pairs if Path(f.file).resolve().relative_to(rdir.resolve()).as_posix()==l['file'] and l['line']<=f.line<=l['line_end']]
        if hits:
            f,c=hits[0]; rows.append(dict(repo=repo,tier=meta['tier'],id=l['id'],label=l['migration_class'],pred=c.migration_class,rule=c.rule))
json.dump(dict(rows=rows,allf=allf,allf_tier={k:dict(v) for k,v in allf_tier.items()}),open('/home/user/run9/classes.json','w'),indent=1)
def summ(rs,name):
    n=len(rs); ok=sum(r['label']==r['pred'] for r in rs); nr=sum(r['pred']=='needs_review' for r in rs)
    wrong=n-ok-nr; com=n-nr
    print(f"{name}: n={n} correct={ok} ({100*ok/n:.1f}%) needs_review={nr} ({100*nr/n:.1f}%) wrong={wrong} precision_when_committed={100*ok/com if com else 0:.1f}%")
summ(rows,'ALL'); summ([r for r in rows if r['tier']=='unseen'],'UNSEEN'); summ([r for r in rows if r['tier']=='seen'],'SEEN')
for rp in ['salt','authlib']: summ([r for r in rows if r['repo']==rp],rp)
print('confusion',Counter((r['label'],r['pred']) for r in rows).most_common())
print('all findings classes',allf); print('by tier',dict(allf_tier))
for rp in sorted({r['repo'] for r in rows}): summ([r for r in rows if r['repo']==rp],'  '+rp)
print('wrong groups:')
for k,v in Counter((r['repo'],r['label'],r['pred'],r['rule']) for r in rows if r['pred'] not in (r['label'],'needs_review')).most_common(): print(' ',v,k)
