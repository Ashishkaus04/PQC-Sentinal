# score.py <dumpdir> [--rows out.json]  : per set correct/NR/wrong on labeled findings
import sys, json, yaml, fnmatch
from collections import Counter
G='/tmp/PQC-Sentinel/ground-truth'; P='/mnt/project-files/ground-truth'
SETS={'v1':f'{G}/labels.yaml','v2':f'{G}/v2-holdout/labels.yaml','v3':f'{G}/v3-fresh/labels.yaml','v4':f'{G}/v4-fresh/labels.yaml',
 'v5':f'{G}/v5-class-probe/expected_classes.yaml','v6':f'{G}/v6-class-probe/expected_classes.yaml','v7':f'{G}/v7-class-probe/expected_classes.yaml',
 'v8':f'{G}/v8-fresh/expected_classes.yaml','v9':f'{P}/v9-popular/labels.yaml','v10':f'{G}/v10-fresh/labels.yaml','v11':f'{P}/v11-fresh/labels.yaml'}
d=sys.argv[1]; allrows=[]
for s,lab in SETS.items():
    try: fs=json.load(open(f'{d}/{s}.json'))
    except Exception: print(s,'missing'); continue
    doc=yaml.safe_load(open(lab)); rows=[]
    if 'labels' in doc:
        for l in doc['labels']:
            if l.get('scope')!='core' or not l.get('migration_class'): continue
            h=[f for f in fs if f['repo']==l['repo'] and f['file']==l['file'] and l['line']<=f['line']<=l.get('line_end',l['line'])]
            if h: rows.append(dict(h[0],label=l['migration_class'],id=l.get('id')))
    else:
        exp=doc['expected']
        for f in fs:
            k=f"{f['repo']}:{f['file']}:{f['line']}"; m=[e for e in exp if fnmatch.fnmatchcase(k,e)]
            if m: rows.append(dict(f,label=exp[max(m,key=len)]))
    rows=[r for r in rows if r['label'] in ('change_code','upgrade_library','blocked_protocol','already_hybrid')]
    n=len(rows); ok=sum(r['cls']==r['label'] for r in rows); nr=sum(r['cls']=='needs_review' for r in rows)
    print(f"{s}: n={n} correct={ok} NR={nr} wrong={n-ok-nr}")
    allrows+=rows
if len(sys.argv)>3: json.dump(allrows,open(sys.argv[3],'w'))
