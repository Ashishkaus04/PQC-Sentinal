import json, sys
from collections import Counter
a=json.load(open(sys.argv[1])); b=json.load(open(sys.argv[2]))
k=lambda x:(x['file'],x['line'],x['op'],x['alg'])
ka={k(x):x for x in a}; ch=[(x, ka.get(k(x))) for x in b if ka.get(k(x)) and (ka[k(x)]['cls'],ka[k(x)]['rule'])!=(x['cls'],x['rule'])]
print(sys.argv[2].split('/')[-1], len(a), len(b), 'changed', len(ch))
for n,v in Counter((o['rule'],o['cls'],x['rule'],x['cls']) for x,o in ch).most_common(): print('  ',v,n)
for x,o in ch: print('     ',x['file'],x['line'],x['op'],x['alg'],x['lib'],o['rule'],'->',x['rule'])
