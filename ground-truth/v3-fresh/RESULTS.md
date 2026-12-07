# v3 fresh set: one untuned run (2026-12-07)

**Recall 65.4% (17 of 26). Precision 100% (17 of 17).** No crashes. This is the honest number
for round 2. Raw output: `run1_output.txt`, findings: `findings_run1.json`.

| Repo | Core | Found | Recall | FP |
|---|---|---|---|---|
| trustme | 6 | 4 | 67% | 0 |
| josepy | 10 | 10 | 100% | 0 |
| msal | 3 | 3 | 100% | 0 |
| eth-account | 7 | 0 | 0% | 0 |

Without msal (the repo most aligned with this round's fixes): 14 of 23, 60.9%.

## Misses (9)

- **eth-account, 7 of 7: `eth_keys` is not in the registry.** Same story as coincurve in v2:
  an unknown library is a 0%. Anything Ethereum (eth_keys, web3, eth-account) is invisible.
- **trustme, 2: `CertificateBuilder....add_extension(...).sign(private_key=...)`.** The builder
  type only knows `sign`, so a chain of `add_extension` calls loses the type. A registry gap
  in pyca coverage (builder methods should return the builder).

Both are cheap to fix, but fixing them now makes this set tuned-on as well. The next clean
number needs another fresh batch.
