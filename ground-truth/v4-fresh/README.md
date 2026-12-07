# Ground truth v4: fresh set (4 repos), labeled before round 3

Built 2026-12-07 at the start of scanner round 3 (unknown-library fallback, curated registry
additions, eth_keys, chained builders). Order of work:

1. `CURATED_LIBS.txt` written first: the list of packages to add to the registry, chosen from
   general knowledge of popular PyPI crypto packages, before picking repos.
2. Repos picked and cloned; labels written from source reading only; frozen (`FROZEN.txt`,
   with the scanner sha256 at that moment = the round-2 scanner).
3. Scanner changed, tuned only on v1/v2/v3 and unit fixtures.
4. `evaluate.py` run **once** on these repos. Results: `RESULTS.md`.

| Repo | Kind | Commit | Core | Unscored |
|---|---|---|---|---|
| [python-nostr](https://github.com/jeffthibault/python-nostr) | Nostr keys/Schnorr/ECDH on the `secp256k1` package | `37cb66b` | 10 | 1 |
| [pywebpush](https://github.com/web-push-libs/pywebpush) | Web Push: `http_ece` ECDH, `py_vapid` ECDSA, pyca keygen | `c682edc` | 9 | 0 |
| [python-keycloak](https://github.com/marcospereirampj/python-keycloak) | OIDC token validation with `jwcrypto` | `c5848e8` | 3 | 0 |
| [signxml](https://github.com/XML-Security/signxml) | XML-DSig on pyca, incl. ML-DSA paths (precision trap) | `2786396` | 17 | 6 |

39 core labels, 7 unscored. Same rules as v1-v3. Calls on keys after `isinstance()` narrowing
(signxml `external.py`) are labeled; signxml's ML-DSA `sign`/`verify` calls are deliberately
**not** labeled, so any finding there is a false positive. Comparisons of public keys and
in-library X.509 chain validation are unscored, as in v1/v2.

**Known bias:** 3 of the 4 repos use libraries outside the round-2 registry (`secp256k1`,
`http_ece`, `py_vapid`, `jwcrypto`), and all 4 of those are on `CURATED_LIBS.txt`. That list
came first, but I knew of these repos when writing it, so the curated part is not fully blind.
To separate the structural fallback from the curated list, `RESULTS.md` also reports a run
with the curated additions switched off (fallback only).

```bash
bash clone_repos.sh ~/gt4
python ../evaluate.py --labels labels.yaml --repos-dir ~/gt4 --scanner-root ../..
```
