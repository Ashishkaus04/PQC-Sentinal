# Ground truth v3: fresh set (4 repos), labeled before any scanner change

Built 2026-12-07 at the start of scanner round 2 (ML-DSA false positive fix + library
coverage). Order of work, so the number stays honest:

1. Repos picked and cloned, labels written from source reading only.
2. Labels frozen (`FROZEN.txt`: labels sha256, plus the scanner sha256 at that moment,
   which was still the v2-holdout one). The scanner code had not been opened in this round yet.
3. Scanner changed, tuned only against v1 + v2 and new unit fixtures.
4. `evaluate.py` run **once** on these repos. No changes after. Results: `RESULTS.md`.

| Repo | Kind | Commit | Core | Unscored |
|---|---|---|---|---|
| [trustme](https://github.com/python-trio/trustme) | Test CA library on pyca | `3316e32` | 6 | 0 |
| [josepy](https://github.com/certbot/josepy) | JOSE (JWK/JWS) library on pyca | `9a323ec` | 10 | 2 |
| [msal](https://github.com/AzureAD/microsoft-authentication-library-for-python) | Microsoft identity client; cert credentials as PyJWT assertions | `efe27a1` | 3 | 1 |
| [eth-account](https://github.com/ethereum/eth-account) | Ethereum keys and signing on `eth_keys` (secp256k1) | `68d478c` | 7 | 2 |

26 core labels, 5 unscored. Same rules and schema as v1/v2. New calls:
`CertificateBuilder.sign(private_key=...)` is a core `sign` spanning the chained statement;
loaders called through a loop variable (josepy `JWK.load`) are one label spanning the loop;
a JWT alg name passed to the repo's own wrapper is unscored.

**Known bias:** the repos were chosen after the fix list was known. msal uses PyJWT with a
runtime algorithm, which this round added. eth-account uses `eth_keys`, which this round did
*not* add, as a check on libraries outside the registry. No repo was chosen because of how
the scanner would do on it, and none was scanned before the freeze.

```bash
bash clone_repos.sh ~/gt3
python ../evaluate.py --labels labels.yaml --repos-dir ~/gt3 --scanner-root ../..
```
