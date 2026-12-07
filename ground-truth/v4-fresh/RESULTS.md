# v4 fresh set: one run (2026-12-07)

**Recall 100% (39 of 39). Precision 86.7% (39 of 45).** No crashes. This is the round 3
number. Raw output: `run1_output.txt`, findings: `findings_run1.json`.

| Repo | Core | Found | FP | Precision |
|---|---|---|---|---|
| python-nostr (`secp256k1`) | 10 | 10 | 0 | 100% |
| pywebpush (`http_ece`, `py_vapid`, pyca) | 9 | 9 | 0 | 100% |
| python-keycloak (`jwcrypto`) | 3 | 3 | 2 | 60% |
| signxml (pyca, has ML-DSA paths) | 17 | 17 | 4 | 81% |

**Fallback only** (`PQC_NO_CURATED=1`, curated registry rows off; declared before the run):
recall 97.4% (38 of 39), precision 90.5% (38 of 42). The fallback made 20 findings, all
correct, covering every `secp256k1`, `http_ece`, `py_vapid` and `jwk.JWK` label. It missed
keycloak's `JWT.validate(key)` because the JWT object is built from `**kwargs` and carries no key.

## Read this before trusting 100%

- **The labeler wrote the fallback.** I labeled these repos, froze the labels, then wrote the
  fallback rules and curated rows while knowing which libraries the repos use. The rules are
  generic (package names, key keyword arguments, key objects passed in, operation names) and
  nothing names these repos, but some choices were obviously informed by them, for example
  counting `validate` as an operation when a key is passed. Treat this as an optimistic
  number, not a clean blind one. `CURATED_LIBS.txt` was written before the repos were picked,
  but I already knew of these repos, and all 4 of their unknown libraries are on it.
- **Small set.** 39 labels, 4 repos; one repo is unmaintained (python-nostr, 2023).
- **False-positive check on unrelated code**: requests, flask, httpx, celery and
  django-allauth produce **zero** fallback findings, so the fallback is quiet, but that also
  means it only fires on fairly explicit signals.

## False positives (6)

- **signxml, 4: ML-DSA calls flagged again.** `key.sign(data, ctx)` / `key.verify(sig, data, ctx)`
  in branches chosen by `sign_alg in _private_key_types` (a dict of ML-DSA classes), and
  `ExternalSigningKey.sign` (signxml's own class) on a key typed as a union. The round 2
  ML-DSA fix only covers `isinstance()`/cast narrowing, not branching on a lookup table. Still open.
- **keycloak, 2: `jwt.JWT(jwt=token, **kwargs)`.** A round 3 bug: `**kwargs` was taken to
  satisfy "only report if `key=` is passed". Fixed after the run (`requires_arg` keyword `"*"`);
  after the fix v4 reads 39/39, 90.7%, but that is tuned-on.

Algorithm labels are weaker than detection: 10 found labels have the wrong or `ANY`
algorithm (signxml keys loaded generically, nostr/pywebpush ECDH keys reported as ECDSA).
Algorithms are not scored.
