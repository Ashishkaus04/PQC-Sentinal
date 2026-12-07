# Stage 2 results: rebuilt scanner vs ground truth v1

Scanner: `../pqc_sentinel` as of 2026-12-07, run with
`python evaluate.py --labels labels.yaml --repos-dir <clones> --scanner-root ..`.
By default the evaluator now scans each repo's in-scope files together as one
project (the way the CLI runs); `--per-file` gives the old file-by-file mode.
Raw findings: `stage2_findings.json`.

## Headline

| | Baseline (Phase 1) | Stage 2 |
|---|---|---|
| Recall (123 core labels) | 4.1% (5) | 100% (123) |
| Precision (scored findings) | 83.3% (5 of 6) | 98.4% (124 of 126) |
| Files the scanner crashed on | 0 | 0 |

131 findings in total: 126 land on scored labels or nowhere, 5 land on unscored
(ambiguous) labels and are ignored.

**Do not read 100% as "solved".** The dataset is now too small to separate good
from great: the scanner was built while reading five of these repos, and every
remaining API was added to the registry knowing it appeared in a label. The
numbers that say something about generalization are the held-out split and the
fresh repos below.

## Held-out split (measured before any fix was made for them)

I built the engine on pyjwt, paramiko, google-auth, httpsig and certbot and did
not read the source of py_webauthn, magic-wormhole or fabric until the first
held-out run. Caveat: I had seen the API names in their labels (e.g. SPAKE2,
Noise, `SSHClient.connect`), and those went into the registry. So the held-out
run tests the data-flow engine more than the registry coverage.

First held-out run: **recall 90.9% (20 of 22), precision 95.2% (20 of 21)**.

| Repo | Core | Found | Precision |
|---|---|---|---|
| py_webauthn | 12 | 12 | 92.3% (1 FP: `verify()` in an ML-DSA `isinstance` branch) |
| magic-wormhole | 6 | 4 | 100% (missed Noise `write_message`/`read_message`: object stored in an attrs field) |
| fabric | 4 | 4 | 100% |

Both causes were general gaps, fixed afterwards: post-quantum key classes are
now known types so `isinstance` narrowing excludes them, and attrs/dataclass
generated `__init__`s are modelled.

## Fresh, unlabeled repos (hand-audited, not in the dataset)

Scanned with tests excluded; every finding checked by reading the code, and misses
searched for with a grep over crypto-looking calls (so recall here is an upper bound).

| Repo (commit) | Findings | Wrong | Misses found by audit |
|---|---|---|---|
| python-jose `018b310` | 34 | 1: `pow(a, k, n)` in RSA prime-factor recovery | none found |
| authlib `9490bf5` | 34 | 0 | 3 before fixes (OKP keys built from a dict of classes), 0 after |
| asyncssh `7bd1bcb` | 37 | 1: `pow(g, x, p)` computing a DSA public value | 3 before fixes (same dict-of-classes pattern), 0 after; still missed: python-pkcs11 HSM signing and `fido2` security-key enroll/sign (libraries not in registry) |

On the first pass these repos gave about 97% precision and roughly 93% recall
over what the grep could see. Fixes made after that pass: dict literals as
containers, `cast()` keeping class references, and skipping `pow()` with a
literal exponent. So these repos are no longer unseen either. Next time, label a
new batch **before** touching the scanner.

## What is still wrong on the dataset

False positives (2):
- `certbot/_internal/ocsp.py:182` `cert.public_key()` only feeds a
  SubjectKeyIdentifier hash. By the labeling rule that's not a usage. The scanner
  can't tell, because it doesn't track what a loaded key is used for.
- `certbot/crypto_util.py:160` `req.is_signature_valid` in `valid_csr()`. This
  looks like a **missing label**: it is the same CSR signature check that
  `certbot-107` labels at line 178. I'd add it as a core label in v2.

Algorithm mismatches (4, not scored): `google-auth-038/044` (keys loaded in
`__setstate__` into a dict and never used visibly) and `py_webauthn-094/095`
(certificate keys whose algorithm the code never pins down) come out as `ANY`.

## Per-file mode (no cross-module flow)

Recall 96.7% (119 of 123), precision 98.4%. Misses: `httpsig-104` (`Verifier`
inherits `self._rsa` from `Signer` in another module) and `magic-wormhole-127/128/129`
(the Noise object is built and stored in other modules). That gap is what the
whole-project analysis buys.

## What changed in the scanner

- Rewritten as a flow-insensitive abstract interpreter over the whole project:
  locals, tuple unpacking, `self.x` and inherited attributes, attrs/dataclass
  fields, containers (`append`, `d[k] = v`, dict literals), parameters from every
  call site plus annotations and defaults, returns, `cls(...)`, `isinstance`
  narrowing, `cast()`, relative and star imports, re-exports. Iterates to a
  fixed point (about 3 s for all 8 repos).
- Registry rewritten as data: key types with their methods, sources, classes for
  annotations. Covers key loading, PyCryptodome schemes, `rsa.pkcs1`, PyNaCl,
  X25519/X448/Ed25519/Ed448, pyOpenSSL, paramiko, SPAKE2, Noise, acme, josepy and
  JWT algorithm strings.
- ECDSA vs ECDH is decided by how the key is used, not by the module name.
- Argument evidence: `.sign(..., padding.PKCS1v15(), ...)` is RSA even when the
  receiver's type is unknown.
- Bugs fixed: the lifetime hint matches whole words (`attempt` no longer
  matches `temp`); virtualenvs, `site-packages`, `build/` and `node_modules` are
  skipped; files are decoded per PEP 263 with a latin-1 fallback; unparseable
  files are reported instead of crashing; `public_key()` derivation is no longer a
  finding; and calls into the scanned project's own code are never treated as
  third-party APIs, even on partial scans.

## Full evaluator output (default mode)

```
Overall: precision 98.4% (124 of 126 scored findings correct), recall 100.0% (123 of 123 core labels found)

| Repo | Core labels | Found | Recall | Findings (scored) | False positives | Precision |
|---|---|---|---|---|---|---|
| pyjwt | 25 | 25 | 100.0% | 25 | 0 | 100.0% |
| paramiko | 38 | 38 | 100.0% | 38 | 0 | 100.0% |
| google-auth | 18 | 18 | 100.0% | 18 | 0 | 100.0% |
| py_webauthn | 12 | 12 | 100.0% | 12 | 0 | 100.0% |
| httpsig | 3 | 3 | 100.0% | 3 | 0 | 100.0% |
| certbot | 17 | 17 | 100.0% | 20 | 2 | 90.0% |
| magic-wormhole | 6 | 6 | 100.0% | 6 | 0 | 100.0% |
| fabric | 4 | 4 | 100.0% | 4 | 0 | 100.0% |

Action-needed recall (core labels excluding already_hybrid): 100.0% (120 of 120)

Recall by migration class (core labels):

- blocked_protocol: 88/88
- change_code: 25/25
- upgrade_library: 7/7
- already_hybrid: 3/3

Recall by operation (core labels):

- load: 64/64
- verify: 18/18
- sign: 14/14
- keygen: 13/13
- key_exchange: 13/13
- config: 1/1

Recall by algorithm (core labels):

- RSA: 37/37
- ECDSA: 24/24
- ANY: 21/21
- X25519: 10/10
- Ed25519: 8/8
- DH: 8/8
- EdDSA: 5/5
- ECDH: 5/5
- SPAKE2-Ed25519: 3/3
- Ed448: 2/2

Detected but with the wrong algorithm:

- google-auth-038 google/auth/crypt/_cryptography_rsa.py:150 label=RSA scanner=ANY
- google-auth-044 google/auth/crypt/es.py:220 label=ECDSA scanner=ANY
- py_webauthn-094 webauthn/registration/formats/android_safetynet.py:182 label=RSA scanner=ANY
- py_webauthn-095 webauthn/registration/formats/fido_u2f.py:76 label=ECDSA scanner=ANY

False positives:

- certbot certbot/src/certbot/_internal/ocsp.py:182 ANY key_loading cert.public_key()
- certbot certbot/src/certbot/crypto_util.py:160 ANY verification req.is_signature_valid

Missed core labels:

```
