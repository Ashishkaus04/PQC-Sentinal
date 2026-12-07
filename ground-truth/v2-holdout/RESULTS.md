# Clean re-test: rebuilt scanner on the v2 held-out set

One run, 2026-12-07, scanner unchanged since stage 2 (sha256 in `FROZEN.txt`).
Raw output: `run1_output.txt`; findings: `findings_run1.json`.

## Headline

**Recall 53.5% (46 of 86). Precision 93.2% (55 of 59).** No crashes.

| Repo | Core | Found | Recall | Scored findings | FP | Precision |
|---|---|---|---|---|---|---|
| python-fido2 | 26 | 24 | 92.3% | 34 | 1 | 97.1% |
| securesystemslib | 37 | 22 | 59.5% | 25 | 3 | 88.0% |
| simplejwt | 4 | 0 | 0% | 0 | 0 | n/a |
| bit | 17 | 0 | 0% | 0 | 0 | n/a |
| ssh-audit | 0 | 0 | n/a | 0 | 0 | n/a |
| acme-tiny | 2 | 0 | 0% | 0 | 0 | n/a |

The stage 2 estimate of 91-93% recall on unseen code does not hold. It held only because
those repos used libraries the registry already knew.

## Recall by library: the whole story

| Library | Found |
|---|---|
| pyca/cryptography | **46/48 (96%)** |
| coincurve | 0/17 |
| PyJWT (`jwt.encode/decode`, `PyJWKClient`, `prepare_key`) | 0/4 |
| python-pkcs11, boto3, google-cloud-kms, azure-keyvault-keys, hvac, sigstore | 0/13 |
| openssl / gpg CLI via subprocess | 0/3 |
| vendored pure-Python ed25519 | 0/1 |

The data-flow engine generalizes: on pyca code it nearly matches v1. **39 of 40 misses are
registry coverage** (an API the scanner has never heard of). Only one is an engine gap.

## Misses

- **coincurve (17, all of bit):** `PrivateKey()`, `.from_hex/der/pem/int`, `.sign`,
  `.public_key.verify`, `verify_signature`. Library absent from the registry.
- **PyJWT high-level API (4, all of simplejwt):** `jwt.encode`/`jwt.decode` with
  `algorithm=self.algorithm` aren't flagged. The registry seems to key on literal RS/ES
  algorithm strings; a runtime algorithm gets nothing. pyjwt-the-library was in v1, but its
  *consumers* weren't.
- **Cloud KMS / HSM / Vault / Sigstore SDKs (13):** exactly the known gap, now measured.
- **Subprocess CLIs (3):** acme-tiny's `openssl dgst -sign`/`openssl rsa`, securesystemslib's `gpg --detach-sign`.
- **pyca API not in registry (1):** `Certificate.verify_directly_issued_by` (fido2).
- **Engine gap (1):** fido2 `attestation/base.py:124` `cert.public_key()` where `cert` came
  from `certs.pop(0)` on a list built by a comprehension. Container flow through
  comprehension + `pop()` is missing. (The `verify` calls right after were still found, via
  `isinstance` narrowing.)
- **Vendored code (1):** securesystemslib `checkvalid` from `_vendor/ed25519`.

## False positives (4)

- `securesystemslib/signer/_key.py:526/531/536`: `key.verify()` on ML-DSA keys
  (`cast(MLDSA44PublicKey, ...)`). The ML-DSA classes are imported inside a guarded
  `try:` block, so the PQ-type narrowing added in stage 2 doesn't see them. **3 of 4 FPs
  are the scanner flagging post-quantum code as vulnerable**, the worst kind for this tool.
- `fido2/mds3.py:436`: `cert.public_key()` only feeds a SubjectKeyIdentifier hash. Same
  pattern as the certbot OCSP FP in v1, still unfixed.

Also worth knowing (unscored, so not in the numbers): `bit/curve.py:17` point
decompression `pow()` was reported as **DH key_exchange**, which is wrong; and the
ssh-audit probe `pow(g, x, p)` was reported as DH (fair). ssh-audit, a deliberate precision
trap full of kex names, produced no scored false positives.

## Algorithm mismatches (not scored, 8)

securesystemslib `_key.py` verifies (5) and `_hsm_signer.py:150` come out `ANY`: the key
comes from `load_pem_public_key`/`load_der_public_key` and the type is only fixed by
`cast()` / `isinstance` checks inside nested helpers. fido2 `cose.py:383` (shared
BL/KEM loader) came out ECDH, and `u2f.py:70` came out ANY.

## What to take from this

1. The engine is not the bottleneck; **API coverage is**. Every library the registry doesn't
   know is a 0%. Real-world recall will track how many libraries the registry covers.
2. Priority order by this data: coincurve/`ecdsa`-style wallets, PyJWT consumers with
   runtime algorithms, the cloud KMS/HSM SDKs, then subprocess `openssl`/`gpg`/`ssh-keygen`.
3. Fix the guarded-import PQ narrowing before anything else: false positives on ML-DSA code
   would undermine trust in the tool.
4. Once these are fixed, this set is no longer held out either. The next honest test needs
   another fresh batch, labeled before touching the scanner.

---

## Round 2 (2026-12-07): after the fixes. **No longer a held-out test.**

The scanner was changed while looking at this set's misses, so these numbers are tuned-on
and only show that the fixes work. The honest number for round 2 is the untuned v3 run
(`../v3-fresh/RESULTS.md`: recall 65.4%, precision 100%).

**Recall 96.5% (83 of 86). Precision 98.9% (92 of 93).** Output: `round2_output.txt`.

- All 3 ML-DSA false positives gone. Cause was not really the guarded import: the scanner
  was flow-insensitive, so `key = cast(MLDSA44PublicKey, ...)` in one branch inherited the
  RSA/EC types from `key = cast(...)` in sibling branches. The reporting pass is now
  flow-sensitive for local names (strong updates, branch joins).
- Now found: coincurve 17/17, PyJWT consumers 4/4, KMS/HSM/Vault/Sigstore 13/13, openssl/gpg
  CLI 3/3. Two engine fixes helped: function-local imports and nested helper functions.
- Still missed: fido2 `verify_directly_issued_by` and the `certs.pop(0)` cert (engine),
  vendored pure-Python ed25519 `checkvalid`.
- Still a false positive: `fido2/mds3.py:436` `cert.public_key()` only feeding a SKI hash.
