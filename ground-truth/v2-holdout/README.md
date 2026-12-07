# Ground truth v2: held-out set (6 repos, labeled blind)

Built 2026-12-07 as a clean re-test of the rebuilt scanner. None of these repos had been
seen while building or tuning the scanner. Labels were written from reading the source only,
before any scanner run on these repos and without opening the scanner registry. They were
frozen at 07:42 UTC (see `FROZEN.txt`: labels sha256 + scanner sha256 at freeze), then
`evaluate.py` was run **once** with no scanner changes. Results: `RESULTS.md`.

Same labeling rules and schema as v1 (`../README.md`). Label ids are `<repo>-v2-NNN`.

| Repo | Kind | Commit | Core | Unscored |
|---|---|---|---|---|
| [python-fido2](https://github.com/Yubico/python-fido2) | Library: WebAuthn/CTAP2, attestation, MDS3, ARKG draft | `9d5991d` | 26 | 3 |
| [securesystemslib](https://github.com/secure-systems-lab/securesystemslib) | Library: TUF/in-toto signers, GCP/AWS/Azure KMS, PKCS#11 HSM, Vault, Sigstore, GPG | `e1a6ca5` | 37 | 1 |
| [djangorestframework-simplejwt](https://github.com/jazzband/djangorestframework-simplejwt) | Django JWT auth, algorithm from settings | `4949330` | 4 | 1 |
| [bit](https://github.com/ofek/bit) | Bitcoin wallet on `coincurve` | `45ce495` | 17 | 1 |
| [ssh-audit](https://github.com/jtesta/ssh-audit) | App: SSH auditing tool (probe-only kex) | `92d5cd5` | 0 | 1 |
| [acme-tiny](https://github.com/diafygi/acme-tiny) | App: ACME client via the `openssl` CLI | `dc2c102` | 2 | 0 |

86 core labels, 7 unscored. ssh-audit has no core labels on purpose: it is full of
algorithm names and fake key exchanges, so it only tests precision.

Scope: securesystemslib is `signer/` and `_gpg/` (the vendored pure-Python Ed25519 in
`_vendor/` is treated as a third-party library); acme-tiny is the whole repo; others are the package dir.

## New judgment calls (beyond v1)

1. **Chained load+verify** in one statement (`EllipticCurvePublicNumbers(...).public_key().verify(...)`,
   fido2 `cose.py`) is ONE verify label spanning the statement, so one finding can't earn two labels.
2. **Crypto through a CLI subprocess** (`openssl dgst -sign`, `gpg --detach-sign`) is core,
   as a third-party high-level API. acme-tiny routes it through a local `_cmd()` helper; the
   label sits on the `_cmd([...openssl...])` call, because the argv is what makes it crypto.
3. **Calls through the repo's own wrapper are not labeled**, which matters a lot here: fido2's
   `CoseKey.verify`, bit's `PrivateKey.sign` (MultiSig `self._pk` is bit's own class) and
   `server.py`'s `cred.public_key.verify` are traps, not labels.
4. **KMS/HSM/Vault/Sigstore SDK calls** that fetch a public key or sign remotely are core
   (`load` / `sign`), like `SSHClient.connect` in v1.
5. **DSA** added as an algorithm value (securesystemslib GPG).
6. **Unscored:** TPM pubArea keys only compared (like `py_webauthn-099`), the ML-DSA-only
   TKey `load_pem_public_key`, a validation allowlist of JWS names, curve-arithmetic `pow()`
   in bit and fido2 ARKG, and ssh-audit's probe DH `pow()` (like `paramiko-064`).
7. `fido2/mds3.py:436` `cert.public_key()` feeding a SubjectKeyIdentifier hash is **not** a
   label (same call as the certbot OCSP false positive in v1).

Migration classes here are provisional (set quickly, not scored); revisit in stage 3.

```bash
./clone_repos.sh ~/gt2
python ../evaluate.py --labels labels.yaml --repos-dir ~/gt2 --scanner-root ../..
```
