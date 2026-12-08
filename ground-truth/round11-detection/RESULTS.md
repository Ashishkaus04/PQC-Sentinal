# Round 11 (detection): gaps from the v11-fresh run (2026-12-08)

v11-fresh labels and repos live in project files (`ground-truth/v11-fresh/`), not in this repo.
Its one honest run (main `c01895e`) is in that folder's `RESULTS.md`: 69.8% recall / 95.0% precision.
**These fixes were written against its misses, so v11 is now tuned-on.** The numbers below say the
fixes work where they were aimed. They are not a fresh measurement.

## Changes

Registry:
- signedjson (Matrix: Synapse, Sydent): `generate_signing_key`, `decode_{signing,verify}_key_*`,
  `read_signing_keys`, `sign_json`, `verify_signed_json` (Ed25519). Encoding a key is not a use.
- GPGME Python bindings (`gpg.Context`: `sign`, `verify`, `key_import`, `create_key`...),
  pysequoia (`sign`, `verify`, `Cert.generate`), sshsig (`verify`, `check_signature`,
  allowed-signers loading, `PublicKey.from_openssh_str`), rfc3161ng (`RemoteTimestamper.check`).
- `gpgsm` counts as the gpg CLI (dulwich's X.509 commit signing).
- `rsa.core.encrypt_int` / `decrypt_int` (Telethon's MTProto handshake).
- Native calls: `EC_KEY_set_private_key`, `EC_KEY_set_public_key`, `o2i_ECPublicKey` and the
  libsecp256k1 sign/verify/recover/ECDH symbols (python-bitcoinlib's ctypes wrapper).
- Precision: `cryptg`/`*_ige` are AES-IGE (Telethon), and jwcrypto `JWK(kty="oct")` is an HMAC key.

Scanner (data flow):
- `super()` in a project subclass of an external key class resolves to the external class
  (conda-content-trust's `super().from_private_bytes(...)`), and a method the subclass does not
  define is the external key type's (`private_key.sign(...)` on the subclass instance).
- `collections.namedtuple` instances keep their fields, so a table of key classes
  (`_OKP_CURVES_TABLE[crv].privkey.generate()`) resolves.
- A module-level import inside `try:` joins with the `except ImportError:` fallback that rebinds
  the name, instead of being replaced by it.
- Value sets of instances/classes of one class family may hold 64 values (others stay at 24), so
  dispatch through a registry dict of ~45 algorithm classes (jwcrypto's JWA) reaches every class.
- A sign/verify inside a function or class named only for a PQ scheme (`_RawMLDSA`) is not reported.
  This also removed two old v9 false positives (dnspython `dnssecalgs/mldsa.py`).

## Results (same evaluate.py, same commits)

| Set | main `c01895e` | this branch |
|---|---|---|
| **v11-fresh (now tuned-on)** | 69.8% recall / 95.0% precision | **99.1% / 98.6%** |
| v1 | 100% / 95.4% | 100% / 95.4% |
| v2-holdout | 96.5% / 98.9% | 96.5% / 98.9% |
| v3-fresh | 100% / 92.9% | 100% / 92.9% |
| v4-fresh | 100% / 100% | 100% / 100% |
| v9-popular | 90.2% / 92.4% | 90.2% / 92.9% |
| v10-fresh | 78.7% / 98.3% | 80.0% / 98.4% |

No new false positive on any set. v11 per area: synapse 11/40 → 39/40, jwcrypto 13/26 → 26/26,
conda-content-trust 3/8 → 8/8, dulwich 6/14 → 14/14, python-bitcoinlib 5/9 → 9/9, Telethon 6/7 → 7/7;
Ed25519 9/44 → 44/44.

Still missed on v11 (2): synapse's `ctx.use_privatekey_file` on a context returned by Twisted's
`super().getContext()` (only the method's return annotation says it is a pyOpenSSL `Context`), and
one keylime `Certificate.public_key()`. Remaining v11 FPs (3) are the arguable autobahn `Box.encrypt/decrypt`
and keylime's AuthorityKeyIdentifier `public_key()`.

Algorithm accuracy is weaker than detection on jwcrypto: its `skey.sign(...)` calls get a key that can be
any type, so they are reported as `ANY` rather than RSA/Ed25519 (11 labels).

## Cost

Scan time (whole repo, same machine, noisy ±10%): Salt 173s → 170s, Twisted 72s → 90s, Django
103s → 127s, asyncssh 13s → 15s. A flat 64-value cap made Twisted 64% slower, so the larger cap
only applies to class families.
