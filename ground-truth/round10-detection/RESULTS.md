# Round 10 (detection): gaps from the v9-popular run (2026-12-08)

The classifier work of the same day is in `../round10/`.

Changes: native OpenSSL calls through cffi/ctypes (`NATIVE_CALLS`), pyOpenSSL's object API
(`X509.sign`, `X509Req.sign`, `CRL.export`, `Context.use_privatekey*`, `load_tmp_dh`,
`set_tmp_ecdh`, `Connection.use_privatekey`), eth-account, securesystemslib, awscrt (SigV4a via
`AwsSigningConfig(V4_ASYMMETRIC)`, `awscrt.crypto.EC`), xmlsec1 (also when only its key flags
identify it), debsign, pyXMLSecurity `xmlsec.sign/verify`, python-xmlsec `sign_binary`/
`verify_binary`/`KeysManager`, crypto argv literals reaching `subprocess` directly, and
command-runner callees the scanner cannot resolve (`__salt__["cmd.retcode"](cmd)`).

## v9-popular (TUNED: these fixes were written against its misses)

v9 labels and repos live in project files (`ground-truth/v9-popular/`), not in this repo.

| Slice | Run 1 (main `e3a7222`) | Run 2 (this branch) |
|---|---|---|
| All 24 repos | 77.4% recall / 92.0% precision | **90.2% / 92.4%** |
| Unseen 15 | 70.3% / 91.5% | 92.1% / 92.2% |
| Seen 9 | 85.5% / 92.4% | 88.0% / 92.6% |

Because these were tuned on v9, run 2 says the fixes work where they were aimed, nothing more.
New false positives: urllib3 `contrib/pyopenssl.py` 526-531 (3, `Context.use_privatekey*`: the
labels follow the "TLS under an HTTP client is not labeled" rule, while Twisted's and
mitmproxy's same calls are labeled; the scanner cannot tell them apart). One old scrapy FP
(`service_identity` hostname check) remains; another that the new TLS-connection type briefly
caused was fixed by marking contexts/connections as key holders, not key material.

Still missed in v9 (42): asyncssh FIDO (`sk.py`, 6), joserfc `KeySet.import_key_set` (7),
josepy `JWS.sign/verify` in acme (3), web3.py `sign_transaction` on accounts kept in a dict (2),
Salt `salt.utils.vt.Terminal("debsign ...")` (2), ansible's ssh-keygen argv built by
`append` (1), pyca `CertificateBuilder.sign` chains and CRL `is_signature_valid` in Salt, and
the rest listed in `v9_run2_tuned_detector_output.txt`.

## Honest number: v10-fresh

See `../v10-fresh/RESULTS.md`: labeled and frozen before this work, scored once.
13.3% → **78.7% recall**, 100% → **98.3% precision**, with the caveat that its repos were
picked to exercise these categories. CLI tools behind a project's own runner remain the gap
(1 of 14).

## Regression on the older sets (all tuned-on)

| Set | Before | After |
|---|---|---|
| v1 | 100% / 95.4% | 100% / 95.4% |
| v2-holdout | 96.5% / 98.9% | 96.5% / 98.9% |
| v3-fresh | 100% / 96.3% | 100% / 92.9% (new: trustme `ctx.use_privatekey(key)` right after the labeled load) |
| v4-fresh | 100% / 100% | 100% / 100% |

A first version reported every crypto argv literal where it is written; that moved
securesystemslib's gpg finding (v2) from the `subprocess.run` call to the command-builder
function. Literals a function *returns* are now reported where the command runs, as before.
