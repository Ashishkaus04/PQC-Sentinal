# v9-popular: run 1 (the only scored run)

Scanner: PQC-Sentinel `main` at `e3a7222` (merge of PR 6, the round 9 fixes), 2026-12-08.
`pqc_sentinel/*.py + reporters/*.py` sha256 `16545046acca1aa999e43cd446a1c802d9ab454d529dfa73bccc7e46562ca5cb`.
Labels: `labels.yaml` sha256 `5e59709f…` as frozen in `FROZEN.txt`, unchanged.
Commands: `evaluate.py --dump-findings` (detector, `run1_detector_output.txt`, `findings_run1.json`) and
`run1_classifier_script.py` (same matching as `evaluate_classes.py`, plus tier/repo splits; `run1_classifier_output.txt`).
**This set is now tuned-on.** Nothing was changed after the run.

## Detector

| Slice | Core labels | Found | Recall | Scored findings | FPs | Precision |
|---|---|---|---|---|---|---|
| **All 24 repos** | 429 | 332 | **77.4%** | 361 | 29 | **92.0%** |
| **Unseen 15** | 229 | 161 | **70.3%** | 176 | 15 | **91.5%** |
| Seen 9 | 200 | 171 | 85.5% | 185 | 14 | 92.4% |
| Salt | 98 | 78 | 79.6% | 80 | 2 | 97.5% |
| Authlib | 76 | 69 | 90.8% | 72 | 3 | 95.8% |

Precision check, repos with no labels (any finding is wrong): aiohttp 0, django 0, httpx 0, requests 0,
**scrapy 1** (`service_identity.verify_service_identity`, a hostname check). 1 false positive in 5 repos.
(The request said 6 repos; the set has 5 zero-label repos.)

Biggest misses (97 core labels): pyOpenSSL (0 of 14 found: cffi `_lib.*` calls), web3.py eth_account (3/3),
botocore awscrt SigV4a/DPoP (3/3), python-tuf securesystemslib (4/4), Salt's ctypes rsax931 (4/4),
subprocess CLIs (xmlsec1, gpg, ssh-keygen, debsign: 10), pyOpenSSL `X509.sign`/`CRL.export` in Salt tls (7),
asyncssh FIDO `sk.py` (6), joserfc `KeySet.import_key_set` (7), mitmproxy TLS/QUIC (9),
josepy `JWS.sign/verify` in acme (3). So 3 of the 4 misses known from the popular scan are still missed;
ansible's ssh-keygen is half found (the scanner fires on two warning strings next to the call, not the call).

**Label errors on my side (found after the run, not fixed, the set is frozen):** about 9 of the 29 FPs
are real call sites I labeled wrong or missed: chained builder `.sign()` where my range started at the
`.sign(` line instead of the statement start (Salt tls.py:994, Twisted _sslverify.py:718, against the v3 rule),
plus missed real calls (Twisted `get_pubkey` 395 and `is_signature_valid` 476, Salt tls.py:997 and
mitmproxy certs.py:427 `public_key()` put into a new cert, dnspython jwcrypto `JWK.from_json/from_pyca`
296/377/382). Counting those as correct gives precision about 94.5%. The raw 92.0% is the official number.
The remaining ~20 are true FPs: `pow()` taken as DH (4: ansible _wrapt x2, asyncssh DSA y, python-jose prime recovery),
dnspython ML-DSA (2, the planned trap) and own-wrapper `dnssec.py:579`, Authlib `OctKey` (HMAC, 3),
sigstore `rekor_types.Signature` (2), service_identity (2), pyOpenSSL `from_cryptography_key` conversions (2) and others.

## Classifier (on the 332 detected core labels)

| Slice | Rows | Correct | Needs review | Wrong | Precision when it commits |
|---|---|---|---|---|---|
| **All** | 332 | 248 (74.7%) | 63 (19.0%) | 21 | 92.2% |
| **Unseen 15** | 161 | **90 (55.9%)** | **53 (32.9%)** | **18** | **83.3%** |
| Seen 9 | 171 | 158 (92.4%) | 10 (5.8%) | 3 | 98.1% |
| Salt | 78 | 16 (20.5%) | 47 (60.3%) | 15 | 51.6% |
| Authlib | 69 | 69 (100%) | 0 | 0 | 100% |

Needs-review rate over **all** in-scope findings (not just matched ones): 89 of 379 (23.5%); unseen 72 of 190 (37.9%), seen 17 of 189 (9.0%).

The 21 wrong:
- Salt 15: change_code labels (master/minion RSA, x509 module) predicted blocked_protocol by `spec-pq-spec-only`.
  The classifier sees an RFC/spec citation in the file and assumes a peer fixes the algorithm. Salt owns both ends.
- pysaml2 3: `cert.py` local-CA helpers (change_code) predicted blocked via `spec-no-pq`. Arguable label.
- asyncssh 3: classical kex X25519/ECDH call sites (labeled blocked) predicted change_code/upgrade_library by
  `ssh-sig-own`/`ssh-sig-via-lib`, so the SSH signature rule is applied to kex code.

**Reading it honestly:** the seen tier (92% correct, 6% needs-review) is where the classifier was tuned (Authlib,
python-jose, dnspython, oauthlib were in v5/popular-scan fixes). On the unseen 15 it is right 56% of the time,
abstains 33% of the time, and is wrong 1 time in 6 when it commits. Salt alone drags that down. Without Salt
the unseen tier is 74 of 83 correct (89%), 6 needs-review, 3 wrong.

Labeler caveat from the README still applies: Claude labeled this, not an outside person.
