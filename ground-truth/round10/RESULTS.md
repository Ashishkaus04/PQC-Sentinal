# Round 10: Salt errors on v9-popular (2026-12-08)

**v9-popular was already tuned on** (run 1 on `e3a7222` is its only clean number). Everything
below is measured on sets the classifier has seen. v1-v8 are checked for regressions only.

## What the Salt errors actually were

The v9 write-up said Salt's 15 wrong answers were "master/minion RSA predicted blocked because a
spec citation made the classifier assume a peer fixes the algorithm". Re-running showed that is
not what happened:

| file | rows | label | predicted (main) | rule |
|---|---|---|---|---|
| `salt/utils/x509.py` | 15 | change_code | **blocked_protocol** | spec-pq-spec-only (family **cms**) |
| `salt/crypt.py` (master/minion) | 10 + 2 | change_code (10), blocked (2, EC2 password blob) | needs_review | no-protocol-evidence |
| `salt/utils/asymmetric.py` | 8 | change_code | needs_review | no-protocol-evidence |
| `salt/modules/tls.py`, `x509_v2.py` | 18 | change_code | needs_review | spec-depends (x509) |

All 15 wrong were `x509.py`, attributed to **CMS** because it imports
`cryptography...serialization.pkcs7`. It only uses that module to read certs-only PKCS#7
bundles (`.p7b` chains), a certificate container, not CMS signing or encryption. The
master/minion code was never wrong: it abstained.

## Change 1: a pkcs7 import counts as CMS only if the file uses the CMS part

`protocol_specs.FAMILY_IMPORT_USE`: the pkcs7 import is CMS evidence only when the file also uses
`PKCS7SignatureBuilder`, `PKCS7EnvelopeBuilder`, `PKCS7Options` or `pkcs7_decrypt_*`. Salt's
x509.py then falls to the x509 family ("depends": fine for a private PKI, blocked for public
verifiers), which is `needs_review`. 15 wrong become 15 needs_review, not correct.

## Change 2: "controls both ends" check, tried and NOT committed

Signal: the same file runs both halves of a pair (sign + verify, or encrypt + decrypt) through the
same library, and nothing names a protocol or standard. That is what Salt's master/minion code and
`salt.utils.asymmetric` look like.

As a `change_code` rule it gave:

| set | correct | needs_review | wrong |
|---|---|---|---|
| v9 Salt | 16 -> 34 | 47 -> 42 (after change 1: 62 -> 42) | 0 -> 2 (EC2 password blob in crypt.py) |
| v9 asyncssh | | | +2 (`crypto/rsa.py`) |
| v7 py-libp2p | | 51 -> 34 | 2 -> **19** (`crypto/rsa.py`, `secp256k1.py`, `security/tls/certificate.py`) |
| v8 HAP-python, AWS Encryption SDK | | 62 -> 51 | 0 -> **11** |

The signal cannot tell "a protocol only this project speaks" (Salt) from "a library implementing
both ends of someone else's protocol" (libp2p, HomeKit HAP, the Encryption SDK message format).
I found no structural difference between them that was not a hand-picked fit to these four repos
(docstrings, wire encoding and network imports don't separate them). So the rule stays
`needs_review` (`no-protocol-evidence-closed-loop`, best_guess change_code) and its fix text tells
the reviewer what was seen and how to decide. No class changes from it.

## Numbers (PYTHONHASHSEED=0)

v9-popular, classifier on the 332 detected core labels (tuned on):

| slice | main e3a7222 | round 10 |
|---|---|---|
| all | 248 correct / 63 NR / 21 wrong (92.2% when committed) | 248 / 78 / **6** (97.6%) |
| unseen 15 | 90 / 53 / 18 (83.3%) | 90 / 68 / **3** (96.8%) |
| Salt | 16 / 47 / 15 | 16 / 62 / 0 |

All findings (not only labeled): 18 Salt x509.py findings blocked -> needs_review; nothing else moved.

Regressions: none. v1-v4 (`evaluate_classes.py`) output byte-identical to main. v5 32/44, v6 49/55,
v7 61/114 with 2 wrong, v8 11/73 with 0 wrong: same classes on every finding as main; on v7 (17)
and v8 (15) findings the needs_review rule id is now `no-protocol-evidence-closed-loop`.

Remaining v9 wrong: pysaml2 3 (`cert.py` local CA, arguable label), asyncssh 3 (SSH signature
rules applied to key-exchange code). Salt still needs a person (or a protocol-owner signal this
round did not find) to turn 62 abstentions into answers.
