# v8 fresh probe: round 8 on 6 unseen repos (2026-12-08)

Repos: aioquic, HAP-python, aws-encryption-sdk-python, secretstorage, pysaml2, nkeys.py
(`REPOS.md`). Order: repo list committed (5bdde03) -> round 8 written and committed using
v1-v7 only (4186c19) -> repos cloned, labeled from a scanner-only listing and frozen
(`FROZEN.txt`) -> run once. Nothing was changed after the run.

Caveat: Claude picked the repos, wrote the labels and wrote the classifier. This is unseen code,
not independent judgment. 70 of the 73 scored labels are `blocked_protocol` (one `already_hybrid`):
there is no `change_code` truth in this set, so it can't show errors in that direction. A set
that mixes in projects' own crypto is still needed.

## Result

| Classifier | correct | needs_review | wrong | precision when it commits |
|---|---|---|---|---|
| **Round 8 (this branch)** | **11/73 (15%)** | **53** | **9** | 11/20 = 55% |
| Round 7 (main, 10adade) | 11/73 (15%) | 53 | 9 | 55% |
| Stage 3 approximation (`--legacy`) | 7/73 (10%) | 45 | 21 | 25% |

3 scanner false positives (aioquic `service_identity` hostname checks, an AWS MPL input struct)
are not scored.

**Round 8 changed nothing on fresh code.** Every finding got the same class and rule as on main.
None of the new signals fired: no file imports a CMS/COSE/DNSSEC/Kerberos/WebRTC/OpenPGP module,
and no package description names a protocol in the table.

Per repo (both rounds): pysaml2 10/10; aioquic 1 correct, 6 needs_review, 9 wrong; HAP-python
0/28 (all needs_review); aws-encryption-sdk 0/13 (all needs_review); secretstorage 0/2;
nkeys 0/4.

## What the numbers say

- **needs_review on fresh code is 73% (53/73).** On v7 it was 55%. Most of it is protocols the
  table doesn't know and that aren't IETF standards: Apple HomeKit (HAP), NATS nkeys, the AWS
  Encryption SDK message format, the freedesktop Secret Service. Round 8's signals only help
  when a project imports a protocol module or describes itself with a protocol the table already
  has; these don't.
- **Abstaining was right.** 45 of the 53 needs_review findings have `best_guess = change_code`,
  and all 45 are labeled blocked. Without round 6b ("no protocol evidence -> needs_review") they
  would have been 45 confident wrong answers.
- **The 9 wrong answers are a scanner bug, not the classifier.** aioquic's `KeyExchange` class
  implements X25519MLKEM768 and also plain X25519, X448 and P-256 groups in other branches. The
  scanner marks every classical key exchange in a class/function that also runs ML-KEM as the
  hybrid's classical half (`hybrid=True`), so the classifier says `already_hybrid` for the plain
  groups too. Labeled blocked (kept for peers without the hybrid). Debatable for the shared
  exchange code at 1224-1234, which serves both. Fixing it needs branch-aware hybrid detection
  in the scanner.
- aioquic's TLS certificate code gets `spec-conflict` / `spec-unknown`: it cites RFC 10024 (ML-KEM
  in TLS) and QUIC RFCs the table doesn't list, so "unknown standard" competes with `tls`.

## Round 8 on the tuned sets (v1-v7)

| Set | Round 7 (main) | Round 8 |
|---|---|---|
| v1-v3 (final labels) | 226/233, 7 RV, 0 wrong | 226/233, 7 RV, 0 wrong |
| v4 (provisional) | 13/39 | 13/39 |
| v5 | 32/44, 12 RV, 0 wrong | 32/44, 12 RV, 0 wrong |
| v6 | 49/55, 6 RV, 0 wrong | 49/55, 6 RV, 0 wrong |
| v7 | 49/114, 63 RV, 2 wrong | **61/114, 51 RV, 2 wrong** |

The v7 gain (+12) is real but tuned: endesive (16 findings) now attributes through
`import asn1crypto.cms`, and pycose (23) through its package description "CBOR Object Signing and
Encryption (COSE)". The 2 wrong on v7 are the known mislabeled test helper.

Tried and dropped: a project-wide vote (borrow the family most files implement). It added nothing
on v7 and made 4 wrong answers in securesystemslib (its `_gpg/` subpackage outvoted the generic
signers). The new `cert-verify-only` rule fired 0 times on v1-v8.

## What would move the number next (not done; would be tuned on v8)

1. Branch-aware hybrid detection in the scanner (the 9 wrong).
2. A signal for "implements an external, non-IETF spec": README/metadata naming a protocol or
   linking a spec the table doesn't know (HomeKit, NATS, libp2p). On v7 and v8 nearly all such
   findings are blocked, but pyhpke ("an implementation of HPKE") is change_code, so this can only
   sharpen needs_review, not decide the class alone.
3. Add RFC 10024 and the QUIC RFCs to the tls family.
4. Before any of that: a v9 labeled by someone else, with change_code cases in it.
