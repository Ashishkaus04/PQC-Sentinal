# v7 class probe: round 6 classifier on 4 unseen repos (2026-12-07)

Repos: pyhpke (HPKE library), py-libp2p (P2P stack: peer IDs, Noise, TLS/QUIC, WebRTC,
WebTransport, AutoTLS), endesive (CMS signing for PDF/S-MIME/XAdES), pycose (COSE). None were used
before. The round 6 classifier code was finished and committed first (851dde7), then the repos were
picked, labeled from the code around each scanner finding (scanner-only listing) and frozen
(`FROZEN.txt`, sha256). Run once. Nothing was changed after the run.

| Classifier | correct | needs_review | wrong | precision when it commits |
|---|---|---|---|---|
| **Round 6 (this branch), the honest number** | **48/114 (42%)** | 27 | **39** | 48/87 = 55% |
| Round 5 (main, b78c419), same labels | 44/114 (39%) | 21 | 49 | 47% |
| Stage 3 approximation (`--legacy` on main) | 41/114 (36%) | 0 | 73 | 36% |

Per repo (round 6): pyhpke 18/18; py-libp2p 8/53 (16 needs_review, 29 wrong); endesive 6/16
(7 needs_review, 3 wrong); pycose 16/27 (4 needs_review, 7 wrong). py-libp2p is half the set and
drives the number.

What it shows: round 6 is a small, real gain over round 5 on unseen code (+4 correct, -10 wrong),
not a jump. Correct-class rate on fresh code is still about 40%.

## Labeling error found after the run (frozen number NOT changed)

`py-libp2p:libp2p/security/tls/certificate.py:388/392` is `generate_self_signed_cert()`, documented
"for testing purposes" and only called from tests. I labeled the whole repo blocked_protocol with a
glob and missed it; the classifier's `test-helper` → change_code is right. With that fixed the run
would be 50/114, 37 wrong. The frozen yaml is left as it was.

## Why the 39 wrong answers happen (to fix in round 7; fixing now would tune on v7)

Every wrong answer is a confident `change_code`. 30 of the 39 come from the fallback rules
(`own-sig`, `own-kex`, `own-kex-op`, `own-x509`) that fire when a file has no protocol evidence:
on v7 those rules were right 6 times and wrong 30 times.

- **Non-IETF specs have no citations** (py-libp2p, 20+ wrong): peer-ID key types, SECIO and the
  libp2p TLS extension are defined in the libp2p specs repo, not RFCs. The crypto modules are imported
  by many transports, so the import-graph vote (new in round 6) correctly refuses to pick one, and the
  finding falls to `own-*` → change_code.
- **jose-own ignores the operation** (pycose, 7 wrong): COSE/JOSE signatures can add ML-DSA (RFC
  9964), but key wrap and ECDH-ES have no registered PQ KEM (drafts only). The `jose-own` hand rule
  says change_code for both. Also pycose is COSE but hits the JOSE hand context first.
- **ASN.1 library imports aren't evidence** (endesive `email/encrypt.py`, 3 wrong): the file builds
  CMS EnvelopedData with `asn1crypto.cms` but never says "CMS" or cites an RFC.
- **spec-depends** (needs_review, not wrong): endesive's verifier and libp2p QUIC/WebTransport
  certificates attribute to x509/tls, whose answer is "depends on who verifies".
- pyhpke is 18/18, but 14 of those are `jose-own` because pyhpke has JWK import code: right answer,
  partly for the wrong reason.

The biggest lever is a policy choice, not a signal: when there is no protocol evidence at all,
answer needs_review instead of change_code. On v7 that would give 42 correct, 63 needs_review,
9 wrong (precision 82%). It would also turn correct own-code answers on v1-v6 into needs_review.

## Round 6b: "no protocol evidence -> needs_review" (decided AFTER seeing v7)

Following the analysis above, a rule `no-protocol-evidence` now runs before the `own-*` rules: a
primitive-library finding with no attributed protocol family gets needs_review, with the `own-*`
class as `best_guess`. **This decision was made after seeing v7's results, so v7 is not a clean
test of it**; the next fresh probe (v8) is.

| | correct | needs_review | wrong | precision when it commits |
|---|---|---|---|---|
| Round 6 (frozen run above) | 48/114 (42%) | 27 | 39 | 55% |
| Round 6b on v7 (tuned-on) | 42/114 (37%) | 63 | 9 | 42/51 = 82% |

Per repo (6b): pyhpke 14 correct / 4 needs_review; py-libp2p 8 / 43 / 2 wrong (the 2 are the
mislabeled test helper above, so 0 real errors); endesive 6 / 10 / 0; pycose 14 / 6 / 7 wrong
(the `jose-own` key-wrap/ECDH-ES problem, still open). Output: `run2_round6b_after_seeing_v7_output.txt`.

Cost on the tuned sets: v1-v3 232/233 -> 226/233 (6 own-code findings become needs_review, none
become wrong); v5 unchanged (32/44, 0 wrong); v6 55/55 -> 49/55 (eciespy's own ECIES code becomes
needs_review). v4 provisional unchanged (13/39).

## Round 7: JOSE/COSE key agreement and key wrap (also decided AFTER seeing v7)

New context `kex_scope` (the enclosing function does `.exchange/.encrypt/.decrypt` or is named
key wrap / ECDH-ES / key agreement / encapsulate) and rule `jose-own-kex` before `jose-own`:
JOSE/COSE key agreement and key wrap → blocked_protocol (ML-KEM for JOSE/COSE is still a draft;
fact `jose_cose_pq_kem`). Signatures in the same code stay change_code (RFC 9964).

| | correct | needs_review | wrong | precision when it commits |
|---|---|---|---|---|
| Round 6 (frozen run, the clean number) | 48/114 (42%) | 27 | 39 | 55% |
| Round 6b on v7 (tuned-on) | 42/114 (37%) | 63 | 9 | 82% |
| Round 7 on v7 (tuned-on) | 49/114 (43%) | 63 | 2 | 49/51 = 96% |

The 7 pycose key-wrap/ECDH-ES findings are now right. The 2 remaining wrong answers are the
mislabeled py-libp2p test helper (classifier right). No change on v1-v3 (226/233), v4 (13/39),
v5 (32/44, 0 wrong) or v6 (49/55, 0 wrong). Output: `run3_round7_after_seeing_v7_output.txt`.
