# v6 class probe: round 5 protocol attribution on 4 unseen repos (2026-12-07)

Repos: eciespy (ECIES), aiortc (WebRTC/DTLS), python-x3dh (Signal X3DH), pyHanko (PDF signing
and encryption over CMS). None were used before. Expected classes in `expected_classes.yaml` were
written from the code around each scanner finding and frozen (`FROZEN.txt`, sha256) before the
classifier ran on them. Run once: `run1_output.txt`. Nothing was changed after the run.

| | correct | needs_review | wrong | precision when it commits |
|---|---|---|---|---|
| **Round 5 (this run, the honest number)** | **23/55 (42%)** | 23 | **9** | 23/32 = 72% |
| Stage 3 rules, approximated (`--legacy`) | 22/55 (40%) | 0 | 33 | 40% |

6 more findings are scanner false positives (pyHanko ML-DSA branches) and are not scored.
`--legacy` removes the round 5 rules and restores "change your code" as the default; it is an
approximation of the stage 3 classifier, not the exact old code.

What it shows: accuracy did not go up. What changed is that the classifier now says "I don't
know" instead of being confidently wrong: wrong answers fell from 33 to 9.

The 9 wrong:
- eciespy (6): coincurve/secp256k1 triggers the hand `blockchain` context, but ECIES is the
  project's own scheme and could add an ML-KEM mode. Arguable label; the library-implies-protocol
  signal is too strong for a library that only borrows a curve.
- pyHanko `keys/pemder.py` (1): a key loader with no protocol evidence in its file falls to `own-sig`.
  The protocol (CMS/PDF) is only visible in other packages of the project.
- pyHanko dummy timestamp server (2): the file is CMS, so `spec-pq-spec-only` says blocked; but
  it is a test helper where the project controls both ends. "For testing purposes" in a
  docstring is not a signal the classifier reads.

The 23 abstentions: pyHanko's PDF public-key encryption (21) cites RFC 5753 (ECC in CMS), which
the CMS family should have listed and didn't, and says "pkcs7" in lower case, which the family's
case-sensitive text regex misses. That is a gap in the table, found by this run and deliberately
not fixed (fixing it would tune on v6). aiortc (2) cites WebRTC RFCs (8261, 9143) that aren't in the
table. In both cases the classifier said "implements a standard I don't know" instead of the
wrong "change your code" (its best guess, shown in the output, was change_code for 19 of them).
