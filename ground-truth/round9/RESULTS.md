# Round 9: bug fixes from the v8 probe and the popular-projects scan (2026-12-08)

Bug fixes, not tuning toward a score. Every change targets a bug seen in a specific place; the
repos named below were used only to reproduce those bugs. **None of these numbers is a fresh
test**: v1-v8 were all tuned on before this round, and the 29 popular-scan repos are being labeled
separately as a fresh set (their labels were not read here).

## 1. Hybrid key exchange by branch (scanner)

aioquic's `KeyExchange.__init__` runs X25519MLKEM768 in one `if` branch and plain X25519, X448 and
P-256 in the `elif`/`else` branches. The scanner marked every classical key exchange in a class
or function that also ran ML-KEM as the classical half of a hybrid, so all of them were
`already_hybrid` ("nothing to do").

Now: in the same function, ML-KEM must run in the same branch or an enclosing one (ML-KEM runs
whenever the classical exchange runs). A function with no ML-KEM of its own borrows from its class
only if the class runs ML-KEM unconditionally (the `hybrid_kex.py` fixture shape still works).

v8 probe (tuned on, see above):

| | correct | needs_review | wrong |
|---|---|---|---|
| main (round 8) | 11/73 | 53 | 9 |
| round 9 | 11/73 | 62 | 0 |

The 9 wrong answers become `needs_review`, not `blocked_protocol` (the label): aioquic's
TLS code cites QUIC RFCs and RFC 10024 that the spec table doesn't list, so `spec-unknown` fires.
That table gap is not fixed here. The shared exchange in `complete()` (lines 1224-1234) serves the
hybrid and the plain groups; it is no longer called hybrid, which is the conservative answer.

## 2. Scan time and results depended on PYTHONHASHSEED (scanner)

`_cap()` truncated abstract-value sets after sorting them by `repr()`. A frozenset's repr lists its
members in hash order, so a different subset survived per seed, and nested sets made `repr` very
slow. Fixed with a seed-independent, cached sort key. A second source: when several calls reach
the same site, the first one evaluated (set order) named the finding; now the smallest non-empty
call name wins.

asyncssh (`--exclude-tests`), same machine:

| PYTHONHASHSEED | 0 | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| main | 8.5 s | 13.4 s | 63.1 s | 12.7 s | 24.9 s | 8.4 s |
| round 9 | 7.3 s | 7.1 s | 7.4 s | | 7.1 s | |

On main the JSON report also differed between seeds (3 distinct outputs in 6 runs: Ed25519 vs
Ed448 call names, so different fingerprints). With round 9 it was byte-identical for seeds
0, 1, 2, 3, 4, 7, 9, and (before the classifier changes below) identical to main's seed-0 output.

29 popular repos, round 9 vs main (seed 0): the same findings at the same lines with the same
algorithm, status and fingerprint everywhere. Only the "on key from ..." note changed on 58
findings (it now names a fixed key origin).

## 3. Classifier problems from the popular-projects scan

Rule changes on the 29 repos, main -> round 9 (findings only; no labels):

| repo | change | count |
|---|---|---|
| pyjwt | ssh-sig-own -> jose-own (both change_code; SSH advice -> ML-DSA JWS advice) | 26 |
| authlib | idp-fixed-alg (blocked) -> jose-lib-no-pq (upgrade_library), calls into joserfc | 36 |
| authlib | idp-fixed-alg (blocked) -> jose-own (change_code), its own JWS/JWK code | 19 |
| authlib | ssh-sig-own -> jose-own | 7 |
| authlib | idp-fixed-alg -> protocol-lib (upgrade_library) | 3 |
| authlib | own-kex-op (change_code) -> jose-own-kex (blocked) | 2 |
| asyncssh | ssh-sig-own / no-protocol-evidence / interop-unknown -> ssh-kex-alg-legacy (blocked: hybrid exists, kept for old peers) | 13 |
| python3-saml | spec-unknown / spec-conflict (needs_review) -> spec-no-pq (blocked, XML-DSig) | 10 |
| mitmproxy | idp-fixed-alg (blocked) -> spec-depends (needs_review) 9, protocol-lib 2 | 11 |
| twisted | docs TLS ALPN example: ssh-sig-own -> no-protocol-evidence (needs_review) | 1 |

Not changed:
- Salt's RSA-OAEP key transport stays `needs_review` (no protocol evidence) with best_guess
  `change_code`. That is the round 6b abstain policy working as designed, not a bug: on v7 the
  "no evidence -> change_code" guess was right 6 times and wrong 30.
- Authlib's `docs/_oauth_provider.py` still gets `idp-fixed-alg` (the Google URL is in that file).
- Twisted's `_sslverify.py` stays `spec-unknown`: it cites TLS RFCs 3546 and 5077 that the tls
  family doesn't list (table gap, like aioquic's QUIC RFCs).

## Regressions on the tuned sets

Same as main on every set: v1-v4 (`evaluate_classes.py`, same 4 disagreement groups), v5 32/44,
v6 49/55, v7 61/114 with 2 wrong. A first version broke one v2 label (securesystemslib's Azure
signer became `jose-own` because the file names "JWK"); the family's hand rules now turn on only
when the file cites the spec, uses its library or imports it, which fixed that.
