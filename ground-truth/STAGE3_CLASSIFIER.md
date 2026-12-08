# Stage 3: migration classifier results (2026-12-07)

The classifier tags each scanner finding with one class (`change_code`, `upgrade_library`,
`blocked_protocol`, `already_hybrid`) plus a remediation, whether that remediation can be done
with released software today, and sources. Code: `../pqc_sentinel/migration_classifier.py`;
all decisions are data in `../pqc_sentinel/migration_rules.py` (14 facts, 18 contexts,
31 rules, first match wins).

## Read this first: the agreement numbers are not an accuracy estimate

The labels' classes and the rules were written by the same process (Claude), and the rules were
written **after reading every v1 to v4 label and its `migration_note`**. Agreement with those
labels mostly measures whether the rules reproduce notes they were modeled on. The only number
that says something about unseen code is the v5 probe below, and it is small and still has the
same author on both sides.

## 1. Agreement with v1 to v4 labels (tuned on)

`python evaluate_classes.py --set v1=labels.yaml:~/gt/v1 --set v2=v2-holdout/labels.yaml:~/gt/v2
--set v3=v3-fresh/labels.yaml:~/gt/v3 --set v4=v4-fresh/labels.yaml:~/gt/v4 --scanner-root ..`
(full output: `classifier_eval_output.txt`). Only core labels the scanner finds are counted.

| Set | Agreement |
|---|---|
| v1 to v3, final classes, labels v1.2 | 233 / 233 = 100% |
| (same, labels v1.1, before the relabel) | 212 / 233 = 91.0% |
| v4, provisional classes | 22 / 39 = 56.4% |

100% after the relabel is expected and says little: the rules were modeled on these labels,
and the relabel moved the labels to match the rules where facts had changed.

Before the relabel, all 21 disagreements were deliberate, because a fact in the label note was out of date.
**Labels v1.2 (2026-12-07) adopted these changes**, with dates and sources in each label's note:

| Labels | Label says | Classifier says | Why |
|---|---|---|---|
| paramiko key types, 18 | blocked_protocol: "ML-DSA for SSH is still an Internet-Draft, nothing to switch to yet" | change_code | OpenSSH 10.6 (2026-10-06) enabled `ssh-mldsa44-ed25519`, and pyca/cryptography 51.0.0 (2026-12-01) added `MLDSA44Ed25519PrivateKey` for it. paramiko can now implement it, as an opt-in, since the spec is still a draft and already changed once. |
| fabric key loads, 3 | blocked_protocol | upgrade_library (not available yet) | Same fact: the PQ key type exists in OpenSSH, so fabric is waiting on paramiko, not on a spec. |

One more stale fact that does **not** change a class: labels say paramiko's hybrid kex is
"unreleased as of 2026-12-07". paramiko **5.1.0 (2026-10-17)** shipped `mlkem768x25519-sha256`
(checked in the 5.1.0 tag). fabric's kex stays `upgrade_library`, now with a concrete version.

v4 disagreements (provisional labels, never finalized):
- pywebpush, 9: provisional `change_code`, classifier `blocked_protocol`. Web Push (RFC 8291/8292)
  fixes P-256 and the push services are the peer. The HPKE/ML-KEM replacement is only
  draft-thomson-webpush-hpke-00. I think the classifier is right here.
- signxml, 8 of 17: provisional `change_code`, classifier `blocked_protocol` (rule `has-pq-legacy`:
  the file already handles ML-DSA, so classical paths stay for peers). Arguable both ways.

Relabel done in `labels.yaml` v1.2: paramiko-046..063 changed to `change_code`, fabric-131..133 to
`upgrade_library`, and the fabric-130 note now cites paramiko 5.1.0.

## 2. v5 probe: 4 repos never used before (the honest number)

`v5-class-probe/`: oauthlib, dnspython, sshtunnel and mitmproxy, cloned at HEAD on 2026-12-07.
I wrote one expected class per scanner finding in `expected_classes.yaml` **before** running
the classifier on them.

| Run | Agreement |
|---|---|
| Run 1, untuned (`run1_untuned_output.txt`) | **20 / 44 = 45%** |
| Run 2, after fixes (`run2_after_fixes_output.txt`), now tuned on v5 | 35 / 44 = 80% |

Run 1 failures, and what they show:
- **dnspython DNSSEC (14 wrong):** no DNSSEC context existed. Keygen became `change_code`
  ("the file already has ML-DSA, make it the default"), and `serialization.py` matched the JOSE
  context because it mentions `"kty"`. Fixed with a `dnssec` context.
- **oauthlib OAuth 1.0 RSA-SHA1 (3 wrong):** called PyJWT's `RSAAlgorithm`, so it was classed as
  "PyJWT has no ML-DSA, upgrade". The protocol (RFC 5849) is what's frozen. Fixed with an `oauth1` context.
- **mitmproxy certs (9 wrong, still wrong):** an interception CA looks like any private CA
  (`CertificateBuilder`), so it's `change_code`. But its certs must be accepted by browsers, so it is
  really blocked. Static signals can't tell trustme (a test CA, where you control both ends) from
  mitmproxy. Left as a known error, and the rule is now `confidence: low`.
- **aioquic fallback (2 wrong):** unknown libraries fell to the catch-all. Now `upgrade_library`, low confidence.

The lesson: rules cover the protocols that were in the training repos. Each new protocol family
(DNSSEC, OAuth 1, QUIC, ...) is a likely miss until it gets a context. The mapping from finding to
protocol is the weak part, not the per-protocol remediation.

## 3. Scanner change in this round (ML-DSA lookup-table false positive)

The detector now suppresses sign/verify calls that can only run on a PQ key, judged from the
enclosing branch. There are three syntactic cases, all from signxml: a branch test using a
container of ML-DSA types or a local read from one; `isinstance(receiver, ProjectClass)`; and the
final `else` of an isinstance chain that already covered RSA and EC. Detector results:

| Set | Before | After |
|---|---|---|
| v1 | 124/124, 95.4% prec | unchanged |
| v2 | 96.5% / 98.9% | unchanged |
| v3 | 26/26, 96.3% | unchanged |
| v4 | 39/39, 90.7% prec | 39/39, **100%** prec |

(`round4_detector_output.txt`.) The v5 probe also found new scanner false positives: dnspython's
`dnssecalgs/mldsa.py` sign/verify (ML-DSA key held in `self.key`, typed from a base class) and
mitmproxy's `cert.public_key()` derivations reported as loads. Not fixed.

## 4. Known weaknesses of the classifier

- **Context comes from text and imports.** Signals are file imports, paths, regexes over file
  text, and a few project-wide ones (`acme` imported, `MSG_KEXINIT`, IdP hostnames, a hybrid SSH kex
  string). Project-wide signals can mislabel a monorepo: one Google hostname makes every signature
  in the project "blocked on the IdP".
- **Facts go stale.** paramiko and OpenSSH moved within two months of the labels being written. Every
  rule cites FACTS entries dated 2026-12-07. Re-check them before trusting `ready` or a class built on a
  library's status.
- **Some facts are assumptions.** `unverified_peer` covers Google/Entra JWS algorithms, HTTP
  Signatures, Sigstore, OpenPGP/GnuPG, HSMs and Azure Key Vault. Those rules have no web source.
- **One class per finding.** Real answers are often "blocked for existing peers, change_code for
  new keys" (TUF, WebAuthn, DNSSEC). The rule picks one and says the other in the remediation text.

## 5. Round 5: structural protocol attribution (2026-12-07)

Problem: on unseen repos the classifier only knew the protocol families it was tuned on; a new
family fell through to "change your code". Changes (in `../pqc_sentinel/`):

- `protocol_specs.py` (data): ~20 protocol families (TLS, X.509, CMS/PDF, OpenPGP, COSE, DNSSEC,
  OAuth 1, XMLDSig/SAML, Kerberos, IKE, DKIM, Signal X3DH, Noise/WireGuard, plus the hand-ruled
  ones), each with its RFC numbers, draft-name pattern, path and text patterns, and a status per
  operation kind (`pq_ready`, `pq_spec_only`, `no_pq`, `depends`). Neutral RFCs (primitives,
  encodings, HTTP) are ignored. Written before the v6 repos were picked.
- `protocol_attribution.py`: scores families per finding from spec citations in the file (3 each),
  in the enclosing function/class (4), the path (2), protocol names in the file or scope (2), sibling
  files' citations (up to 2) and the library used (4, e.g. PyJWT means JOSE). Uncatalogued
  standards compete as a pseudo-family. Generic interop signals: algorithm-identifier tables (dict
  or Enum), wire encoding, network imports, uncatalogued citations in the file or a third of its package.
- New class `needs_review` with a `best_guess`. Used when two families of similar weight disagree
  (`spec-conflict`), an uncatalogued standard dominates (`spec-unknown`), the family's answer depends
  on who verifies (`spec-depends`: X.509 issuance, TLS auth), interop evidence without a family
  (`interop-unknown`), and the catch-all `default` (was change_code).
- The hand `dnssec` and `oauth1` contexts were removed; the spec table now covers them.
- CLI prints a `why:` line for needs_review; JSON adds `protocol`, `protocol_evidence`, `best_guess`.
- New facts with sources: TLS hybrid draft, RFC 9881, RFC 9882/9936, RFC 9980 (OpenPGP PQC, which
  also updates the `openpgp-tool` text), PQXDH.

| Set | Before | Round 5 | Note |
|---|---|---|---|
| v1 to v3 | 233/233 | 232/233 (1 needs_review, certbot) | tuned on |
| v4 provisional | 22/39 | 17/39 | signxml now `spec-no-pq` (XMLDSig ML-DSA URIs are a draft only); I think the provisional labels are wrong here |
| v5 probe | 35/44, 9 wrong | 32/44, 12 needs_review, **0 wrong** | tuned on (v5 was used to design round 5) |
| v5 ablation: DNSSEC and OAuth 1 removed from the table | 9/44, 35 wrong (stage 3 without those contexts) | 6/44, 35 needs_review, 3 wrong | simulates "family never seen" |
| **v6 probe, frozen, run once** | ~22/55, 33 wrong (`--legacy` approximation) | **23/55 = 42%, 23 needs_review, 9 wrong** | **the honest number** |

Read it this way: round 5 did not make the classifier right more often on unseen code. It made it
wrong much less often (33 to 9 on v6) by abstaining when the protocol is unclear. Details and the 9
errors: `v6-class-probe/RESULTS.md`.

Known limits after round 5:
- The family table is a list I wrote. A protocol whose RFCs are missing (v6: RFC 5753) becomes
  needs_review, never a correct answer.
- Evidence is per file. A key loader in a different package from its protocol code has no evidence.
- "This is a test helper" (both ends controlled) isn't detected; it is the main source of wrong
  `blocked_protocol` answers.
- A library implies its protocol (coincurve means blockchain) even when the project only borrows the curve.
- Scores and thresholds (3/4/2, ratio 0.75, a third of the package) were set by hand on v1 to v5.

## Round 6 (2026-12-07): fixes for the v6 gaps, measured on fresh v7

Changes (all general, but designed after seeing v6's errors, so v6 is now tuned-on):
- A curve library is not a protocol: coincurve/secp256k1 no longer imply `blockchain`. The context
  now needs a chain-specific library/import, a chain-named path, or chain words (Bitcoin, Ethereum,
  keccak, base58, BIP/EIP/ERC/NIP numbers...) in the enclosing function or the module docstring.
- `test_helper` context and rule: dummy/mock/fake/testing paths or "for testing purposes"-style text
  in the enclosing function or module docstring → change_code (the project controls both ends).
- Protocol from the import graph: a file with no protocol of its own borrows the family of the files
  that import it (through re-exporting `__init__.py`, two levels), only if at least 2/3 of them agree
  and never for an "it depends" family.
- Families can run over another (`within`): WebRTC over TLS, CMS over X.509, so DTLS/X.509 citations
  count for the more specific family instead of competing with it.
- New `webrtc` family (sig no_pq, kex pq_spec_only, fact `webrtc_pq` with source); CMS gains its
  algorithm RFCs (5753, 3370, 5754, 3560, 5990, 8418, ...) and a case-insensitive "pkcs7".
- 6 new tests (`tests/test_round6.py`); 66 pass.

| Set | Round 5 | Round 6 | Note |
|---|---|---|---|
| v1 to v3 | 232/233 | 232/233 | tuned on |
| v4 provisional | 17/39 | 13/39 | 4 more signxml findings (`external.py`, imported by the XMLDSig signer) now `spec-no-pq`, like the other 13; same disputed call as round 5 |
| v5 probe | 32/44, 0 wrong | 32/44, 0 wrong | unchanged |
| v6 probe | 23/55, 9 wrong | 55/55 | now tuned on: meaningless as accuracy |
| **v7 probe, frozen, run once** | 44/114, 49 wrong | **48/114 = 42%, 27 needs_review, 39 wrong** | **the honest number** |

Details, per-repo numbers, one labeling error found after the run and the causes of the 39 wrong
answers: `v7-class-probe/RESULTS.md`.

### Round 6b (same day, after seeing v7)

New rule `no-protocol-evidence`: primitive-library findings with no attributed protocol get
needs_review (best_guess = the `own-*` answer) instead of change_code. v7 (now tuned-on): 42/114
correct, 63 needs_review, 9 wrong (precision 82%, was 55%). v1-v3 226/233, v5 32/44, v6 49/55, all
with 0 wrong. The cost is fewer committed change_code answers for genuinely self-owned code. See
`v7-class-probe/RESULTS.md`.

### Round 7 (2026-12-08, after seeing v7)

`jose-own-kex`: JOSE/COSE key agreement and key wrap (detected from the enclosing function) →
blocked_protocol, since no PQ KEM is registered for JOSE/COSE yet. v7 (tuned-on): 49/114 correct,
63 needs_review, 2 wrong (both labeling errors), precision 96%. Other sets unchanged. The next
honest number needs a fresh v8.
