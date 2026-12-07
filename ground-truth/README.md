# PQC Sentinel ground truth, v1 (8 repos)

This is a hand-labeled list of every quantum-vulnerable public-key crypto call site in 8 real Python projects: 5 libraries and 3 applications. It's meant as a fixed target for measuring any detector, starting with the Phase 1 scanner. Claude labeled it on 2026-12-07. Ashish delegated the judgment calls, and each one is recorded in the label's `decision` field and summarized below.

## Files

| File | What it is |
|---|---|
| `labels.yaml` | The dataset: repo metadata (URL, pinned commit, scope) plus 135 labels |
| `evaluate.py` | Scores a detector against the labels. It can run the PQC scanner directly or read any tool's findings JSON |
| `clone_repos.sh` | Clones the 8 repos at the labeled commits |
| `BASELINE.md` | Phase 1 scanner results on this dataset |
| `baseline_findings.json` | Raw scanner findings used for the baseline |
| `STAGE2_RESULTS.md`, `stage2_findings.json` | Rebuilt scanner (`..`, the repo root) results: overall, held-out split, fresh repos |
| `v2-holdout/` | 6 more repos labeled blind and frozen before any scanner run, plus the one-shot re-test results (`v2-holdout/RESULTS.md`). Tuned-on since round 2 |
| `v3-fresh/` | 4 repos labeled and frozen before the round 2 scanner changes; one untuned run (`v3-fresh/RESULTS.md`) |
| `v4-fresh/` | 4 repos labeled and frozen before the round 3 scanner changes (unknown-library fallback); one run (`v4-fresh/RESULTS.md`) |
| `round2_v1_output.txt`, `round3_v1_output.txt` | v1 scores after round 2 / round 3 |
| `round4_detector_output.txt` | v1 to v4 detector scores after round 4 (ML-DSA lookup-table guard) |
| `evaluate_classes.py`, `classifier_eval_output.txt` | Stage 3: scores the migration classifier against each label's `migration_class` |
| `STAGE3_CLASSIFIER.md` | Stage 3 results, deliberate disagreements (stale facts in labels) and caveats |
| `v5-class-probe/` | 4 unseen repos with expected classes written before the classifier ran on them, plus untuned and post-fix runs |

```bash
./clone_repos.sh ~/gt-repos
python evaluate.py --labels labels.yaml --repos-dir ~/gt-repos --scanner-root ..
# --per-file: scan files one by one; --repos a b: score only those repos
```

## Repos and why I picked them

**Libraries**

| Repo | Commit | Why |
|---|---|---|
| [pyjwt](https://github.com/jpadilla/pyjwt) | `0d231bf` (2026-11-26) | A JWT library with RS/PS/ES/EdDSA. Keys come from PEM, SSH and JWK, and keys are almost never generated. Good for testing key loading and sign/verify on keys passed in as parameters. |
| [paramiko](https://github.com/paramiko/paramiko) | `e930732` (2026-12-06) | SSH. Covers RSA, ECDSA, Ed25519 (via PyNaCl), ECDH, X25519, and classic DH written with plain `pow()`. It already prefers a hybrid `mlkem768x25519-sha256` kex. |
| [google-auth-library-python](https://github.com/googleapis/google-auth-library-python) | `2ea24b0` (2026-03-06) | Two RSA backends: the `rsa` package and pyca. Also has ES256. The algorithm is fixed by Google's endpoints. |
| [py_webauthn](https://github.com/duo-labs/py_webauthn) | `c9ba2b7` (2026-10-08) | Passkey verification from COSE keys and attestation certs. It already supports ML-DSA, which gives true negatives a tool should not flag. |
| [httpsig](https://github.com/ahknight/httpsig) | `8712e9b` (2018-11-28) | Small, unmaintained PyCryptodome user. |

**Applications**

| Repo | Commit | Why |
|---|---|---|
| [certbot](https://github.com/certbot/certbot) | `2054463` (2026-11-30) | ACME client. It generates cert and account keys, signs CSRs and ACME requests through the `acme`/`josepy` libraries, and verifies cert and OCSP signatures. Scope is `certbot/src/certbot/` only. |
| [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole) | `9998f5f` (2026-12-06) | File transfer. It never touches a primitive: SPAKE2 comes from the `spake2` package and X25519 from `noiseprotocol`. These are the clearest "upgrade a library" cases. |
| [fabric](https://github.com/fabric/fabric) | `ded5189` (2026-04-09) | Remote execution over SSH. The whole handshake happens inside `paramiko.SSHClient.connect`, so upgrading paramiko is the kex fix. |

## Labeling rule

There is one label per **call site that creates, loads or uses** an RSA, DSA, DH, ECDSA, ECDH, X25519/X448, Ed25519/Ed448 or EC-based PAKE key. It counts whether the call is a primitive (`key.sign`) or a third-party high-level API that does the crypto inside (`SSHClient.connect`, `SPAKE2_Symmetric`, `NoiseConnection.write_message`, `acme.crypto_util.make_csr`, `jose.JWK.load`).

- `keygen`: new key or new DH public value
- `load`: key built from bytes, numbers, PEM/DER/SSH/JWK or an X.509 cert
- `sign`, `verify`, `key_exchange` (also `encrypt`/`decrypt`, unused so far)
- `config`: algorithm picked by a name string handed to a library

The following are **not** labeled:
- Calls to the repo's **own** wrapper functions. For example, certbot's `crypto_util.make_key()` isn't labeled, but the `rsa.generate_private_key` call inside it is.
- `key.public_key()` derivation.
- Imports, type hints, `isinstance` checks and serialization.
- Hash, HMAC and symmetric crypto, and PQ algorithms.
- Tests.
- TLS done by the `ssl` module or OpenSSL underneath an HTTP client. That's out of scope for v1, because otherwise every HTTPS call would be a label.

**Scope:** each repo's `scope_dirs`, excluding tests, as described in `scope_rule`.

## Schema (`labels[]`)

| Field | Meaning |
|---|---|
| `id` | `<repo>-NNN` (stable across versions) |
| `repo`, `file`, `line`, `line_end` | Location. A finding matches if it lands anywhere in `[line, line_end]`. |
| `algorithm` | `RSA`, `ECDSA`, `ECDH`, `DH`, `X25519`, `Ed25519`, `Ed448`, `EdDSA` (Ed25519 or Ed448 at runtime), `SPAKE2-Ed25519`, or `ANY` (type only known at runtime) |
| `operation` | See the labeling rule above (`params` and `sign_setup` appear only on unscored labels) |
| `library` | `pyca/cryptography`, `rsa`, `PyCryptodome`, `PyNaCl`, `pyOpenSSL`, `paramiko`, `spake2`, `noiseprotocol`, `acme`, `josepy`, `none (builtin pow)` |
| `api`, `context` | The call, and what the code is doing there |
| `migration_class` | `change_code`, `blocked_protocol`, `upgrade_library`, `already_hybrid`, or `none` |
| `migration_note` | Why it's in that class |
| `scope` | `core` is scored. `ambiguous` is ignored: a finding there counts as neither right nor wrong. |
| `action_needed` | False for `already_hybrid` and `none` |
| `decision` | The judgment call made on this label, if there was one |

## Migration classes (from the point of view of the repo's own maintainers)

- **change_code**: the repo can switch by itself. Cases: pyjwt (RFC 9964 registers ML-DSA for JOSE and pyca has ML-DSA) and, since v1.2, paramiko's key types (OpenSSH 10.6 enabled `ssh-mldsa44-ed25519`; pyca 51 supports it).
- **blocked_protocol**: a spec or a peer fixes the algorithm. Examples are classical SSH kex kept for older peers, Google's token endpoints, WebAuthn authenticators, HTTP Signatures, and WebPKI/ACME CAs for certbot.
- **upgrade_library**: the algorithm lives inside a dependency, so the fix is a newer or different library.
  - fabric gets hybrid kex just by upgrading paramiko (released in paramiko 5.1.0, 2026-10-17). Its key loads (v1.2) wait on paramiko implementing `ssh-mldsa44-ed25519`.
  - magic-wormhole needs a PQ PAKE library and a PQ Noise library first, then a version bump to its own protocol.
- **already_hybrid**: the X25519 half of paramiko's `mlkem768x25519`.

## Decisions on the judgment calls

1. **Hybrid X25519** (`paramiko-075/076/077`): these count as real X25519 usages for detection recall, with class `already_hybrid` and `action_needed: false`. `evaluate.py` reports an "action-needed recall" that leaves them out.
2. **Runtime-typed loads** are scored with algorithm `ANY`. This covers paramiko `pkey.py`, the webauthn attestation certs, `google-auth-034`, and most of certbot and fabric. A detector gets credit for finding the call site, not for guessing the type.
3. **paramiko key types** (`paramiko-046..063`, incl. keygen 049/055): `blocked_protocol` in v1.0/v1.1, **`change_code` since v1.2 (2026-12-07)**. OpenSSH 10.6 (2026-10-06) enabled the hybrid `ssh-mldsa44-ed25519` signature and pyca/cryptography 51.0.0 (2026-12-01) added the key type, so paramiko can add it itself (opt-in, still a draft). fabric's key loads (`fabric-131..133`) moved to `upgrade_library` for the same reason.
4. **Unscored (12):**
   - Capability and validity probes whose key is thrown away: `pyjwt-001`, `paramiko-064/074`, `certbot-110`.
   - DH group constants with no call site: `paramiko-082`.
   - A native ctypes signer: `google-auth-045`.
   - A cert key that is only compared, never used: `py_webauthn-099`.
   - X.509 chain and key checks done inside OpenSSL: `py_webauthn-100`, `certbot-114`.
   - PyCryptodome scheme construction: `httpsig-102`.
   - ssh-agent handles: `fabric-134/135`.

   Each has a note. Revisit the OpenSSL ones if X.509/TLS coverage is added.
5. **One label per call site**, including third-party high-level APIs, as described in the labeling rule.

## Counts

- v1.2 (2026-12-07) relabels paramiko-046..063 and fabric-131..133 (new OpenSSH/pyca releases) and corrects fabric-130's note (paramiko 5.1.0 released the hybrid kex).
- v1.1 (2026-12-07) adds `certbot-136` (`valid_csr` `is_signature_valid`, crypto_util.py:160), missed in the first pass and found as a stage 2 false positive.
- 136 labels: 124 core and 12 unscored.
- By repo: paramiko 41, pyjwt 26, google-auth 19, certbot 19, py_webauthn 14, magic-wormhole 6, fabric 6, httpsig 4.
- Core labels by operation: load 64, verify 18, sign 14, keygen 13, key_exchange 13, config 1.
- Core labels by migration class (v1.2): blocked_protocol 68, change_code 43, upgrade_library 10, already_hybrid 3 (before v1.2: 89 / 25 / 7 / 3).

Next batch ideas: a Django/Flask web app (JWT or OAuth via a library), a wallet-style app using `ecdsa`, something using `rsa.newkeys` directly, and an X.509 CA tool.

## Note on names (stage 4, 2026-12-07)

The scanner package was renamed from `analysis_engine` to `pqc_sentinel` when it became an
installable package. `evaluate.py`, `evaluate_classes.py` and `evaluate_probe.py` were updated;
older result files still say `analysis_engine` because that was the name when they ran.
With `--scanner-root ..` they work as before.
