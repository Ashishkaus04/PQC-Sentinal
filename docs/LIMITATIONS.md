# Known limitations (detector round 4, classifier round 5, outputs stage 4)

Written so they become the backlog, not surprises.

## 1. Libraries outside the registry: only a low-confidence fallback
`crypto_registry.py` models libraries precisely. Round 3 (2026-12-07) added curated rows
(`crypto_registry_extra.py`) for eth_keys, secp256k1, jwcrypto, authlib.jose, joserfc,
py_vapid, http_ece, asyncssh, python-gnupg, PGPy, M2Crypto, fastecdsa, starkbank-ecdsa,
ed25519, py_ecc (BLS) and xmlsec, on top of round 2 (coincurve, PyJWT, KMS/HSM/Vault,
sigstore, crypto CLIs). These rows were written from documentation, not tested against
real code that uses each library; expect gaps in their method lists.

Everything else goes through the **structural fallback** (`FALLBACK_*` in the registry),
reported as `confidence: low`, `evidence: fallback`. It fires on: key constructors/loaders
and operation-named calls in packages whose names say asymmetric crypto; any unknown
non-stdlib call given key material (a `private_key=`-style keyword or a key object the
scanner already tracks); and sign/verify/encrypt/decrypt/ecdh methods on objects it made.
It does **not** see: a library with a neutral name whose keys come from bytes with neutral
keyword names; operations not named like operations; key objects built from `**kwargs`.
Fallback algorithms are guesses from package names. On requests, flask, httpx, celery
and django-allauth it produced no findings. Not modeled at all: bip_utils, tinyec,
`fido2`/webauthn COSE wrappers, Twisted Conch, and TLS under HTTP clients (out of scope).

Other guesses are labeled too: a JWT algorithm known only at runtime is `low` (it may
be HMAC); CLI commands are `medium`; three-argument `pow()` is `low`.

## 2. Mostly flow-insensitive types
Types are computed flow-insensitively (a parameter's type is the union over all call
sites; fields are the union of everything assigned). The final reporting pass is
flow-sensitive for plain local names only (strong updates, joins after if/try/loops),
which is what stops `key = cast(MLDSA44PublicKey, ...)` in one branch from inheriting RSA
types from a sibling branch. Consequences that remain:
- algorithm is often `ANY` for generic loaders (`load_pem_private_key`) unless a
  `cast()`, `isinstance()` branch or a padding/ECDSA argument pins it down;
- a key that flows into both RSA and EC code gets `ANY`;
- `isinstance` narrowing only covers `if isinstance(x, T)` bodies and
  conditional expressions, not `if not isinstance(...): return`.

## 3. Only what you pass in is "the project"
Values cross module boundaries only between files scanned together. Library
entry points called from outside (e.g. `RSASigner(key)` in a user's app) are only
typed through annotations, defaults, or argument evidence. `scan_file()` on one
file loses cross-file flow (the dataset recall drops from 100% to ~97%).

## 4. Heuristic corners
- Three-argument `pow()` is reported as finite-field DH, `confidence: low`.
  Literal exponents (squaring, modular inverse) are skipped, but RSA math such
  as prime-factor recovery (`pow(a, k, n)`) and DSA public-value computation
  still show up. Use `--min-confidence medium` to hide these.
- "keygen vs key_exchange" for `pow()` keys off whether the base is called
  `g`/`G`/`generator` (only the operation label, not detection).
- `Certificate.public_key()` is always a "load", even when the key is only
  hashed (e.g. for a SubjectKeyIdentifier). False positives in certbot and fido2.
- ML-DSA calls selected by a lookup table (signxml: `if sign_alg in _private_key_types:`)
  are now suppressed (round 4), but only for three syntactic shapes: a branch test that uses a
  container literal of ML-DSA/ML-KEM types (or a local read from one), `isinstance(recv,
  ProjectClass)`, and the final `else` of an isinstance chain that covered RSA and EC. ML-DSA
  keys typed through a base class (dnspython `dnssecalgs/mldsa.py`: `self.key.sign()`) are
  still reported.
- Lifetime-based severity still keys off words in the enclosing function's
  name (now whole words, so `attempt` no longer matches `temp`).

## 5. Post-quantum and hybrid
- ML-KEM / ML-DSA values (pyca, liboqs, pqcrypto and a few others, by package prefix)
  are never findings. A generic loader whose result is only cast/narrowed to ML-DSA is
  dropped.
- "Hybrid" is a heuristic: a classical X25519/ECDH/DH keygen/load/exchange in the same
  class or function as an ML-KEM object gets `status: hybrid_ok` and severity 1. It does
  not check that the two secrets are actually combined. Composite/hybrid signatures are
  not recognised.

## 6. Not covered at all
Dynamic dispatch through `getattr`, `importlib`, plugin registries or config
files; keys passed through `**kwargs`; code generated at runtime; non-Python
code (C extensions, Go, JS).

## 7. Migration classifier (stage 3)
See `../ground-truth/STAGE3_CLASSIFIER.md` for numbers. Short version:
- The class depends on which protocol a finding belongs to, and that is guessed from imports,
  paths and regexes over source text (`CONTEXTS` in `migration_rules.py`). A protocol family
  with no context (it took DNSSEC and OAuth 1 to find this) falls through to the generic
  "your own crypto: change_code" rules, which is often wrong. On 4 unseen repos the untuned
  agreement was 45%.
- A few signals are project-wide (ACME imported, SSH `MSG_KEXINIT`, IdP hostnames, a hybrid
  SSH kex string), so mixed projects/monorepos can be mislabeled.
- Private CA vs. interception CA vs. test CA can't be told apart (`own-x509` is low confidence).
- Facts about libraries and standards are dated (`CHECKED_ON`) and go stale fast; several
  are assumptions with no source (`unverified_peer`).
- One class per finding, even when the honest answer is "blocked for existing peers,
  change_code for new keys".

## 8. Outputs (stage 4)
- **CBOM**: one `cryptographic-asset` per algorithm and primitive, with every call site as an
  evidence occurrence, plus the libraries that `provide` them. Not exported: keys and
  certificates as `related-crypto-material`, key sizes (`classicalSecurityLevel`), curves the
  scanner doesn't resolve (P-256 vs P-384), protocols as `protocol` assets. RSA keygen/load
  findings have primitive `unknown`, because the code alone doesn't say what the key is for.
  Library components carry a PyPI purl when the name is known, never a version.
- **SARIF**: one rule per migration rule. A rule's security-severity is the highest finding
  severity under it, since GitHub sets severity per rule, not per alert.
- **Baseline fingerprints** ignore line numbers but include the enclosing function, so renaming
  or moving a function makes its findings "new".
- **Parsing** uses the running Python's grammar: an old interpreter can't parse newer syntax
  and those files are reported as unparseable.
- **The Action** is Linux/macOS only (bash, venv `bin/` layout). It was tested locally by
  running its shell steps; it has not yet run on GitHub.

## Not a limitation, a deliberate choice
No crypto is implemented here, and the scanner never imports the code it scans.
