# PQC Sentinel

PQC Sentinel finds public-key cryptography in Python code that a large quantum computer
would break: RSA, DSA, finite-field Diffie-Hellman, ECDSA/ECDH, X25519/X448, Ed25519/Ed448,
and EC-based PAKEs. For each place the code creates, loads or uses such a key, it says
**what it would take to migrate**:

| Class | Meaning |
|---|---|
| **change your code** | Your code picks the algorithm. You can move to ML-KEM / ML-DSA (or a hybrid) yourself, today. |
| **upgrade a library** | A dependency picks the algorithm. Upgrade it or turn on its post-quantum option. |
| **blocked on protocol/peer** | A standard or the other side fixes the algorithm (JWT RS256, WebAuthn, ACME, a blockchain...). Track the standard. |
| **needs review** | The tool can't tell which protocol this belongs to. It shows its evidence and a best guess. |
| **already hybrid** | Classical half of a post-quantum hybrid. Nothing to do. |

Each finding comes with a concrete fix and sources. The library and standards facts behind
the fixes were last checked on 2026-12-07, and they go stale.

Outputs: a readable text report, Markdown (for CI job summaries), JSON, **SARIF 2.1.0** for
GitHub code scanning, and a **CycloneDX 1.6 CBOM** (cryptography bill of materials). It runs
as a CLI or as a GitHub Action.

It is a static analyzer: it parses your code and never imports or runs it. It needs Python
3.10+ and nothing else.

## Quickstart

```bash
pip install pqc-sentinel

pqc-sentinel scan path/to/project --exclude-tests
```

You get a summary, then every finding grouped by class and fix. From a run on paramiko:

```
SUMMARY: 40 finding(s) in 9 file(s)
     18  change your code
     18  blocked on protocol/peer
      4  already hybrid

[ssh-sig-own] 18 finding(s), fix available now, classifier confidence medium
  What to do: Add the ssh-mldsa44-ed25519 key type (enabled in OpenSSH 10.6) using cryptography>=51
  MLDSA44Ed25519PrivateKey. It is still an Internet-Draft and has already changed once, so ship it
  opt-in and keep classical key types for older peers.
  - paramiko/ecdsakey.py:227 in sign_ssh_data()
      ECDSA sign, severity 7, detection high: self.signing_key.sign()
```

More:

```bash
# Everything at once: JSON, SARIF, CBOM and Markdown next to the text report
pqc-sentinel scan . --exclude-tests --json report.json --sarif report.sarif \
    --cbom cbom.cdx.json --markdown summary.md

# One format to stdout (text, markdown, json, sarif, cbom)
pqc-sentinel scan . --format sarif > report.sarif

# Hide heuristic findings (three-argument pow(), runtime JWT algorithms, unknown libraries)
pqc-sentinel scan . --min-confidence medium
```

Run it from the repository root (or pass `--root`) so paths in SARIF and the CBOM are
relative to the repository. Use the newest Python you can: the scanner parses code with the
Python it runs on, so Python 3.9 can't read `match` statements, for example. Files it can't
parse are listed as warnings, never skipped silently.

## Using it in CI

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished and nothing matched `--fail-on` (the default, `--fail-on none`, never fails) |
| 1 | At least one finding matched `--fail-on` |
| 2 | Error: bad arguments, a path that doesn't exist, an unreadable baseline, or an output that couldn't be written |

`--fail-on` takes class names separated by commas, plus `actionable` (change_code and
upgrade_library) and `any` (everything except already_hybrid). `--fail-min-severity N`
ignores findings below severity N, on a 1 to 10 scale. For example, generating an RSA key
that protects long-lived data is 10, and verifying an Ed25519 signature is 5.

### Only fail on new findings

Most codebases start with findings nobody can fix this week. Save a report once and compare
against it:

```bash
pqc-sentinel scan . --exclude-tests -q --json .pqc-sentinel-baseline.json   # commit this file
pqc-sentinel scan . --exclude-tests --fail-on actionable --baseline .pqc-sentinel-baseline.json
```

Findings are matched by a fingerprint of file, enclosing function, call, algorithm and
operation, not by line number, so edits elsewhere in a file don't make old findings look new.
Moving or renaming the function does.

### GitHub Action

`action.yml` in this repository is a composite action. It installs the scanner in its own
virtualenv, writes SARIF, CBOM, JSON and Markdown into `pqc-sentinel-results/`, puts the
Markdown on the job summary, uploads the SARIF to code scanning, and only then fails the job
if `fail-on` matched, so the alerts are uploaded either way. A workflow ready to copy is in
[`examples/pqc-sentinel.yml`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/examples/pqc-sentinel.yml):

```yaml
permissions:
  contents: read
  security-events: write
  actions: read
steps:
  - uses: actions/checkout@v7
  - uses: Ashishkaus04/PQC-Sentinel@v0   # or @v0.1.0 to pin an exact release
    with:
      path: .
      fail-on: none                    # start report-only; later, e.g. "actionable"
```

`@v0` follows the newest 0.x release. Pin `@v0.1.0`, or a commit SHA, if you want the
scanner and its migration facts to change only when you choose. The action installs the
scanner from its own checkout, so the action tag and the scanner version always match.

Inputs: `path`, `exclude-tests` (default true), `min-confidence`, `fail-on`,
`fail-min-severity`, `baseline`, `upload-sarif` (default true), `sarif-category`,
`output-dir`, `python-version` (default 3.13; empty uses the runner's Python). Outputs:
`findings`, `actionable`, `exit-code`, `sarif-file`, `cbom-file`, `json-file`.

Good to know:
- Code scanning on private repositories needs GitHub Code Security.
- In SARIF, "change your code" and "upgrade a library" are warnings with a security severity.
  "Blocked" and "needs review" are notes without one, so they don't show up as critical
  security alerts. "Already hybrid" is not reported.
- The action runs on Linux and macOS runners, not Windows.
- `.github/workflows/ci.yml` tests the package and runs the action on the bundled fixtures.

## How accurate is it?

It was measured on hand-labeled open-source repositories (see `ground-truth/`). The only
numbers that mean much are the **first run on repositories the tool had never been tuned
on**. Every set was tuned on afterwards, and on those it now scores near 100%, which says
little.

**Finding the crypto** (detection), first untuned run per round:

| Set | Repos | Recall | Precision |
|---|---|---|---|
| v2 held-out | fido2, securesystemslib, simplejwt, bit, ssh-audit, acme-tiny | 53.5% (46/86) | 93.2% |
| v3 fresh | trustme, josepy, msal, eth-account | 65.4% (17/26) | 100% |
| v4 fresh | python-nostr, pywebpush, python-keycloak, signxml | 100% (39/39) | 86.7% |

Read v4 with care: the same person labeled those repos and then wrote the fallback for unknown
libraries, so it is optimistic. The pattern behind the low runs: on libraries the registry
knows (pyca/cryptography especially, 96% on v2) the data flow analysis works, and on a
library it had never seen, recall was 0%. A low-confidence fallback for unknown libraries now
exists, but it has only been measured on v4.

**Classifying the migration** is the weak part. On four repos it had never seen (pyhpke,
py-libp2p, endesive, pycose; labels frozen before the run), the classifier got 48 of 114 right
(42%), said "needs review" for 27 and was wrong for 39. On an earlier fresh set (eciespy, aiortc,
python-x3dh, pyHanko) it was also 42%. The hard part is telling which protocol a key belongs to.

Most of the wrong answers were "change your code" for crypto with no protocol named anywhere
nearby, so the classifier now says "needs review" in that case instead (with "change your code"
as its best guess). JOSE/COSE key wrap and ECDH-ES are now classed as blocked (no registered
post-quantum KEM yet) instead of "change your code". On the same four repos that gives 49 right,
63 "needs review" and 2 wrong (both are labeling mistakes): when it commits to an answer it is
right 96% of the time. Both changes were made after seeing those repos, so treat these figures as
optimistic until a new fresh set confirms them. About half the findings still end up as "needs
review".

So treat the inventory as a good starting point that misses things in unfamiliar libraries,
and treat the migration class as a suggestion to check, not a verdict.

## Known limits

The full list is in [`docs/LIMITATIONS.md`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/docs/LIMITATIONS.md). The main ones:

- Python only. Crypto in C extensions, other languages, config files, or TLS inside HTTP
  clients is out of scope.
- Keys reached through `getattr`, plugin registries, `**kwargs` or code generated at runtime
  are not followed.
- The algorithm is often `ANY` when a generic loader (`load_pem_private_key`) reads a key and
  nothing in the code pins down its type.
- Only what you scan together is "the project". Scan the whole repository, not single files.
- "Already hybrid" is a heuristic: a classical key exchange next to ML-KEM. It does not check
  that the two secrets are actually combined.
- The CBOM lists algorithms, with every call site as evidence, and the libraries that provide
  them. It doesn't yet export keys or certificates as related crypto material, key sizes, or
  curves the scanner can't resolve.
- Facts about libraries and standards are dated 2026-12-07 and will go stale.

## Versioning

Releases follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may
change the CLI, the JSON report or the migration classes; see
[`CHANGELOG.md`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/CHANGELOG.md). Library and standards facts also change between
releases, so the same code can be classified differently after an upgrade.

## Development

```bash
pip install -e ".[test]"
pytest              # some tests run the fixtures against the real crypto libraries

# Score detection against the ground truth (clone the repos first, see ground-truth/README.md)
python ground-truth/evaluate.py --labels ground-truth/labels.yaml --repos-dir ~/gt-repos --scanner-root .
```

Layout:

```
pqc_sentinel/
  crypto_registry.py, crypto_registry_extra.py   which library calls create, load or use keys (data)
  crypto_scanner.py         whole-project data flow analysis over the AST
  migration_rules.py        dated facts, protocol contexts and ordered rules (data)
  protocol_specs.py, protocol_attribution.py     which protocol a finding belongs to
  migration_classifier.py   applies the rules to each finding
  report.py                 report model, fingerprints, baseline
  reporters/                text, markdown, sarif, cbom
  cli.py                    the pqc-sentinel command
action.yml                  GitHub Action
examples/                   workflow to copy
tests/                      pytest suite, runnable fixtures, SARIF and CycloneDX schemas
docs/LIMITATIONS.md
```

Releasing: bump `__version__` in `pqc_sentinel/__init__.py`, move the `Unreleased` notes in
`CHANGELOG.md` under the new version, merge, then push a tag `vX.Y.Z`.
`.github/workflows/release.yml` tests, builds, publishes to PyPI with trusted publishing,
creates the GitHub release and moves the `vX` tag.

The Python package was called `analysis_engine` before it became installable. Older result
files in `ground-truth/` use that name.

## License

Apache License 2.0. See [`LICENSE`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/LICENSE).
