# Round 13: OpenPGP implementations are change_code (2026-12-09)

Baseline `main` at `63a39d7` (PR 13 merged, unreleased). `PYTHONHASHSEED=0`. Every set below is
now tuned-on, **including v12-fresh**: this change was written to fix the one rule that caused all
of v12-fresh's wrong answers, so the v12 number after it is not an estimate for new code.

## The bug

Rule `openpgp-own` answered `blocked_protocol` ("parses OpenPGP keys whose type the signer chose")
for every OpenPGP finding on primitives. That is right for code that only verifies what GnuPG
made, and wrong for PGPy, which is itself an OpenPGP implementation: it generates keys, signs and
encrypts with pyca. RFC 9980 (Proposed Standard, June 2026) defines ML-DSA-65+Ed25519 and
ML-KEM-768+X25519 as must-implement composites, and the guide says a repo's own users choosing
their keys are not an outside party (step 4), so PGPy is `change_code` (step 6). All 31 wrong
answers on v12-fresh were this.

## The fix

New signal `openpgp_producer`: some finding in the same project root makes an OpenPGP key or
signature itself (`sign` or `keygen`, primitive library, `openpgp` context, including the context
the protocol attribution adds). New rule `openpgp-impl` ahead of `openpgp-own`: openpgp context,
primitive, producer -> `change_code`, with RFC 9980 composite advice. Everything else in OpenPGP
context keeps `openpgp-own` (`blocked_protocol`).

A first version that simply flipped `openpgp-own` to `change_code` also flipped 13 securesystemslib
findings in v2 (labeled `blocked_protocol`: its `_gpg` module only verifies GnuPG signatures, and
`signer/_key.py` borrows the context). The producer check keeps them as they were.

## Results: class changes vs main, every finding in every set

| Set | Findings | Changed | What |
|---|---|---|---|
| v1-v10 | 1,179 | 0 | |
| v11-fresh | 225 | 5 | conda-content-trust: `openpgp-own` blocked -> `openpgp-impl` change_code |
| v12-fresh | 163 | 31 | PGPy: `openpgp-own` blocked -> `openpgp-impl` change_code |

v11: conda-content-trust signs its own metadata with raw Ed25519 and also verifies a GnuPG-made
root signature. 4 of the 5 are labeled `change_code` (were wrong, now right). The fifth,
`verify_gpg_signature` (`authentication.py:542`), is labeled `upgrade_library` and stays wrong
(was `blocked_protocol`, now `change_code`). It is a true miss of the signal: a project that both
runs its own scheme and verifies a GnuPG signature counts as an OpenPGP producer for all of it.

v12-fresh, relabeled `labels.yaml` (144 matched core labels), first finding inside each label:

| | Correct | Needs review | Wrong | Right when it commits |
|---|---|---|---|---|
| main 63a39d7 | 48.6% (70) | 29.9% (43) | 21.5% (31) | 69.3% |
| this branch | 70.1% (101) | 29.9% (43) | 0% (0) | 100% |

Needs review is unchanged: stem, pyatv, python-kasa (an outside party fixes the algorithm but the
code doesn't name it) and saleor's spec conflict. This round does nothing for them.

What this does and doesn't show: the rule now agrees with the labeling guide on the one OpenPGP
implementation we have labeled. It is one repo, so it is one sample, not 31. Whether
`openpgp_producer` separates implementers from verifiers on other code is untested; the next fresh
set should include an OpenPGP-adjacent repo (pysequoia bindings, a GnuPG wrapper with its own
packet parsing) to check.

Reproduce: clone each set (`clone_repos.sh`, or the repos/url/commit block of its labels file),
then `dump.py <scanner_root> <set> <labels> <repos_dir> <out.json>` for main and the branch and
`cmp.py main.json branch.json`; `v12_classes.py` gives the v12 table (`v12_*_output.txt`).
