# Ground truth v10: fresh held-out set for the round 10 detection work

Five repos, labeled on 2026-12-08 **before** any scanner change in the round 10 work
(labels committed first, `FROZEN.txt` has the hash). Detector-only: migration classes are not
labeled. Labeling rules are v9's (`labels.yaml` → `scope_rule`).

| Repo | Commit | Scope | Core | Unscored | What it exercises |
|---|---|---|---|---|---|
| [in-toto](https://github.com/in-toto/in-toto) | `e352b43` | `in_toto/` | 18 | 3 | securesystemslib signers/keys, DSSE envelopes, gpg via securesystemslib |
| [cloud-init](https://github.com/canonical/cloud-init) | `faa0d79` | `cloudinit/` | 3 | 4 | ssh-keygen / openssl through its own `subp()` runner |
| [ape](https://github.com/ApeWorX/ape) | `bd4550f` | `src/` | 17 | 4 | eth-account / eth_keys signing and recovery |
| [oscrypto](https://github.com/wbond/oscrypto) | `76bfdcb` | `oscrypto/_openssl/` | 26 | 13 | native libcrypto through ctypes/cffi |
| [mkosi](https://github.com/systemd/mkosi) | `64ec65d` | `mkosi/` | 11 | 10 | sbsign, ukify, systemd-repart, gpg, sop, openssl through its own `run()` |

## Who labeled it (read this first)

Claude, in the same thread that then changed the scanner. Labels were written from source and
committed before any code change, but **the repos were picked because they exercise the v9 miss
categories** (cffi/ctypes OpenSSL, CLI tools, eth-account, securesystemslib). So this set checks
whether the fixes generalize to new code of the same kind; it does not measure recall on
crypto the scanner has never been pointed at, and its recall is optimistic for that reason.
Still not an outside labeler.

Run it: `bash clone_repos.sh ~/gt-v10` then
`python ../evaluate.py --labels labels.yaml --repos-dir ~/gt-v10 --scanner-root ../..`
