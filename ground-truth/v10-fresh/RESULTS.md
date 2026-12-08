# v10-fresh results

Two runs, both scored against the frozen labels (`FROZEN.txt`). Nothing in the scanner was
changed after run 1. **This set is now tuned-on.**

| Run | Scanner | Recall | Precision |
|---|---|---|---|
| run 0 (`run0_baseline_main_output.txt`) | main `e3a7222`, before any round 10 change | 13.3% (10/75) | 100% (10/10) |
| **run 1** (`run1_output.txt`) | branch `detection-gaps` (round 10) | **78.7% (59/75)** | **98.3% (59/60)** |

| Repo | Core | Run 0 found | Run 1 found | Run 1 FPs |
|---|---|---|---|---|
| in-toto | 18 | 6 | 16 | 0 |
| cloud-init | 3 | 1 | 1 | 1 |
| ape | 17 | 3 | 17 | 0 |
| oscrypto | 26 | 0 | 25 | 0 |
| mkosi | 11 | 0 | 0 | 0 |

## Reading it honestly

- The repos were chosen to exercise the categories round 10 targets (see README), so 78.7% is
  "the fixes carry over to unseen code of the same kind", not general recall.
- Native OpenSSL and eth-account carried over almost completely (42 of 43).
- **CLI tools run through a project's own runner still fail: 1 of 14.** mkosi found 0 of 11.
  mkosi's `run()` and cloud-init's `subp()` rebuild the argv before calling `subprocess`, so the
  literal's site is lost; cloud-init's ssh-keygen is then reported on the shared `subp.py:263`
  sink (the one false positive). mkosi also signs with tools the scanner does not know
  (sbsign, sbvarsign, systemd-sbsign, ukify, systemd-repart, sq/sop). Not fixed here: fixing it
  now would tune on this set.
- in-toto's 2 misses are calls into an external base class through `super()` (DSSE
  `Envelope.sign`/`verify`); the scanner does not resolve `super()` to an external class.
- oscrypto-058 (`d2i_X509`) is probably a labeling inconsistency on my side: v9 does not label
  certificate parsing (pyOpenSSL's `d2i_X509_bio` is unlabeled there) and the scanner follows v9.
  The frozen number is left as is.
