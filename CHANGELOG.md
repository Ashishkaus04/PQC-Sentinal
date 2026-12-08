# Changelog

All notable changes to PQC Sentinel are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the
CLI, the JSON report or the migration classes.

## [Unreleased]

## [0.1.0] - 2026-12-07

First public release.

### Added

- `pqc-sentinel scan`: a static analyzer that finds quantum-vulnerable public-key crypto
  (RSA, DSA, finite-field DH, ECDSA/ECDH, X25519/X448, Ed25519/Ed448, EC-based PAKEs) in
  Python code without importing or running it. Whole-project data flow over the AST.
- A library registry covering pyca/cryptography, PyCryptodome, rsa, ecdsa, PyNaCl, paramiko,
  PyJWT, coincurve, cloud KMS clients, PKCS#11, subprocess calls to openssl/gpg/ssh-keygen
  and more, plus a low-confidence structural fallback for libraries it doesn't know.
- A migration classifier that puts each finding in one class (change your code, upgrade a
  library, blocked on protocol/peer, needs review, already hybrid) with a concrete fix and
  dated sources. Library and standards facts were last checked on 2026-12-07.
- Outputs: text, Markdown, JSON, SARIF 2.1.0 and a CycloneDX 1.6 CBOM.
- CI controls: `--fail-on`, `--fail-min-severity`, `--baseline` with line-independent
  fingerprints, and exit codes 0 / 1 / 2.
- A composite GitHub Action that scans, writes the job summary, uploads SARIF to code
  scanning, then enforces `fail-on`.

### Known limits

- Classifying the migration is the weak part: 42% right on four unseen repositories. Treat
  the class as a suggestion to check. See the README and `docs/LIMITATIONS.md`.

[Unreleased]: https://github.com/Ashishkaus04/PQC-Sentinel/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Ashishkaus04/PQC-Sentinel/releases/tag/v0.1.0
