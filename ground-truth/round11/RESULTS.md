# Round 11: own-protocol code commits to change_code (2026-12-08)

**Every set below is tuned-on.** v9-popular and v11-fresh were both scored before and I looked at
their repos while designing this. Numbers use the relabeled `labels.yaml` from
`ground-truth/LABELING_GUIDE.md` v1 (project files, 2026-12-08), not the frozen run-1 labels.
`PYTHONHASHSEED=0`. Baseline is `main` at `c01895e`.

## The signal

Round 10 showed that "this file signs and verifies through the same library and names no standard"
can't tell Salt (its own master/minion protocol) from py-libp2p, HAP-python, the AWS Encryption SDK
or asyncssh (implementations of someone else's protocol). Committing on it alone cost 30 wrong.

Round 11 adds positive project-level evidence, `Attributor.own_system()`: the package description
(pyproject/setup.cfg/setup.py, already read since round 8) calls the project a *system, tool,
platform, application, service* or *automation*, and does **not** call it a library,
implementation, SDK, client, bindings, framework, protocol, specification, API or ecosystem, and
does not name a protocol family from the spec table.

| Project | Description | own_system |
|---|---|---|
| Salt | "...remote execution and configuration management system" | yes |
| Keylime | "...system integrity measurement system for cloud" | yes |
| py-libp2p | "The Python implementation of the libp2p networking stack" | no |
| HAP-python | "HomeKit Accessory Protocol implementation in python" | no |
| AWS Encryption SDK | "AWS Encryption SDK implementation for Python" | no |
| asyncssh | "Asynchronous SSHv2 client and server library" | no |
| nkeys.py | "A public-key signature system ... for the NATS ecosystem" | no (ecosystem) |
| Telethon | "Full-featured Telegram client library" | no |
| Autobahn | "WebSocket client & server library, WAMP real-time framework" | no |
| PyKMIP | "KMIP library" | no |
| mitmproxy | "An interactive, SSL/TLS-capable intercepting proxy..." | no |
| conda-content-trust | "Signing and verification tools, geared toward the conda ecosystem" | no (missed: "ecosystem") |

New rules (only reached when nothing names a protocol, or for x509 "depends"):

- `own-protocol`: own_system + no protocol evidence + closed loop (file signs+verifies or encrypts+decrypts) -> change_code.
- `own-protocol-produce`: own_system + no protocol evidence + sign/keygen (not kex algorithms) -> change_code.
- `own-system-ca`: own_system + x509 "depends" + the file builds certificates/CSRs + sign/keygen/load -> change_code.

Verify-only code in an own system (Keylime's IMA and AMD SNP checks) still abstains.

## Numbers (classifier on detected core labels: correct / needs review / wrong)

| Slice | main c01895e | round 11 |
|---|---|---|
| v9 all (390) | 270 / 99 / 21 (69.2%, 92.8% when committed) | **327 / 40 / 23** (83.8%, 93.4%) |
| v9 unseen-15 tier (214) | 112 / 87 / 15 (52.3%) | 169 / 28 / 17 (79.0%) |
| v9 Salt (89) | 17 / 68 / 4 | 74 / 9 / 6 |
| v11 all (150) | 30 / 101 / 19 (20.0%, 61.2% when committed) | **53 / 78 / 19** (35.3%, 73.6%) |
| v11 keylime (58) | 0 / 58 / 0 | 23 / 35 / 0 |

All of the v9 gain is Salt; all of the v11 gain is Keylime. Two new wrong: `salt/crypt.py:639/640`,
the EC2 Windows password blob (AWS encrypts it, Salt only decrypts; labeled blocked).

Regressions: v1-v8 (v1-v4 via labels, v5-v8 via `expected_classes.yaml`) give the same class and
rule on every scored finding as main. No finding outside Salt and Keylime changed class in any set.

What it does **not** fix on v11:
- Telethon (6) and Autobahn (16): blocked under the guide; the classifier keeps abstaining, which
  is correct behaviour, not an error.
- PyKMIP (14, change_code under guide step 6 because KMIP 3.0 has PQ): still needs_review. That
  needs a KMIP entry in the spec table, not an own-protocol signal. Not done here.
- Keylime loads/verifies in `ca_util.py`, `signing.py`, `sign_runtime_policy.py` (11) look the same
  as its blocked TPM/IMA/SNP/EK-cert code (load + verify, no protocol named). Still needs_review.
- The 19 v11 wrong (jwcrypto 11, synapse/py-spiffe JOSE 7, autobahn 1) are untouched.

## Unseen sanity check (not a labeled set)

8 projects never used before, at HEAD on 2026-12-08: privacyidea (4ee9704), lemur (3a3c2c2),
tribler (ec47066), keystone (f6ee80e), pulpcore (de89c15), securedrop (3cf7fb5), barbican (6c600fa),
borg (f43790b). own_system is true for privacyidea, lemur, pulpcore. Only privacyIDEA changed
(21 findings, needs_review -> change_code). I judged them after seeing the predictions, so this is
a plausibility check, not a score: about 15 right (response signing `Sign`, push/container key
pairs, ECDH, user cert key generation and CSR, local CA), 2 wrong (`certificatetoken.py:165/174`
verify a vendor's attestation chain, blocked), 2 unscored (public-number comparison), 2 arguable
(CSR signature check, CSR signing for an external CA connector). Lemur ("Certificate management
and orchestration service") fired nothing: its findings already had protocol evidence.

## Known weaknesses

- One English sentence decides it. A project that calls itself a "system" while implementing a
  shared protocol (nkeys only escaped because of "ecosystem") will get confident wrong answers.
- Verify calls inside a closed-loop file are committed even when they check someone else's
  signatures (privacyIDEA attestation).
- Still Claude-labeled throughout. An outside labeler and a fresh set are what would make these
  numbers mean something.
