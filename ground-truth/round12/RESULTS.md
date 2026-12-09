# Round 12: own-protocol check from code evidence, not the package description (2026-12-09)

**Every set below is tuned-on.** v1-v11 have all been scored and fixed against before, and I looked
at Salt, Keylime, py-libp2p, HAP-python, the AWS Encryption SDK, asyncssh, nkeys, Telethon and
Autobahn while designing this. These numbers show the change doesn't break anything; they don't
show it works on new code. The honest check is the frozen v12-fresh set, which another thread built
and which I did not open. Baseline is `main` at `5e7b0dc` (v0.1.2). `PYTHONHASHSEED=0`.

## Why

Round 11 (PR 10) decided "this project owns the formats its crypto produces" from one sentence:
the package description had to say *system, tool, platform, service...* and not *library,
implementation, SDK...*. That is fragile in both directions. A library that calls itself a
"system" gets confident wrong answers (nkeys only escaped because its sentence ends in
"ecosystem"), and a project with no description, or a plain one, gets nothing.

Round 10's "controls both ends" signal (one file signs and verifies) cost 30 wrong because
py-libp2p, HAP-python, the AWS Encryption SDK and asyncssh do that too. They are libraries that
implement both ends of someone else's protocol. They don't differ from Salt in the crypto code.
They differ in what else the repository holds.

## The signal (`Attributor.own_system`)

The labeling guide says a protocol is your own when "the project defines the format AND ships both
ends". Round 12 checks the repository for that:

1. **It ships programs of its own.** It needs two or more console scripts or installed scripts
   whose code lives in the project's own package. Examples, demos, tests, docs and dev chores
   (release, setup, gen...) don't count. Salt ships 14 (`salt-master`, `salt-minion`, ... as
   `scripts/` files) and Keylime ships 13. HAP-python, the Encryption SDK, asyncssh, nkeys,
   Telethon, pyhpke, endesive and secretstorage ship none. PyKMIP, conda-content-trust, eciespy and
   sigstore ship one.
2. **It holds no wire-format schema** (`.proto`, `.fbs`, `.tl`, `.asn1`, `.capnp`, `.thrift`,
   `.avsc` outside tests, examples and docs). A schema is how a format is shared with other
   implementations. py-libp2p (protobuf), Autobahn (WAMP flatbuffers) and Telethon (MTProto `.tl`)
   all have one.
3. **The description can only veto.** The old "not a library, implementation, SDK, client,
   framework, protocol, ecosystem or protocol-family name" check stays. The positive word list is
   gone.

Per finding, the rules now also need operation evidence:

- `own-protocol`: the file signs and verifies, or encrypts and decrypts (unchanged).
- `own-protocol-produce`: sign or keygen now also needs the **consumer somewhere in the same
  project** (verify for sign; verify or encrypt for keygen). Without it, a key made for an outside
  party would commit. The first version did exactly that on cloud-init's Azure transport
  certificate (v10): only the Azure fabric encrypts to it, and it is blocked. With the consumer
  check it abstains again.
- `own-system-ca`: unchanged apart from using the new signal.

## Results

### Regression: no class changed

Same class and rule on **every** scanner finding as `main`, in all 11 sets (v1-v11, 1,404
findings), and on 13 whole-repository scans of projects outside the sets' scopes (privacyidea,
lemur, tribler, keystone, pulpcore, securedrop, barbican, borg, cloud-init, ape, in-toto, mkosi,
oscrypto; 175 findings). Labeled scores are therefore identical to v0.1.2. With this run's scorer,
which counts the labels that the v0.1.2 detector now finds, those are v9 327 right / 40 needs
review / 23 wrong of 390, and v11 69 / 79 / 65 of 213.

The new signal is on for Salt, Keylime, privacyIDEA, pulpcore and Ansible (as before), and now also
for keystone, barbican and borg, which have no description or a neutral one. None of their
findings changed class: they either have protocol evidence or don't meet the per-finding operation
conditions.

### Stress tests: how much does the prose still decide?

Every project's description was replaced, and then the labeled sets were scored with main and
with this branch (v7, v8, v9, v11 core labels, 800 findings).

| Descriptions | main (round 11) | this branch (round 12) |
|---|---|---|
| as written | 90 wrong | 90 wrong |
| all say "Remote management system" | **148 wrong** (+58: py-libp2p 26, HAP-python 8, AWS ESDK 5, nkeys 4, asyncssh 2, Autobahn 8, mitmproxy 5) | **95 wrong** (+5: mitmproxy CA) |
| all removed | Salt 17 / 89 right, Keylime 2 / 62 right (own-protocol gains lost) | Salt 74 / 89, Keylime 25 / 62 (unchanged) |

Under round 11, a project that calls itself a "system" turned 58 abstentions into wrong answers.
Under round 12 it adds 5, all from mitmproxy's interception CA (mitmproxy ships 3 programs and
has no schema, so only its "SSL/TLS" wording keeps it out). Removing descriptions altogether
costs round 11 all of its Salt/Keylime gains and costs round 12 nothing.

## Known weaknesses

- **Shipping programs is not shipping both ends.** An application that runs one side of an
  external protocol (a server for a published protocol with no schema file in the repo) passes
  the program and schema checks. Then only the description veto or the per-finding operation
  evidence keeps it out. Synapse ("...Matrix ... protocol") and mitmproxy ("SSL/TLS") are caught
  only by their wording. A next step would check that producer and consumer sit under different
  programs. A first look at import reachability was too noisy (Salt's loader, Autobahn's CLI).
- Two programs is a low bar. Many tools ship a CLI plus a server.
- Verify calls inside a closed-loop file still commit even when they check someone else's
  signatures (privacyIDEA attestation, from round 11).
- Everything here is still Claude-labeled. The v12-fresh score is the first number that will mean
  anything for this change.

## Files

`dump.py` (classes of every finding per set), `score.py` (labeled correct/needs review/wrong),
`fullscan.py` + `cmp.py` (whole-repo scans, main vs branch), `stressdump.py` + `stress.sh`
(description stress tests), `dumpall.sh`. Paths inside are the cloud run's (`/tmp/gt/<set>` from
each set's `clone_repos.sh`).
