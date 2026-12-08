# v8 fresh probe: repo list, fixed BEFORE any round 8 classifier change (2026-12-08)

Purpose: an honest test of round 8 ("cut down needs_review with real protocol evidence").
v1-v7 are all tuned-on, so round 8 is built and measured on them, and this set is the only
number that counts.

Order of work, so the set can't leak into the code:
1. This list is committed first. The repos are picked for spread, not looked at yet.
2. Round 8 is written and committed using only v1-v7.
3. Only then are these repos cloned, scanned (scanner-only listing, no classes shown),
   labeled and frozen (sha256 in FROZEN.txt).
4. The classifier is run once, main (round 7) and round 8 side by side. Nothing is changed after.

Commitment: round 8 adds no protocol family, context, library row or rule named after anything
these repos implement (QUIC, HomeKit/HAP, the AWS Encryption SDK message format, the freedesktop
Secret Service, SAML, NATS nkeys). Families already in the table before today (tls, xmldsig_saml)
stay as they are.

Caveat: Claude picked and will label these repos, and Claude wrote the classifier. That tests the
classifier on unseen code, not independent judgment. An outside labeler is still needed.

| repo | why it's in | commit (HEAD on 2026-12-08) |
|---|---|---|
| aiortc/aioquic | QUIC + its own TLS 1.3 handshake (kex and certificates) | 41bffc579169f40d1a722eb837d17e508aaea8c2 |
| ikalchev/HAP-python | Apple HomeKit accessory protocol: non-IETF spec, Ed25519/X25519 | 9bc4a6da966babb497adfd0de2d5a0d9dd0b3217 |
| aws/aws-encryption-sdk-python | own message format with ECDSA signatures, KMS keyrings | ba0e2352949c3dd4b72c3fe977f148d859d1c2f3 |
| mitya57/secretstorage | freedesktop Secret Service: DH session with a fixed group | ae65d9ed5e009808fe1788001f7704922edf80ec |
| IdentityPython/pysaml2 | SAML 2.0 (XML signatures/encryption) | 2fb5b50ad348e31f4847252c80261b89ccd9f053 |
| nats-io/nkeys.py | NATS nkeys: Ed25519 identities, non-IETF spec | d066bb4a90d91b73bcad0cb455aa932f8e26f7e9 |
