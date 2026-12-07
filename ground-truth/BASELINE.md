# Baseline: Phase 1 scanner vs ground truth v1

The scanner is the uploaded `analysis_engine` (crypto_scanner.py and crypto_registry.py), run unmodified through `evaluate.py --scanner-root`. It ran on 2026-12-07 at the commits pinned in `labels.yaml`, over in-scope files only (tests excluded). It didn't crash on any file.

## Headline

- **Recall 4.1%**: 5 of 123 core usages found. All 5 are `generate_private_key` calls assigned to a plain variable: paramiko `rsakey.py:189` and `ecdsakey.py:270`, and certbot `crypto_util.py:264` and `274`, and `client.py:199`.
- **Action-needed recall 4.2%** (5 of 120, leaving out the 3 already-hybrid X25519 labels).
- **Precision 83.3%**: 6 findings, 5 correct. The false positive is `paramiko/ecdsakey.py:271` `private_key.public_key()`, which the labels treat as derivation.
- **0 findings** on 6 of 8 repos, including all of the "upgrade a library" cases (magic-wormhole, fabric).

v0 (5 libraries only) gave 2 of 96 found, with precision 2 of 3.

## Why it misses

1. **No key loading.** 64 of 123 usages are loads, and the registry only knows generate functions.
2. **Operations only count on keys generated in the same function.** Every sign, verify and exchange in these repos is on a parameter or on `self`, so 0 of 45 are found.
3. **Assignment targets must be a plain name.** `self.P = ec.generate_private_key(...)` in paramiko's `kex_ecdh_nist.py:59` is missed.
4. **No coverage of high-level APIs.** This includes `SSHClient.connect`, SPAKE2, Noise, acme/josepy and paramiko `PKey.from_path`, and it is why "upgrade a library" recall is 0 of 7.
5. **Missing primitives:** X25519/Ed25519/Ed448, PyNaCl, `rsa.pkcs1`, PyCryptodome `PKCS1_v1_5`, `ec.derive_private_key`, and DH via `pow()`.

## Full evaluator output

Overall: precision 83.3% (5 of 6 scored findings correct), recall 4.1% (5 of 123 core labels found)

| Repo | Core labels | Found | Recall | Findings (scored) | False positives | Precision |
|---|---|---|---|---|---|---|
| pyjwt | 25 | 0 | 0.0% | 0 | 0 | n/a |
| paramiko | 38 | 2 | 5.3% | 3 | 1 | 66.7% |
| google-auth | 18 | 0 | 0.0% | 0 | 0 | n/a |
| py_webauthn | 12 | 0 | 0.0% | 0 | 0 | n/a |
| httpsig | 3 | 0 | 0.0% | 0 | 0 | n/a |
| certbot | 17 | 3 | 17.6% | 3 | 0 | 100.0% |
| magic-wormhole | 6 | 0 | 0.0% | 0 | 0 | n/a |
| fabric | 4 | 0 | 0.0% | 0 | 0 | n/a |

Action-needed recall (core labels excluding already_hybrid): 4.2% (5 of 120)

Recall by migration class (core labels):

- blocked_protocol: 5/88
- change_code: 0/25
- upgrade_library: 0/7
- already_hybrid: 0/3

Recall by operation (core labels):

- load: 0/64
- verify: 0/18
- sign: 0/14
- keygen: 5/13
- key_exchange: 0/13
- config: 0/1

Recall by algorithm (core labels):

- RSA: 3/37
- ECDSA: 2/24
- ANY: 0/21
- X25519: 0/10
- Ed25519: 0/8
- DH: 0/8
- EdDSA: 0/5
- ECDH: 0/5
- SPAKE2-Ed25519: 0/3
- Ed448: 0/2

False positives:

- paramiko paramiko/ecdsakey.py:271 ECDSA key_generation private_key.public_key(...)

Missed core labels:

- pyjwt-002 jwt/algorithms.py:544 RSA load (load_ssh_public_key)
- pyjwt-003 jwt/algorithms.py:548 RSA load (load_pem_private_key)
- pyjwt-004 jwt/algorithms.py:555 RSA load (load_pem_public_key)
- pyjwt-005 jwt/algorithms.py:641 RSA load (RSAPrivateNumbers(...).private_key())
- pyjwt-006 jwt/algorithms.py:675 RSA load (RSAPublicNumbers(...).public_key())
- pyjwt-007 jwt/algorithms.py:683 RSA sign (RSAPrivateKey.sign(PKCS1v15))
- pyjwt-008 jwt/algorithms.py:688 RSA verify (RSAPublicKey.verify(PKCS1v15))
- pyjwt-009 jwt/algorithms.py:744 ECDSA load (load_ssh_public_key)
- pyjwt-010 jwt/algorithms.py:746 ECDSA load (load_pem_public_key)
- pyjwt-011 jwt/algorithms.py:757 ECDSA load (load_pem_private_key)
- pyjwt-012 jwt/algorithms.py:766 ECDSA sign (EllipticCurvePrivateKey.sign(ECDSA))
- pyjwt-013 jwt/algorithms.py:782 ECDSA verify (EllipticCurvePublicKey.verify(ECDSA))
- pyjwt-014 jwt/algorithms.py:894 ECDSA load (EllipticCurvePublicNumbers(...).public_key())
- pyjwt-015 jwt/algorithms.py:909 ECDSA load (EllipticCurvePrivateNumbers(...).private_key())
- pyjwt-016 jwt/algorithms.py:919 RSA sign (RSAPrivateKey.sign(PSS))
- pyjwt-017 jwt/algorithms.py:931 RSA verify (RSAPublicKey.verify(PSS))
- pyjwt-018 jwt/algorithms.py:976 EdDSA load (load_pem_public_key)
- pyjwt-019 jwt/algorithms.py:978 EdDSA load (load_pem_private_key)
- pyjwt-020 jwt/algorithms.py:980 EdDSA load (load_ssh_public_key)
- pyjwt-021 jwt/algorithms.py:999 EdDSA sign (Ed25519PrivateKey/Ed448PrivateKey.sign)
- pyjwt-022 jwt/algorithms.py:1023 EdDSA verify (Ed25519PublicKey/Ed448PublicKey.verify)
- pyjwt-023 jwt/algorithms.py:1109 Ed25519 load (Ed25519PublicKey.from_public_bytes)
- pyjwt-024 jwt/algorithms.py:1110 Ed448 load (Ed448PublicKey.from_public_bytes)
- pyjwt-025 jwt/algorithms.py:1114 Ed25519 load (Ed25519PrivateKey.from_private_bytes)
- pyjwt-026 jwt/algorithms.py:1116 Ed448 load (Ed448PrivateKey.from_private_bytes)
- google-auth-027 google/auth/crypt/_python_rsa.py:94 RSA verify (rsa.pkcs1.verify)
- google-auth-028 google/auth/crypt/_python_rsa.py:125 RSA load (rsa.PublicKey.load_pkcs1(DER))
- google-auth-029 google/auth/crypt/_python_rsa.py:127 RSA load (rsa.PublicKey.load_pkcs1(PEM))
- google-auth-030 google/auth/crypt/_python_rsa.py:162 RSA sign (rsa.pkcs1.sign(SHA-256))
- google-auth-031 google/auth/crypt/_python_rsa.py:186 RSA load (rsa.key.PrivateKey.load_pkcs1)
- google-auth-032 google/auth/crypt/_python_rsa.py:193 RSA load (rsa.key.PrivateKey.load_pkcs1)
- google-auth-033 google/auth/crypt/_cryptography_rsa.py:54 RSA verify (RSAPublicKey.verify(PKCS1v15, SHA256))
- google-auth-034 google/auth/crypt/_cryptography_rsa.py:77 RSA load (load_pem_x509_certificate(...).public_key())
- google-auth-035 google/auth/crypt/_cryptography_rsa.py:83 RSA load (serialization.load_pem_public_key)
- google-auth-036 google/auth/crypt/_cryptography_rsa.py:112 RSA sign (RSAPrivateKey.sign(PKCS1v15, SHA256))
- google-auth-037 google/auth/crypt/_cryptography_rsa.py:133 RSA load (serialization.load_pem_private_key)
- google-auth-038 google/auth/crypt/_cryptography_rsa.py:150 RSA load (serialization.load_pem_private_key)
- google-auth-039 google/auth/crypt/es.py:98 ECDSA verify (EllipticCurvePublicKey.verify(ECDSA))
- google-auth-040 google/auth/crypt/es.py:121 ECDSA load (load_pem_x509_certificate(...).public_key())
- google-auth-041 google/auth/crypt/es.py:127 ECDSA load (serialization.load_pem_public_key)
- google-auth-042 google/auth/crypt/es.py:170 ECDSA sign (EllipticCurvePrivateKey.sign(ECDSA))
- google-auth-043 google/auth/crypt/es.py:199 ECDSA load (serialization.load_pem_private_key)
- google-auth-044 google/auth/crypt/es.py:220 ECDSA load (serialization.load_pem_private_key)
- paramiko-046 paramiko/rsakey.py:79 RSA load (RSAPublicNumbers(...).public_key())
- paramiko-047 paramiko/rsakey.py:142 RSA sign (RSAPrivateKey.sign(PKCS1v15))
- paramiko-048 paramiko/rsakey.py:171 RSA verify (RSAPublicKey.verify(PKCS1v15))
- paramiko-050 paramiko/rsakey.py:208 RSA load (serialization.load_der_private_key)
- paramiko-051 paramiko/rsakey.py:215 RSA load (RSAPrivateNumbers(...).private_key())
- paramiko-052 paramiko/ecdsakey.py:169 ECDSA load (EllipticCurvePublicKey.from_encoded_point)
- paramiko-053 paramiko/ecdsakey.py:227 ECDSA sign (EllipticCurvePrivateKey.sign(ECDSA))
- paramiko-054 paramiko/ecdsakey.py:243 ECDSA verify (EllipticCurvePublicKey.verify(ECDSA))
- paramiko-056 paramiko/ecdsakey.py:287 ECDSA load (serialization.load_der_private_key)
- paramiko-057 paramiko/ecdsakey.py:307 ECDSA load (ec.derive_private_key)
- paramiko-058 paramiko/ed25519key.py:58 Ed25519 load (nacl.signing.VerifyKey)
- paramiko-059 paramiko/ed25519key.py:151 Ed25519 load (nacl.signing.SigningKey)
- paramiko-060 paramiko/ed25519key.py:204 Ed25519 sign (SigningKey.sign)
- paramiko-061 paramiko/ed25519key.py:212 Ed25519 verify (VerifyKey.verify)
- paramiko-062 paramiko/pkey.py:219 ANY load (serialization.load_ssh_private_key)
- paramiko-063 paramiko/pkey.py:224 ANY load (serialization.load_pem_private_key)
- paramiko-065 paramiko/kex_curve25519.py:37 X25519 key_exchange (X25519PrivateKey.exchange)
- paramiko-066 paramiko/kex_curve25519.py:45 X25519 keygen (X25519PrivateKey.generate)
- paramiko-067 paramiko/kex_curve25519.py:71 X25519 load (X25519PublicKey.from_public_bytes)
- paramiko-068 paramiko/kex_curve25519.py:109 X25519 load (X25519PublicKey.from_public_bytes)
- paramiko-069 paramiko/kex_ecdh_nist.py:59 ECDH keygen (ec.generate_private_key)
- paramiko-070 paramiko/kex_ecdh_nist.py:67 ECDH load (EllipticCurvePublicKey.from_encoded_point)
- paramiko-071 paramiko/kex_ecdh_nist.py:71 ECDH key_exchange (EllipticCurvePrivateKey.exchange(ECDH))
- paramiko-072 paramiko/kex_ecdh_nist.py:113 ECDH load (EllipticCurvePublicKey.from_encoded_point)
- paramiko-073 paramiko/kex_ecdh_nist.py:117 ECDH key_exchange (EllipticCurvePrivateKey.exchange(ECDH))
- paramiko-075 paramiko/kex_mlkem.py:84 X25519 keygen (X25519PrivateKey.generate)
- paramiko-076 paramiko/kex_mlkem.py:111 X25519 load (X25519PublicKey.from_public_bytes)
- paramiko-077 paramiko/kex_mlkem.py:112 X25519 key_exchange (X25519PrivateKey.exchange)
- paramiko-078 paramiko/kex_group14.py:58 DH keygen (pow(G, x, P))
- paramiko-079 paramiko/kex_group14.py:62 DH keygen (pow(G, x, P))
- paramiko-080 paramiko/kex_group14.py:103 DH key_exchange (pow(f, x, P))
- paramiko-081 paramiko/kex_group14.py:126 DH key_exchange (pow(e, x, P))
- paramiko-083 paramiko/kex_gex.py:201 DH keygen (pow(g, x, p))
- paramiko-084 paramiko/kex_gex.py:213 DH keygen (pow(g, x, p))
- paramiko-085 paramiko/kex_gex.py:214 DH key_exchange (pow(e, x, p))
- paramiko-086 paramiko/kex_gex.py:257 DH key_exchange (pow(f, x, p))
- py_webauthn-087 webauthn/helpers/verify_signature.py:45 ECDSA verify (EllipticCurvePublicKey.verify)
- py_webauthn-088 webauthn/helpers/verify_signature.py:48 RSA verify (RSAPublicKey.verify(PKCS1v15))
- py_webauthn-089 webauthn/helpers/verify_signature.py:51 RSA verify (RSAPublicKey.verify(PSS))
- py_webauthn-090 webauthn/helpers/verify_signature.py:60 Ed25519 verify (Ed25519PublicKey.verify)
- py_webauthn-091 webauthn/helpers/decoded_public_key_to_cryptography.py:55 ECDSA load (EllipticCurvePublicNumbers(...).public_key())
- py_webauthn-092 webauthn/helpers/decoded_public_key_to_cryptography.py:66 RSA load (RSAPublicNumbers(...).public_key())
- py_webauthn-093 webauthn/helpers/decoded_public_key_to_cryptography.py:79 Ed25519 load (Ed25519PublicKey.from_public_bytes)
- py_webauthn-094 webauthn/registration/formats/android_safetynet.py:182 RSA load (Certificate.public_key())
- py_webauthn-095 webauthn/registration/formats/fido_u2f.py:76 ECDSA load (Certificate.public_key())
- py_webauthn-096 webauthn/registration/formats/packed.py:67 ANY load (Certificate.public_key())
- py_webauthn-097 webauthn/registration/formats/tpm.py:192 ANY load (Certificate.public_key())
- py_webauthn-098 webauthn/registration/formats/android_key.py:125 ANY load (X509.get_pubkey().to_cryptography_key())
- httpsig-101 httpsig/sign.py:35 RSA load (Crypto.PublicKey.RSA.importKey)
- httpsig-103 httpsig/sign.py:54 RSA sign (PKCS1_v1_5 signer.sign)
- httpsig-104 httpsig/verify.py:33 RSA verify (PKCS1_v1_5 signer.verify)
- certbot-105 certbot/src/certbot/crypto_util.py:126 ANY sign (acme.crypto_util.make_csr)
- certbot-106 certbot/src/certbot/crypto_util.py:177 ANY load (serialization.load_pem_private_key)
- certbot-107 certbot/src/certbot/crypto_util.py:178 ANY verify (CertificateSigningRequest.is_signature_valid)
- certbot-111 certbot/src/certbot/crypto_util.py:343 ANY load (Certificate.public_key())
- certbot-112 certbot/src/certbot/crypto_util.py:372 RSA verify (RSAPublicKey.verify(PKCS1v15))
- certbot-113 certbot/src/certbot/crypto_util.py:376 ECDSA verify (EllipticCurvePublicKey.verify(ECDSA))
- certbot-115 certbot/src/certbot/_internal/client.py:55 ANY sign (acme_client.ClientNetwork(key, alg=RS256|ES256...))
- certbot-117 certbot/src/certbot/_internal/client.py:420 ANY sign (acme.crypto_util.make_csr)
- certbot-118 certbot/src/certbot/_internal/storage.py:1097 ANY load (load_pem_private_key)
- certbot-119 certbot/src/certbot/_internal/main.py:1378 ANY load (jose.JWK.load)
- certbot-120 certbot/src/certbot/_internal/account.py:220 ANY load (jose.JWK.json_loads)
- certbot-121 certbot/src/certbot/_internal/renewal.py:753 ANY load (load_pem_private_key)
- certbot-122 certbot/src/certbot/_internal/ocsp.py:223 ANY load (Certificate.public_key())
- certbot-123 certbot/src/certbot/_internal/ocsp.py:232 ANY load (Certificate.public_key())
- magic-wormhole-124 src/wormhole/_key.py:186 SPAKE2-Ed25519 keygen (spake2.SPAKE2_Symmetric)
- magic-wormhole-125 src/wormhole/_key.py:188 SPAKE2-Ed25519 key_exchange (SPAKE2_Symmetric.start)
- magic-wormhole-126 src/wormhole/_key.py:200 SPAKE2-Ed25519 key_exchange (SPAKE2_Symmetric.finish)
- magic-wormhole-127 src/wormhole/_dilation/connector.py:41 X25519 config (NoiseConnection.from_name('Noise_NNpsk0_25519_...'))
- magic-wormhole-128 src/wormhole/_dilation/connection.py:402 X25519 key_exchange (NoiseConnection.write_message)
- magic-wormhole-129 src/wormhole/_dilation/connection.py:411 X25519 key_exchange (NoiseConnection.read_message)
- fabric-130 fabric/connection.py:672 ANY key_exchange (SSHClient.connect)
- fabric-131 fabric/auth.py:101 ANY load (PKey.from_path)
- fabric-132 fabric/auth.py:120 ANY load (PKey.from_path)
- fabric-133 fabric/auth.py:138 ANY load (PKey.from_path)
