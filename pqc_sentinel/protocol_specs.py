"""
Protocol attribution data: which standard a finding's code implements, and what that
standard allows today. No logic lives here (see protocol_attribution.py).

Why this exists: the stage 3 rules only knew the protocol families that appeared in the
training repos, so on unseen code a finding in DNSSEC or OAuth 1.0 fell through to
"change your code". Code that implements a standard nearly always says so: it cites the
RFC or draft, its package or file is named after it, or it names it in text. This table
maps those citations to a family and the family to a status, so a new repo is attributed
through a general channel (spec citations) instead of one hand-written context per family.

Written 2026-12-07, BEFORE choosing the v6 evaluation repos. Families marked
`handled_by_rules` already have hand rules in migration_rules.py, which run first; they are
listed here so citations to them are not treated as unknown.

Status (per operation kind, `sig` and `kex`):
  pq_ready      a PQ/hybrid algorithm is standardized or deployed and peers accept it:
                implementer -> change_code, consumer of a library -> upgrade_library
  pq_spec_only  a PQ algorithm is specified, but verifiers/peers mostly don't accept it yet:
                blocked_protocol (add it opt-in, keep classical)
  no_pq         the spec has no PQ algorithm (or is frozen): blocked_protocol
  depends       the answer depends on who verifies (private vs public PKI): needs_review
"""

# Citations that say nothing about the protocol: primitives, key/encoding formats and
# generic web RFCs. They are ignored (neither family evidence nor "unknown standard").
NEUTRAL_RFCS = {
    # primitives and key formats
    2313, 2437, 3447, 8017, 8032, 7748, 6979, 5639, 5480, 5208, 5958, 7468, 3279, 5915, 5758,
    8410, 8420, 3526, 2409, 7919, 5114, 8692, 9180, 4492, 5869, 2104, 4231, 4634, 6234,
    3394, 5649, 3066, 5646, 2898, 8018, 7914, 9106, 5116, 8439, 7539, 8452,
    # generic web/text RFCs
    2119, 8174, 2045, 2046, 2616, 7230, 7231, 7232, 7233, 7234, 7235, 9110, 9111, 9112, 3986,
    3987, 3548, 4648, 8259, 7159, 3629, 2818, 6125, 4514, 4515, 1321, 3174, 6151, 3339, 5322,
    6455, 3492, 5890, 5891, 1034, 1035,
    # round 9: compression, HTTP auth, DNS case, cookies (SAML's HTTP-Redirect binding cites DEFLATE)
    1950, 1951, 1952, 7617, 7616, 4343, 6265,
}

# Words that only appear in code about a chain (used here and by migration_rules CONTEXTS).
BLOCKCHAIN_TEXT = (r"\bBIP[- ]?\d{2,3}\b|\bEIP[- ]?\d{2,4}\b|\bERC[- ]?\d{2,4}\b|\bNIP[- ]?\d{2}\b|"
                   r"(?i:\b(bitcoin|ethereum|satoshis?|keccak(256)?|base58(check)?|bech32m?|segwit|"
                   r"p2pkh|p2wpkh|p2tr|nostr|eth[_ ]address|checksum[_ ]address)\b)")

# family -> how to recognize it and what it allows.
#   rfcs        RFC numbers (citing one is strong evidence)
#   draft       regex on cited draft names (IETF working group names are in the draft name)
#   text        regex on file text naming the protocol
#   path        regex on the file path
#   sig / kex   status for signature-type and key-exchange-type findings
#   within      families this one runs over (webrtc over tls, cms over x509): when this family is
#               attributed, their evidence counts for it instead of competing with it
#   facts       FACTS ids in migration_rules.py
#   fix         remediation text
SPEC_FAMILIES = {
    # ---- families with hand rules (migration_rules.py runs them first)
    "ssh": {"rfcs": [4250, 4251, 4252, 4253, 4254, 4256, 4716, 5656, 6668, 8308, 8332, 8709, 8731, 9142, 10042,
                    4255, 4335, 4344, 4345, 4419, 4462, 5647, 6187, 8160, 8270],
            "draft": r"-ssh|sshm|curdle-ssh|openssh", "text": r"\bSSH-2\.0\b", "path": r"(?i)(^|/)ssh",
            "handled_by_rules": True},
    "jose": {"rfcs": [7515, 7516, 7517, 7518, 7519, 7520, 7797, 7800, 8037, 8725, 9278, 9864, 9964,
                      # OAuth 2 / OIDC: they sign with JOSE
                      6749, 6750, 7009, 7662, 7521, 7523, 7591, 7636, 8414, 8628, 8693, 8705, 9068, 9101, 9126, 9449],
             "draft": r"-jose-|-jwt-|-oauth-", "text": r"\bJWS\b|\bJWK\b|\bJWT\b", "path": r"(?i)(^|/)(jose|jwt|jws|jwk)",
             "handled_by_rules": True},
    "webauthn": {"rfcs": [], "draft": r"webauthn|fido", "text": r"(?i)\bwebauthn\b|\bCTAP2?\b",
                 "path": r"(?i)(^|/)(webauthn|fido2?|ctap)", "handled_by_rules": True},
    "webpush": {"rfcs": [8030, 8188, 8291, 8292], "draft": r"webpush", "text": r"(?i)\bweb ?push\b|\bVAPID\b",
                "path": r"(?i)webpush", "handled_by_rules": True},
    "acme": {"rfcs": [8555, 8737, 8738, 8823], "draft": r"-acme-", "text": r"(?i)\bACME\b",
             "path": r"(?i)(^|/)acme", "handled_by_rules": True},
    "blockchain": {"rfcs": [], "draft": r"$^", "text": BLOCKCHAIN_TEXT,
                   "path": r"(?i)(^|/)(bitcoin|ethereum|eth|nostr|wallet)", "handled_by_rules": True},
    "http_signatures": {"rfcs": [9421], "draft": r"cavage|httpbis-message-signatures",
                        "text": r"(?i)http[-_ ]signature", "path": r"(?i)httpsig", "handled_by_rules": True},

    # ---- families decided here
    "tls": {"rfcs": [2246, 4346, 5246, 2817, 8446, 6066, 6347, 9147, 8422, 7627, 7250, 7685, 8449, 9000, 9001,
                     9250, 8915, 9325, 9849],
            "draft": r"-tls-|-quic-|-dtls|ecdhe-mlkem|-uta-", "text": r"\bTLS ?1\.[23]\b|\bDTLS\b|\bClientHello\b",
            "path": r"(?i)(^|/)(tls|dtls|quic|ssl)(/|\.py$|_)",
            "kex": "pq_ready", "sig": "depends", "facts": ["tls_hybrid_draft", "openssl35_hybrid_tls", "webpki"],
            "fix": {"pq_ready": "TLS key exchange: offer the hybrid X25519MLKEM768 group "
                                "(draft-ietf-tls-ecdhe-mlkem, default in OpenSSL 3.5 and major browsers). If a TLS "
                                "library does the handshake, upgrade it instead of changing this code.",
                    "depends": "TLS authentication: the certificate's key type is decided by whoever issues and "
                               "verifies it. Public WebPKI has no ML-DSA certs yet; a private PKI can move to "
                               "ML-DSA certs (RFC 9881) only if every client accepts them. Review by hand."}},
    "x509": {"rfcs": [5280, 3280, 2459, 2986, 4210, 9480, 7030, 8894, 6960, 6962, 9162, 5272, 6818, 7093, 9881, 9935, 4055],
             "draft": r"-lamps-|-pkix-", "text": r"\bX\.509\b|\bPKIX\b|\bCertificate Signing Request\b",
             "path": r"(?i)(^|/)(x509|pki|certs?|ca)(/|\.py$|_)",
             "sig": "depends", "kex": "depends", "facts": ["x509_mldsa", "webpki"],
             "fix": {"depends": "Certificates: ML-DSA certificates are standardized (RFC 9881) and cryptography>=49 "
                                "can issue them, but every verifier must accept them. Fine for a private PKI you "
                                "control both ends of; blocked for certs that browsers or public clients verify. "
                                "Review by hand which one this is."}},
    "cms": {"rfcs": [5652, 3852, 2630, 8551, 8933, 5035, 3161, 5126, 5544, 8419, 9882, 9936, 9629, 2315,
                    # algorithms in CMS (round 6): ECC, RSA-OAEP, RSA-KEM, X25519/Ed25519, SHA-2, attributes
                    3370, 5753, 5754, 3560, 5990, 8418, 8702, 6211, 5083, 5084, 4056, 5911],
            "within": ["x509"],
            "draft": r"-lamps-cms|-smime", "text": r"Cryptographic Message Syntax|(?i:\bPKCS ?#?7\b)|\bS/MIME\b|\bCAdES\b|\bPAdES\b|ISO[ -]32000",
            "path": r"(?i)(^|/)(cms|pkcs7|smime|pades|cades)(/|\.py$|_)",
            "sig": "pq_spec_only", "kex": "pq_spec_only", "facts": ["cms_pq"],
            "fix": {"pq_spec_only": "CMS/S-MIME/PDF signatures: ML-DSA (RFC 9882) and ML-KEM (RFC 9936) are "
                                    "specified for CMS, but the verifiers (mail clients, PDF readers, timestamping "
                                    "services) mostly don't accept them yet. Add ML-DSA as an opt-in, keep classical "
                                    "as the default until verifiers catch up."}},
    # WebRTC runs DTLS (tls family) with self-signed certificates whose fingerprints travel in SDP;
    # the browsers on the other end decide which key types and groups they accept. Added round 6.
    "webrtc": {"rfcs": [8825, 8826, 8827, 8829, 8831, 8832, 8834, 8835, 8842, 8261, 8841, 5763, 5764,
                        9143, 8445, 8839, 8866, 4566, 3711, 9429],
               "within": ["tls"],
               "draft": r"rtcweb|-mmusic-|-ice-|webrtc", "text": r"\bWebRTC\b|RTCPeerConnection|\bDTLS-SRTP\b|a=fingerprint",
               "path": r"(?i)(^|/)(web)?rtc|(^|/)(webrtc|srtp|ice|sdp)(/|\.py$|_)",
               "kex": "pq_spec_only", "sig": "no_pq", "facts": ["webrtc_pq"],
               "fix": {"pq_spec_only": "WebRTC DTLS key exchange: browsers are starting to offer ML-KEM hybrids "
                                       "(DTLS 1.3), but the peer decides. Offer the hybrid group when your DTLS "
                                       "library supports it and keep the classical groups.",
                       "no_pq": "WebRTC DTLS certificates: browsers only generate and accept ECDSA/RSA "
                                "certificates for the fingerprint in SDP. Blocked on browsers."}},
    "openpgp": {"rfcs": [4880, 9580, 6637, 3156, 9980], "draft": r"openpgp", "text": r"\bOpenPGP\b|\bGnuPG\b",
                "path": r"(?i)(^|/)_?(gpg|pgp|openpgp)(/|\.py$|_)", "handled_by_rules": True,
                "sig": "pq_spec_only", "kex": "pq_spec_only", "facts": ["openpgp_pq"],
                "fix": {"pq_spec_only": "OpenPGP: RFC 9980 (2026) adds ML-KEM and ML-DSA composites. The key type "
                                        "is the key owner's choice and every recipient's software must support "
                                        "it, so classical keys stay supported. Add the RFC 9980 algorithms."}},
    "cose": {"rfcs": [8152, 9052, 9053, 9338, 9360, 8812], "draft": r"-cose-", "text": r"\bCOSE_(Sign|Key)\b",
             "path": r"(?i)(^|/)cose(/|\.py$|_)",
             "sig": "pq_ready", "kex": "no_pq", "facts": ["jose_mldsa"],
             "fix": {"pq_ready": "COSE: ML-DSA-44/65/87 are registered (RFC 9964, algs -48/-49/-50). Implement them "
                                 "with cryptography>=48 and keep classical algs for existing keys.",
                     "no_pq": "COSE key agreement has no registered PQ algorithm yet (HPKE/ML-KEM for COSE is a draft)."}},
    "dnssec": {"rfcs": [4033, 4034, 4035, 3110, 2536, 5702, 6605, 8080, 8624, 5155, 5011, 6840, 9157, 9364, 9905],
               "draft": r"dnssec|dnsop", "text": r"\bDNSSEC\b|\bDNSKEY\b|\bRRSIG\b",
               "path": r"(?i)dnssec", "sig": "no_pq", "kex": "no_pq", "facts": ["unverified_peer"],
               "fix": {"no_pq": "DNSSEC: the zone owner picks the algorithm and every validator must support it, "
                                "so classical algorithms stay. PQ DNSSEC algorithms are drafts only; keep any "
                                "ML-DSA support opt-in."}},
    "oauth1": {"rfcs": [5849], "draft": r"$^", "text": r"\bOAuth 1\.0a?\b|oauth_signature_method|RSA-SHA1",
               "path": r"(?i)oauth1|rfc5849", "sig": "no_pq", "kex": "no_pq", "facts": [],
               "fix": {"no_pq": "OAuth 1.0 (RFC 5849) only defines RSA-SHA1 for public-key signatures and is "
                                "frozen. The fix is moving the integration off OAuth 1.0, not changing this code."}},
    "xmldsig_saml": {"rfcs": [3275, 6931, 9231], "draft": r"$^",
                     "text": r"\bSAML ?2?\b|xmldsig|XML[- ]?Signature|xmlenc",
                     "path": r"(?i)(^|/)(saml2?|xmldsig|xmlsec)(/|\.py$|_)",
                     "sig": "no_pq", "kex": "no_pq", "facts": ["unverified_peer"],
                     "fix": {"no_pq": "XML Signature/SAML: ML-DSA URIs for XMLDSig are only in an Internet-Draft "
                                      "(draft-eastlake-rfc9231bis-xmlsec-uris), and the IdP/SP on the other side "
                                      "decides. Blocked until the URIs are standardized and partners accept them; "
                                      "adding ML-DSA opt-in is fine."}},
    "kerberos": {"rfcs": [4120, 4556, 8062, 8636], "draft": r"kitten|krb", "text": r"\bPKINIT\b|\bKerberos\b",
                 "path": r"(?i)(^|/)(krb5?|kerberos|pkinit)", "sig": "no_pq", "kex": "no_pq",
                 "facts": ["unverified_peer"],
                 "fix": {"no_pq": "Kerberos PKINIT: no PQ algorithms are specified; the KDC decides. Blocked."}},
    "ike_ipsec": {"rfcs": [7296, 4306, 7427, 9370, 8784], "draft": r"ipsecme", "text": r"\bIKEv2\b|\bIPsec\b",
                  "path": r"(?i)(^|/)(ike|ipsec)", "kex": "pq_spec_only", "sig": "no_pq", "facts": ["unverified_peer"],
                  "fix": {"pq_spec_only": "IKEv2 supports extra hybrid key exchanges (RFC 9370) with ML-KEM; the "
                                          "peer must support it.",
                          "no_pq": "IKEv2 authentication has no deployed PQ signature yet; peers decide."}},
    "dkim": {"rfcs": [6376, 8463, 8301], "draft": r"dkim", "text": r"\bDKIM\b|DKIM-Signature",
             "path": r"(?i)dkim", "sig": "no_pq", "kex": "no_pq", "facts": ["unverified_peer"],
             "fix": {"no_pq": "DKIM: receivers only verify rsa-sha256 and ed25519-sha256. No PQ algorithm is "
                              "registered; blocked on the DKIM spec and mail receivers."}},
    "signal_protocol": {"rfcs": [], "draft": r"$^", "text": r"\bX3DH\b|\bDouble Ratchet\b|\bPQXDH\b|\bSesame\b",
                        "path": r"(?i)(^|/)(x3dh|doubleratchet|double_ratchet|omemo|olm|megolm)",
                        "kex": "pq_ready", "sig": "no_pq", "facts": ["pqxdh"],
                        "fix": {"pq_ready": "X3DH has a PQ successor, PQXDH (Signal, with ML-KEM-1024), and the "
                                            "Triple Ratchet (SPQR). Both ends must upgrade, so version the handshake.",
                                "no_pq": "Identity keys (XEdDSA) have no PQ replacement in the Signal specs yet."}},
    "noise_wireguard": {"rfcs": [], "draft": r"$^", "text": r"\bNoise_[A-Z]{2}_|\bWireGuard\b",
                        "path": r"(?i)(^|/)(noise|wireguard|wg)(/|\.py$|_)", "kex": "no_pq", "sig": "no_pq",
                        "facts": [],
                        "fix": {"no_pq": "Noise/WireGuard patterns fix X25519. PQ variants (PQNoise, Rosenpass) are "
                                         "not part of the standard patterns; both ends must change."}},
}

# Libraries that implement one protocol family: using one is evidence for that family.
LIBRARY_FAMILY = {
    "PyJWT": "jose", "jwcrypto": "jose", "authlib": "jose", "joserfc": "jose", "josepy": "jose",
    "python-jose": "jose", "paramiko": "ssh", "asyncssh": "ssh", "ssh-keygen CLI": "ssh",
    "py_vapid": "webpush", "http_ece": "webpush", "acme": "acme",
    # coincurve/secp256k1 are only curve libraries (eciespy uses them for its own ECIES): not evidence
    # of a chain by themselves (round 6). eth_keys and py_ecc are chain-specific.
    "eth_keys": "blockchain", "py_ecc": "blockchain", "gpg CLI": "openpgp",
    "python-gnupg": "openpgp", "PGPy": "openpgp", "xmlsec": "xmldsig_saml", "signxml": "xmldsig_saml",
    "aioquic": "tls", "pyOpenSSL": None,
}

# Round 8: importing a module that only exists to handle one protocol is evidence for it, like
# citing its RFC. Kept to modules that name one family; generic ones (cryptography.x509, ssl)
# are left out because almost every project imports them.
FAMILY_IMPORTS = {
    "cms": ["asn1crypto.cms", "cryptography.hazmat.primitives.serialization.pkcs7", "pyhanko.sign",
            "endesive"],
    "cose": ["cose", "pycose"],
    "dnssec": ["dns.dnssec", "dns.dnssecalgs"],
    "kerberos": ["gssapi", "krb5", "kerberos", "minikerberos"],
    "webrtc": ["aiortc"],
    "openpgp": ["pgpy", "gnupg"],
}
# Round 10: an import that counts for its family only when the file uses the protocol part of the
# module. cryptography's pkcs7 module also reads/writes "certs-only" PKCS#7 bundles, a certificate
# container format: Salt's x509 utilities load chains from .p7b files and were attributed to CMS
# (blocked) for it. Signing/enveloping CMS needs the builders or pkcs7_decrypt_*.
FAMILY_IMPORT_USE = {
    "cryptography.hazmat.primitives.serialization.pkcs7":
        r"\bPKCS7(?:Signature|Envelope)Builder\b|\bpkcs7_decrypt_\w+|\bPKCS7Options\b",
}
# pyasn1-modules names its modules after the RFC they implement: importing pyasn1_modules.rfc5652
# is citing RFC 5652.
RFC_MODULE_RX = r"^pyasn1_modules\.rfc(\d{3,5})$"

# A standard is cited but not in this table: treat as "implements some interoperable spec".
SPEC_REF_RX = r"\b(?:RFC|rfc)[ -]?(\d{3,5})\b"
DRAFT_RX = r"\bdraft-[a-z0-9]+(?:-[a-z0-9]+)+"

# Generic interop signals (no family needed).
NETWORK_IMPORTS = ["socket", "ssl", "socketserver", "http.client", "http.server", "urllib.request",
                   "requests", "httpx", "aiohttp", "h11", "h2", "twisted", "asyncio.streams", "websockets",
                   "grpc", "aioquic"]
# Names in identifier tables that look like algorithm identifiers.
ALG_NAME_RX = (r"(?i)^(?:.*(?:rsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|dsa|secp\d|nistp\d|p-?256|p-?384|"
               r"p-?521|brainpool|curve25519|dh[-_]?group|ecc|es256|rs256|ps256|eddsa).*)$")
