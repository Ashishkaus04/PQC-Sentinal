"""
Round 3 registry additions: a curated list of popular Python packages that do
classical public-key crypto, beyond the round 2 registry.

The list (ground-truth/v4-fresh/CURATED_LIBS.txt) was written from general
knowledge of PyPI usage before the v4 repos were picked. Each package's entries
are best-effort models of its public API, written from its documentation, not
from scanning code that uses it.

This module only *adds* rows to the tables in crypto_registry. Set the
environment variable PQC_NO_CURATED=1 to skip it; the evaluation uses that to
measure what the structural fallback (FALLBACK_* in crypto_registry) finds on
its own.

Not modeled yet (the fallback is the only cover): bip_utils, tinyec, pure25519,
fido2 / webauthn COSE keys, pyhanko, endesive, oscrypto, tlslite-ng.
"""

from pqc_sentinel.crypto_registry import (
    ARG_EVIDENCE_SOURCES, CLASS_TYPES, SYMMETRIC_KWARG, KG, LD, SG, VF, EN, DE, KX, E, _cls, _src, _t,
)

# --------------------------------------------------------------------------------------
# eth_keys (Ethereum, secp256k1 ECDSA with public-key recovery)
# --------------------------------------------------------------------------------------
ETH = "eth_keys"
_t("eth.priv", "ECDSA", ETH,
   {"sign_msg": E(SG, "eth.sig"), "sign_msg_hash": E(SG, "eth.sig"), "sign_msg_non_recoverable": E(SG, "eth.sig"),
    "sign_msg_hash_non_recoverable": E(SG, "eth.sig"), "to_bytes": E(None), "to_hex": E(None)},
   {"public_key": E(None, "eth.pub")})
_t("eth.pub", "ECDSA", ETH,
   {"verify_msg": E(VF), "verify_msg_hash": E(VF), "to_checksum_address": E(None),
    "to_address": E(None), "to_compressed_bytes": E(None), "to_bytes": E(None)})
_t("eth.sig", "ECDSA", ETH,
   {"recover_public_key_from_msg": E(VF, "eth.pub"), "recover_public_key_from_msg_hash": E(VF, "eth.pub"),
    "verify_msg": E(VF), "verify_msg_hash": E(VF)},
   {"vrs": E(None), "v": E(None), "r": E(None), "s": E(None)})
_t("eth.keyapi", "ECDSA", ETH,
   {"PrivateKey": E(LD, "eth.priv"), "PublicKey": E(LD, "eth.pub"), "Signature": E(None, "eth.sig"),
    "ecdsa_sign": E(SG), "ecdsa_sign_non_recoverable": E(SG), "ecdsa_verify": E(VF),
    "ecdsa_recover": E(VF, "eth.pub"), "private_key_to_public_key": E(None, "eth.pub")})
for _m in ("eth_keys", "eth_keys.keys", "eth_keys.datatypes", "eth_keys.main"):
    _src(f"{_m}.PrivateKey", LD, "eth.priv", library=ETH)
    _src(f"{_m}.PublicKey", LD, "eth.pub", library=ETH)
    for _fn in ("from_private", "from_compressed_bytes", "recover_from_msg", "recover_from_msg_hash"):
        _src(f"{_m}.PublicKey.{_fn}", VF if _fn.startswith("recover") else LD, "eth.pub", library=ETH)
    _src(f"{_m}.Signature", None, "eth.sig", library=ETH)
    _src(f"{_m}.KeyAPI", None, "eth.keyapi", library=ETH)
    _cls(f"{_m}.PrivateKey", "eth.priv")
    _cls(f"{_m}.PublicKey", "eth.pub")
    _cls(f"{_m}.Signature", "eth.sig")
    _cls(f"{_m}.KeyAPI", "eth.keyapi")
for _fn, _op in (("ecdsa_sign", SG), ("ecdsa_sign_non_recoverable", SG), ("ecdsa_verify", VF),
                 ("ecdsa_recover", VF)):
    _src([f"eth_keys.keys.{_fn}", f"eth_keys.{_fn}"], _op, algorithm="ECDSA", library=ETH)
_src(["eth_keys.keys.private_key_to_public_key"], LD, "eth.pub", library=ETH)

# --------------------------------------------------------------------------------------
# secp256k1 (secp256k1-py bindings): ECDSA, Schnorr, ECDH on secp256k1
# --------------------------------------------------------------------------------------
S256 = "secp256k1"
_t("s256.priv", "ECDSA", S256,
   {"ecdsa_sign": E(SG), "ecdsa_sign_recoverable": E(SG), "schnorr_sign": E(SG),
    "ecdsa_serialize": E(None), "serialize": E(None), "tweak_add": E(None), "tweak_mul": E(None)},
   {"pubkey": E(None, "s256.pub")})
_t("s256.pub", "ECDSA", S256,
   {"ecdsa_verify": E(VF), "schnorr_verify": E(VF), "ecdh": E(KX), "serialize": E(None),
    "tweak_add": E(None), "tweak_mul": E(None), "combine": E(None)})
_src("secp256k1.PrivateKey", LD, "s256.priv", library=S256, keygen_unless_arg=(0, "privkey"))
_src("secp256k1.PublicKey", LD, "s256.pub", library=S256, requires_arg=(0, "pubkey"))
_cls("secp256k1.PrivateKey", "s256.priv")
_cls("secp256k1.PublicKey", "s256.pub")

# --------------------------------------------------------------------------------------
# jwcrypto (JWK / JWS / JWT / JWE). Keys can be symmetric ("oct"), so findings are 'low'.
# --------------------------------------------------------------------------------------
JWC = "jwcrypto"
_t("jwc.jwk", "ANY", JWC, {"export_public": E(None), "export_private": E(None), "export": E(None),
                           "public": E(None, "jwc.jwk")})
_t("jwc.jwkset", "ANY", JWC, {"add": E(None), "get_key": E(None, "jwc.jwk"), "get_keys": E(None)})
_t("jwc.jws", "ANY", JWC, {"add_signature": E(SG, confidence="low"), "verify": E(VF, confidence="low"),
                           "deserialize": E(None)})
_t("jwc.jwt", "ANY", JWC, {"make_signed_token": E(SG, confidence="low"),
                           "validate": E(VF, confidence="low"),
                           "make_encrypted_token": E(EN, confidence="low"),
                           "deserialize": E(VF, confidence="low")})
_t("jwc.jwe", "ANY", JWC, {"add_recipient": E(EN, confidence="low"), "decrypt": E(DE, confidence="low")})
for _m in ("jwcrypto.jwk",):
    _src(f"{_m}.JWK", LD, "jwc.jwk", library=JWC, confidence="low", requires_arg=(0, "*"))
    _src(f"{_m}.JWK.generate", KG, "jwc.jwk", library=JWC, confidence="low")
    for _fn in ("from_pem", "from_json", "from_pyca"):
        _src(f"{_m}.JWK.{_fn}", LD, "jwc.jwk", library=JWC, confidence="low")
    _src(f"{_m}.JWKSet", None, "jwc.jwkset", library=JWC)
    _src(f"{_m}.JWKSet.from_json", LD, "jwc.jwkset", library=JWC, confidence="low")
    _cls(f"{_m}.JWK", "jwc.jwk")
    SYMMETRIC_KWARG[f"{_m}.JWK"] = SYMMETRIC_KWARG[f"{_m}.JWK.generate"] = ("kty", r"^oct$")
    _cls(f"{_m}.JWKSet", "jwc.jwkset")
_src("jwcrypto.jws.JWS", None, "jwc.jws", library=JWC)
_src("jwcrypto.jwt.JWT", VF, "jwc.jwt", library=JWC, confidence="low", requires_arg=(99, "key"),
     note="JWT(jwt=..., key=...) validates the token on construction")
_src("jwcrypto.jwe.JWE", None, "jwc.jwe", library=JWC)
_cls("jwcrypto.jws.JWS", "jwc.jws")
_cls("jwcrypto.jwt.JWT", "jwc.jwt")

# --------------------------------------------------------------------------------------
# Authlib (authlib.jose) and joserfc. Algorithm is in a header dict at runtime: 'low'.
# --------------------------------------------------------------------------------------
AL = "authlib"
_t("al.jws", "ANY", AL, {"serialize_compact": E(SG, confidence="low"), "serialize_json": E(SG, confidence="low"),
                         "serialize": E(SG, confidence="low"), "deserialize_compact": E(VF, confidence="low"),
                         "deserialize_json": E(VF, confidence="low"), "deserialize": E(VF, confidence="low")})
_t("al.jwt", "ANY", AL, {"encode": E(SG, confidence="low"), "decode": E(VF, confidence="low")})
_t("al.jwe", "ANY", AL, {"serialize_compact": E(EN, confidence="low"), "deserialize_compact": E(DE, confidence="low"),
                         "serialize": E(EN, confidence="low"), "deserialize": E(DE, confidence="low")})
_t("al.jwk", "ANY", AL, {"as_dict": E(None), "as_pem": E(None), "get_public_key": E(None, "al.jwk")})
for _m in ("authlib.jose", "authlib.jose.rfc7515", "authlib.jose.rfc7519", "authlib.jose.rfc7516",
           "authlib.jose.rfc7517", "authlib.jose.rfc7518", "authlib.jose.rfc8037"):
    _src(f"{_m}.JsonWebSignature", None, "al.jws", library=AL)
    _src(f"{_m}.JsonWebToken", None, "al.jwt", library=AL)
    _src(f"{_m}.JsonWebEncryption", None, "al.jwe", library=AL)
    _src(f"{_m}.jwt.encode", SG, algorithm="ANY", library=AL, confidence="low")
    _src(f"{_m}.jwt.decode", VF, algorithm="ANY", library=AL, confidence="low")
    for _cls_name in ("JsonWebKey", "RSAKey", "ECKey", "OKPKey", "KeySet"):
        _src(f"{_m}.{_cls_name}.import_key", LD, "al.jwk", library=AL, confidence="low")
        _src(f"{_m}.{_cls_name}.import_key_set", LD, "al.jwk", library=AL, confidence="low")
        _src(f"{_m}.{_cls_name}.generate_key", KG, "al.jwk", library=AL, confidence="low")
JR = "joserfc"
for _m in ("joserfc.jwt",):
    _src(f"{_m}.encode", SG, algorithm="ANY", library=JR, confidence="low")
    _src(f"{_m}.decode", VF, algorithm="ANY", library=JR, confidence="low")
for _fn, _op in (("serialize_compact", SG), ("serialize_json", SG), ("deserialize_compact", VF),
                 ("deserialize_json", VF)):
    _src(f"joserfc.jws.{_fn}", _op, algorithm="ANY", library=JR, confidence="low")
for _fn, _op in (("encrypt_compact", EN), ("encrypt_json", EN), ("decrypt_compact", DE), ("decrypt_json", DE)):
    _src(f"joserfc.jwe.{_fn}", _op, algorithm="ANY", library=JR, confidence="low")
for _cls_name, _alg in (("RSAKey", "RSA"), ("ECKey", "ECDSA"), ("OKPKey", "EdDSA"), ("JWKRegistry", "ANY")):
    _src(f"joserfc.jwk.{_cls_name}.import_key", LD, algorithm=_alg, library=JR)
    _src(f"joserfc.jwk.{_cls_name}.generate_key", KG, algorithm=_alg, library=JR)
_src(["joserfc.jwk.import_key", "joserfc.jwk.KeySet.import_key_set"], LD, algorithm="ANY", library=JR,
     confidence="low")
_src(["joserfc.jwk.generate_key", "joserfc.jwk.KeySet.generate_key_set"], KG, algorithm="ANY", library=JR,
     confidence="low")

# --------------------------------------------------------------------------------------
# Web Push: py_vapid (ECDSA P-256 VAPID) and http_ece (ECDH P-256, RFC 8188/8291)
# --------------------------------------------------------------------------------------
PV = "py_vapid"
_t("vapid.obj", "ECDSA", PV, {"sign": E(SG), "generate_keys": E(KG), "verify_token": E(VF),
                              "save_key": E(None), "save_public_key": E(None)},
   {"private_key": E(None, "pyca.ec.priv"), "public_key": E(None, "pyca.ec.pub")})
for _m in ("py_vapid",):
    for _cls_name in ("Vapid", "Vapid01", "Vapid02"):
        _src(f"{_m}.{_cls_name}", LD, "vapid.obj", library=PV, requires_arg=(0, "private_key"))
        for _fn in ("from_file", "from_string", "from_pem", "from_der", "from_raw", "from_raw_public"):
            _src(f"{_m}.{_cls_name}.{_fn}", LD, "vapid.obj", library=PV)
        _cls(f"{_m}.{_cls_name}", "vapid.obj")
HE = "http_ece"
_src("http_ece.encrypt", KX, algorithm="ECDH", library=HE, requires_arg=(4, "dh"),
     note="RFC 8291 content encryption: ECDH P-256 with the receiver key")
_src("http_ece.decrypt", KX, algorithm="ECDH", library=HE, requires_arg=(3, "private_key"),
     note="RFC 8291 content decryption: ECDH P-256 with our private key")

# --------------------------------------------------------------------------------------
# AsyncSSH
# --------------------------------------------------------------------------------------
AS = "asyncssh"
_t("assh.key", "ANY", AS, {"sign": E(SG), "verify": E(VF), "export_private_key": E(None),
                           "export_public_key": E(None), "convert_to_public": E(None, "assh.key")})
for _fn in ("import_private_key", "read_private_key", "read_private_key_list", "load_keypairs",
            "import_public_key", "read_public_key", "read_public_key_list", "load_public_keys",
            "load_certificates", "import_certificate", "read_certificate"):
    _src(f"asyncssh.{_fn}", LD, "assh.key", library=AS)
_src("asyncssh.generate_private_key", KG, "assh.key", library=AS)
for _fn in ("connect", "connect_reverse", "listen", "listen_reverse", "create_connection", "create_server",
            "run_client", "run_server", "get_server_host_key"):
    _src(f"asyncssh.{_fn}", KX, algorithm="ANY", library=AS, note="SSH session (classical KEX/host keys)")
_cls(["asyncssh.SSHKey"], "assh.key")

# --------------------------------------------------------------------------------------
# OpenPGP: python-gnupg and PGPy
# --------------------------------------------------------------------------------------
GN = "python-gnupg"
_t("gnupg.gpg", "ANY", GN,
   {"gen_key": E(KG), "import_keys": E(LD), "import_keys_file": E(LD), "recv_keys": E(LD),
    "sign": E(SG), "sign_file": E(SG), "verify": E(VF), "verify_file": E(VF), "verify_data": E(VF),
    "encrypt": E(EN), "encrypt_file": E(EN), "decrypt": E(DE), "decrypt_file": E(DE)})
_src("gnupg.GPG", None, "gnupg.gpg", library=GN)
_cls("gnupg.GPG", "gnupg.gpg")
PG = "PGPy"
_t("pgpy.key", "ANY", PG, {"sign": E(SG), "verify": E(VF), "encrypt": E(EN), "decrypt": E(DE),
                           "certify": E(SG), "add_uid": E(None), "unlock": E(None)},
   {"pubkey": E(None, "pgpy.key")})
for _m in ("pgpy", "pgpy.pgp"):
    for _fn in ("from_file", "from_blob"):
        _src(f"{_m}.PGPKey.{_fn}", LD, ("tuple", "pgpy.key", None), algorithm="ANY", library=PG)
    _src(f"{_m}.PGPKey.new", KG, "pgpy.key", library=PG)
    _cls(f"{_m}.PGPKey", "pgpy.key")

# --------------------------------------------------------------------------------------
# M2Crypto
# --------------------------------------------------------------------------------------
M2 = "M2Crypto"
_t("m2.rsa", "RSA", M2, {"sign": E(SG), "verify": E(VF), "public_encrypt": E(EN), "private_decrypt": E(DE),
                         "private_encrypt": E(SG), "public_decrypt": E(VF), "sign_rsassa_pss": E(SG),
                         "verify_rsassa_pss": E(VF)})
_t("m2.ec", "EC", M2, {"sign_dsa": E(SG), "sign_dsa_asn1": E(SG), "verify_dsa": E(VF),
                       "verify_dsa_asn1": E(VF), "compute_dh_key": E(KX), "gen_key": E(KG)})
_t("m2.pkey", "ANY", M2, {"sign_final": E(SG), "verify_final": E(VF), "get_rsa": E(None, "m2.rsa"),
                          "get_ec": E(None, "m2.ec")})
for _fn in ("load_key", "load_key_bio", "load_key_string", "load_pub_key", "load_pub_key_bio", "new_pub_key"):
    _src(f"M2Crypto.RSA.{_fn}", LD, "m2.rsa", library=M2)
_src("M2Crypto.RSA.gen_key", KG, "m2.rsa", library=M2)
for _fn in ("load_key", "load_key_bio", "load_key_string", "load_pub_key", "load_pub_key_bio", "pub_key_from_der",
            "pub_key_from_params"):
    _src(f"M2Crypto.EC.{_fn}", LD, "m2.ec", library=M2)
_src("M2Crypto.EC.gen_params", None, "m2.ec", library=M2)
for _fn in ("load_key", "load_key_bio", "load_key_string", "load_key_string_pubkey", "load_key_bio_pubkey"):
    _src(f"M2Crypto.EVP.{_fn}", LD, "m2.pkey", library=M2)

# --------------------------------------------------------------------------------------
# Pure ECDSA / EdDSA packages: fastecdsa, starkbank-ecdsa (ellipticcurve), ed25519
# --------------------------------------------------------------------------------------
FE = "fastecdsa"
_src(["fastecdsa.ecdsa.sign"], SG, algorithm="ECDSA", library=FE)
_src(["fastecdsa.ecdsa.verify"], VF, algorithm="ECDSA", library=FE)
_src(["fastecdsa.keys.gen_keypair", "fastecdsa.keys.gen_private_key"], KG, algorithm="ECDSA", library=FE)
_src(["fastecdsa.keys.get_public_key", "fastecdsa.keys.import_key", "fastecdsa.encoding.pem.PEMEncoder.decode_private_key",
      "fastecdsa.keys.import_public_key"], LD, algorithm="ECDSA", library=FE)
SB = "starkbank-ecdsa"
_t("sb.priv", "ECDSA", SB, {"toPem": E(None), "toDer": E(None), "toString": E(None),
                            "publicKey": E(None, "sb.pub")})
_t("sb.pub", "ECDSA", SB, {"toPem": E(None), "toDer": E(None), "toString": E(None)})
for _m in ("ellipticcurve", "ellipticcurve.privateKey"):
    _src(f"{_m}.PrivateKey", LD, "sb.priv", library=SB, keygen_unless_arg=(1, "secret"))
    for _fn in ("fromPem", "fromDer", "fromString"):
        _src(f"{_m}.PrivateKey.{_fn}", LD, "sb.priv", library=SB)
for _m in ("ellipticcurve", "ellipticcurve.publicKey"):
    for _fn in ("fromPem", "fromDer", "fromString", "fromCompressed"):
        _src(f"{_m}.PublicKey.{_fn}", LD, "sb.pub", library=SB)
for _m in ("ellipticcurve", "ellipticcurve.ecdsa"):
    _src(f"{_m}.Ecdsa.sign", SG, algorithm="ECDSA", library=SB)
    _src(f"{_m}.Ecdsa.verify", VF, algorithm="ECDSA", library=SB)
ED = "ed25519"
_t("ed.sk", "Ed25519", ED, {"sign": E(SG), "get_verifying_key": E(None, "ed.vk"), "to_bytes": E(None),
                            "to_seed": E(None)})
_t("ed.vk", "Ed25519", ED, {"verify": E(VF), "to_bytes": E(None)})
_src("ed25519.create_keypair", KG, ("tuple", "ed.sk", "ed.vk"), library=ED)
_src("ed25519.SigningKey", LD, "ed.sk", library=ED)
_src("ed25519.VerifyingKey", LD, "ed.vk", library=ED)

# --------------------------------------------------------------------------------------
# py_ecc: BLS12-381 signatures (Ethereum consensus) and raw secp256k1. BLS is
# pairing-based, so it falls to Shor's algorithm like any elliptic-curve scheme.
# --------------------------------------------------------------------------------------
PE = "py_ecc"
for _m in ("py_ecc.bls", "py_ecc.bls.ciphersuites"):
    for _cs in ("G2Basic", "G2MessageAugmentation", "G2ProofOfPossession"):
        _src(f"{_m}.{_cs}.KeyGen", KG, algorithm="BLS", library=PE)
        _src(f"{_m}.{_cs}.SkToPk", LD, algorithm="BLS", library=PE)
        _src(f"{_m}.{_cs}.Sign", SG, algorithm="BLS", library=PE)
        _src(f"{_m}.{_cs}.Aggregate", None, algorithm="BLS", library=PE)
        for _fn in ("Verify", "AggregateVerify", "FastAggregateVerify", "PopVerify"):
            _src(f"{_m}.{_cs}.{_fn}", VF, algorithm="BLS", library=PE)
        _src(f"{_m}.{_cs}.PopProve", SG, algorithm="BLS", library=PE)
for _fn, _op in (("ecdsa_raw_sign", SG), ("ecdsa_raw_recover", VF), ("privtopub", LD)):
    _src(f"py_ecc.secp256k1.{_fn}", _op, algorithm="ECDSA", library=PE)
    _src(f"py_ecc.secp256k1.secp256k1.{_fn}", _op, algorithm="ECDSA", library=PE)

# --------------------------------------------------------------------------------------
# xmlsec (python-xmlsec): XML-DSig with a loaded key (can be HMAC, so 'medium')
# --------------------------------------------------------------------------------------
XS = "xmlsec"
_t("xmlsec.ctx", "ANY", XS, {"sign": E(SG, confidence="medium"), "verify": E(VF, confidence="medium"),
                             "encrypt_binary": E(EN, confidence="medium"), "encrypt_xml": E(EN, confidence="medium"),
                             "decrypt": E(DE, confidence="medium"),
                             "sign_binary": E(SG, confidence="medium"), "verify_binary": E(VF, confidence="medium")})
_t("xmlsec.mgr", "ANY", XS, {"load_cert": E(LD, confidence="medium"),
                             "load_cert_from_memory": E(LD, confidence="medium")}, holder=True)
_src("xmlsec.KeysManager", None, "xmlsec.mgr", library=XS)
_cls("xmlsec.KeysManager", "xmlsec.mgr")
_cls(["xmlsec.SignatureContext", "xmlsec.EncryptionContext"], "xmlsec.ctx")
# pyXMLSecurity (also imported as `xmlsec`): module-level sign/verify with a key spec
_src("xmlsec.sign", SG, algorithm="ANY", library="pyXMLSecurity", confidence="medium")
_src("xmlsec.verify", VF, algorithm="ANY", library="pyXMLSecurity", confidence="medium")
_src(["xmlsec.SignatureContext", "xmlsec.EncryptionContext"], None, "xmlsec.ctx", library=XS)
_src(["xmlsec.Key.from_file", "xmlsec.Key.from_memory", "xmlsec.Key.from_binary_file"], LD, algorithm="ANY",
     library=XS, confidence="medium")

# ======================================================================================
# Round 10 additions (2026-12-08): libraries the v9-popular run missed. Written from each
# library's documented public API, not from the code of the projects that use them.
# ======================================================================================

# --------------------------------------------------------------------------------------
# eth-account (Ethereum accounts; secp256k1 ECDSA). `Account` is used as a class with
# static/class methods; `LocalAccount` is what from_key()/create() return. Keystore
# encrypt()/decrypt() are symmetric (scrypt + AES) and not findings.
# --------------------------------------------------------------------------------------
EA = "eth-account"
_EA_SIGN = {"sign_message": E(SG), "sign_transaction": E(SG), "unsafe_sign_hash": E(SG), "signHash": E(SG),
            "sign_typed_data": E(SG), "sign_authorization": E(SG)}
_t("eth.account", "ECDSA", EA, dict(_EA_SIGN, encrypt=E(None)), {"key": E(None), "address": E(None)})
for _m in ("eth_account", "eth_account.account"):
    for _fn, _op in (("from_key", LD), ("privateKeyToAccount", LD), ("from_mnemonic", LD), ("create", KG)):
        _src(f"{_m}.Account.{_fn}", _op, "eth.account", library=EA)
    _src(f"{_m}.Account.create_with_mnemonic", KG, ("tuple", "eth.account", None), library=EA)
    for _fn in ("sign_message", "sign_transaction", "unsafe_sign_hash", "signHash", "sign_typed_data",
                "sign_authorization"):
        _src(f"{_m}.Account.{_fn}", SG, algorithm="ECDSA", library=EA)
    for _fn in ("recover_message", "recover_transaction", "_recover_hash", "recoverHash",
                "recover_authorization"):
        _src(f"{_m}.Account.{_fn}", VF, algorithm="ECDSA", library=EA)
    _cls(f"{_m}.Account", "eth.account")
for _m in ("eth_account.signers.local", "eth_account.signers.base", "eth_account.signers"):
    _cls([f"{_m}.LocalAccount", f"{_m}.BaseAccount"], "eth.account")
_src(["eth_account._utils.signing.sign_transaction_dict", "eth_account._utils.signing.sign_message_hash"], SG,
     algorithm="ECDSA", library=EA)

# --------------------------------------------------------------------------------------
# securesystemslib (TUF, in-toto): pluggable Signer/Key API plus a gpg wrapper. The key
# type is in the key dict at runtime, so the algorithm is ANY.
# --------------------------------------------------------------------------------------
SSL_ = "securesystemslib"
_t("sslib.signer", "ANY", SSL_, {"sign": E(SG)}, {"public_key": E(None, "sslib.key")})
_t("sslib.key", "ANY", SSL_, {"verify_signature": E(VF), "to_dict": E(None)})
_t("sslib.envelope", "ANY", SSL_, {"sign": E(SG), "verify": E(VF)}, holder=True)
_S3 = "securesystemslib.signer"
for _m in (_S3, f"{_S3}._signer", f"{_S3}._crypto_signer", f"{_S3}._gpg_signer", f"{_S3}._key"):
    _cls([f"{_m}.Signer", f"{_m}.CryptoSigner", f"{_m}.GPGSigner", f"{_m}.SSlibSigner"], "sslib.signer")
    _cls([f"{_m}.Key", f"{_m}.SSlibKey", f"{_m}.GPGKey"], "sslib.key")
    _src([f"{_m}.Signer.from_priv_key_uri", f"{_m}.CryptoSigner.from_priv_key_uri"], LD, "sslib.signer",
         library=SSL_)
    for _g in ("generate_rsa", "generate_ecdsa", "generate_ed25519"):
        _src(f"{_m}.CryptoSigner.{_g}", KG, "sslib.signer", library=SSL_,
             algorithm={"generate_rsa": "RSA", "generate_ecdsa": "ECDSA", "generate_ed25519": "Ed25519"}[_g])
    for _k in ("Key", "SSlibKey", "GPGKey"):
        _src(f"{_m}.{_k}.from_dict", LD, "sslib.key", library=SSL_)
    _src(f"{_m}.SSlibKey.from_crypto", None, "sslib.key", library=SSL_)
    _src([f"{_m}.CryptoSigner", f"{_m}.GPGSigner"], None, "sslib.signer", library=SSL_)
for _m in ("securesystemslib.dsse", "securesystemslib._dsse"):
    _cls(f"{_m}.Envelope", "sslib.envelope")
    _src(f"{_m}.Envelope", None, "sslib.envelope", library=SSL_)
for _m in ("securesystemslib._gpg.functions", "securesystemslib.gpg.functions"):
    _src(f"{_m}.create_signature", SG, algorithm="ANY", library=SSL_, note="runs gpg")
    _src(f"{_m}.verify_signature", VF, algorithm="ANY", library=SSL_, note="runs gpg")
    _src([f"{_m}.export_pubkey", f"{_m}.export_pubkeys"], LD, algorithm="ANY", library=SSL_, note="runs gpg")

# --------------------------------------------------------------------------------------
# awscrt (AWS Common Runtime): SigV4a request signing is ECDSA P-256; awscrt.crypto.EC keys
# --------------------------------------------------------------------------------------
CRT = "awscrt"
_t("awscrt.ec", "ECDSA", CRT, {"sign": E(SG), "verify": E(VF), "export_public_key_der": E(None),
                               "export_public_key_raw": E(None), "get_public_coords": E(None)})
_cls("awscrt.crypto.EC", "awscrt.ec")
_src(["awscrt.crypto.EC.new_generate"], KG, "awscrt.ec", library=CRT)
_src(["awscrt.crypto.EC.new_key_from_der_data", "awscrt.crypto.EC.new_key_from_raw"], LD, "awscrt.ec", library=CRT)
# SigV4a: AwsSigningConfig(algorithm=AwsSigningAlgorithm.V4_ASYMMETRIC) signs with an ECDSA P-256 key
ARG_EVIDENCE_SOURCES["awscrt.auth.AwsSigningConfig"] = (SG, ((r"^V4_ASYMMETRIC$", "ECDSA"), (r"^V4", None)), CRT)

# --------------------------------------------------------------------------------------
# signedjson (Matrix: Synapse, Sydent, Sygnal). Ed25519 keys are PyNaCl keys underneath;
# the functions take/return them, so the returned values reuse the PyNaCl types.
# --------------------------------------------------------------------------------------
SJ = "signedjson"
_src("signedjson.key.generate_signing_key", KG, "nacl.sk", algorithm="Ed25519", library=SJ)
for _fn in ("decode_signing_key_base64", "decode_signing_key_bytes"):
    _src(f"signedjson.key.{_fn}", LD, "nacl.sk", algorithm="Ed25519", library=SJ)
for _fn in ("decode_verify_key_base64", "decode_verify_key_bytes"):
    _src(f"signedjson.key.{_fn}", LD, "nacl.vk", algorithm="Ed25519", library=SJ)
for _fn in ("read_signing_keys", "read_old_signing_keys"):
    _src(f"signedjson.key.{_fn}", LD, algorithm="Ed25519", library=SJ)
_src("signedjson.key.get_verify_key", None, "nacl.vk", library=SJ)
_src("signedjson.sign.sign_json", SG, algorithm="Ed25519", library=SJ)
_src("signedjson.sign.verify_signed_json", VF, algorithm="Ed25519", library=SJ)
for _c in ("SigningKey", "BaseKey"):
    _cls(f"signedjson.types.{_c}", "nacl.sk")
_cls("signedjson.types.VerifyKey", "nacl.vk")

# --------------------------------------------------------------------------------------
# GPGME Python bindings (`import gpg`), pysequoia (Sequoia OpenPGP), sshsig (SSH signatures)
# --------------------------------------------------------------------------------------
GM = "gpg (GPGME)"
_t("gpgme.ctx", "ANY", GM,
   {"sign": E(SG), "verify": E(VF), "key_import": E(LD), "op_import": E(LD), "create_key": E(KG),
    "op_genkey": E(KG), "op_createkey": E(KG), "op_sign": E(SG), "op_verify": E(VF),
    "encrypt": E(EN, confidence="medium"), "decrypt": E(DE, confidence="medium"),
    "get_key": E(None), "keylist": E(None)}, holder=True)
for _m in ("gpg", "gpg.core"):
    _src(f"{_m}.Context", None, "gpgme.ctx", library=GM)
    _cls(f"{_m}.Context", "gpgme.ctx")
SQ = "pysequoia"
_src("pysequoia.sign", SG, algorithm="ANY", library=SQ)
_src("pysequoia.verify", VF, algorithm="ANY", library=SQ)
_src("pysequoia.encrypt", EN, algorithm="ANY", library=SQ, confidence="medium")
_src("pysequoia.decrypt", DE, algorithm="ANY", library=SQ, confidence="medium")
_src("pysequoia.Cert.generate", KG, algorithm="ANY", library=SQ)
SS = "sshsig"
for _m in ("sshsig", "sshsig.sshsig"):
    _src(f"{_m}.verify", VF, algorithm="ANY", library=SS)
    _src(f"{_m}.check_signature", VF, algorithm="ANY", library=SS)
for _fn in ("load_allowed_signers_file", "load_for_git_allowed_signers_file"):
    _src(f"sshsig.allowed_signers.{_fn}", LD, algorithm="ANY", library=SS)
_src(["sshsig.ssh_public_key.PublicKey.from_openssh_str", "sshsig.ssh_public_key.PublicKey.from_string"], LD,
     algorithm="ANY", library=SS)

# --------------------------------------------------------------------------------------
# rfc3161ng: RFC 3161 timestamp tokens are CMS-signed (RSA/ECDSA) by the TSA
# --------------------------------------------------------------------------------------
TS = "rfc3161ng"
_t("rfc3161.tsa", "ANY", TS, {"check": E(VF), "timestamp": E(None)}, holder=True)
_src("rfc3161ng.RemoteTimestamper", None, "rfc3161.tsa", library=TS)
_src(["rfc3161ng.check_timestamp", "rfc3161ng.api.check_timestamp"], VF, algorithm="ANY", library=TS)
