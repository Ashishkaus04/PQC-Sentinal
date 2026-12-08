"""
Registry of classical (quantum-vulnerable) public-key crypto APIs in Python.

This file is data, not logic. The scanner (crypto_scanner.py) is a small
abstract interpreter that tracks *what kind of crypto object* every value is
(an RSA private key, an X.509 certificate, a PyCryptodome PKCS#1 signer, a
paramiko SSH client...). The registry tells it three things:

1. KEY_TYPES   - the object types it can track, their algorithm, and what each
                 method / property on them does (an operation worth reporting,
                 a derivation that returns another tracked type, or nothing).
2. SOURCES     - external functions/constructors, by fully-qualified dotted path
                 after import resolution, that create or load such objects
                 (or that perform an operation directly, like `rsa.pkcs1.sign`).
3. CLASS_TYPES - external classes / type aliases that, used in a type hint,
                 `isinstance()` or `cast()`, tell us the type of a value.

Plus a few small tables for argument evidence (padding / ECDSA / ECDH
objects passed to `.sign()`/`.verify()`/`.exchange()`), config strings (JWT
`algorithm="RS256"`), severity and the lifetime heuristic.

To cover a new library, add rows here; the scanner should not need changes.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Algorithm(Enum):
    RSA = "RSA"
    ECDSA = "ECDSA"
    ECDH = "ECDH"
    DSA = "DSA"
    DH = "DH"                    # finite-field Diffie-Hellman
    X25519 = "X25519"
    X448 = "X448"
    Ed25519 = "Ed25519"
    Ed448 = "Ed448"
    EdDSA = "EdDSA"              # Ed25519 or Ed448, decided at runtime
    SPAKE2 = "SPAKE2-Ed25519"    # EC-based PAKE
    BLS = "BLS"                  # pairing-based BLS signatures (BLS12-381)
    ANY = "ANY"                  # some classical public-key algorithm, type only known at runtime


class Category(Enum):
    KEY_GENERATION = "key_generation"
    KEY_LOADING = "key_loading"
    SIGNING = "signing"
    VERIFICATION = "verification"
    ENCRYPTION = "encryption"
    DECRYPTION = "decryption"
    KEY_EXCHANGE = "key_exchange"
    CONFIGURATION = "configuration"   # algorithm chosen by a name string


# Short operation names (same vocabulary as ground-truth/labels.yaml).
OPERATION_NAME = {
    Category.KEY_GENERATION: "keygen",
    Category.KEY_LOADING: "load",
    Category.SIGNING: "sign",
    Category.VERIFICATION: "verify",
    Category.ENCRYPTION: "encrypt",
    Category.DECRYPTION: "decrypt",
    Category.KEY_EXCHANGE: "key_exchange",
    Category.CONFIGURATION: "config",
}

KG, LD, SG, VF, EN, DE, KX, CF = (
    Category.KEY_GENERATION, Category.KEY_LOADING, Category.SIGNING,
    Category.VERIFICATION, Category.ENCRYPTION, Category.DECRYPTION,
    Category.KEY_EXCHANGE, Category.CONFIGURATION,
)


@dataclass(frozen=True)
class Effect:
    """What calling a method (or reading a property) does.

    op:      the operation to report, or None (pure derivation / no crypto).
    returns: tracked type name(s) of the result, or None.
    """
    op: Optional[Category] = None
    returns: tuple = ()
    # Algorithm evidence from arguments, for SDKs where one method covers many key types.
    # arg_algs: [(regex on the last dotted component of an external constant argument, alg)]
    #           e.g. pkcs11.Mechanism.ECDSA -> "ECDSA"; alg None = symmetric -> not a finding.
    # str_algs: [(regex on string arguments, alg)], e.g. KMS "ECDSA_SHA_256" -> "ECDSA".
    # need_evidence: report only if some argument proves a classical algorithm.
    arg_algs: tuple = ()
    str_algs: tuple = ()
    need_evidence: bool = False
    confidence: str = ""


@dataclass
class KeyType:
    name: str
    algorithm: str          # an Algorithm value, or "EC" (ECDSA vs ECDH decided by use)
    library: str
    methods: dict = field(default_factory=dict)
    props: dict = field(default_factory=dict)
    marker: bool = False    # scheme/padding object: only used as argument evidence
    holder: bool = False    # TLS context, CRL, envelope...: uses keys but is not key material


@dataclass(frozen=True)
class Source:
    """An external callable. op=None means 'constructor that only returns a
    tracked type' (e.g. RSAPublicNumbers(...), padding.PKCS1v15())."""
    op: Optional[Category]
    returns: tuple = ()             # tracked type names; ("tuple", a, b) for tuple results
    algorithm: Optional[str] = None  # defaults to the returned type's algorithm
    library: str = ""
    note: str = ""
    # Only a usage if this argument is passed: (positional index, keyword name)
    requires_arg: tuple = ()        # keyword "*": any argument at all (incl. **kwargs)
    confidence: str = ""             # "" = default for the evidence kind; "low"/"medium" to flag guesses
    # Constructor that generates a key when called without this argument and loads one
    # when it is passed: (positional index, keyword name). coincurve.PrivateKey().
    keygen_unless_arg: tuple = ()


def E(op=None, *returns, **kw):
    return Effect(op, tuple(returns), **kw)


KEY_TYPES: dict = {}


def _t(name, algorithm, library, methods=None, props=None, marker=False, holder=False):
    KEY_TYPES[name] = KeyType(name, algorithm, library, methods or {}, props or {}, marker, holder)


# --------------------------------------------------------------------------------------
# pyca/cryptography
# --------------------------------------------------------------------------------------
PYCA = "pyca/cryptography"
_PRIV_COMMON = {"private_numbers": E(None), "private_bytes": E(None)}
_PUB_COMMON = {"public_numbers": E(None), "public_bytes": E(None), "public_bytes_raw": E(None)}

for _alg, _p in [("RSA", "rsa"), ("EC", "ec"), ("DSA", "dsa"), ("DH", "dh"),
                 ("X25519", "x25519"), ("X448", "x448"), ("Ed25519", "ed25519"),
                 ("Ed448", "ed448"), ("ANY", "any")]:
    priv, pub = f"pyca.{_p}.priv", f"pyca.{_p}.pub"
    priv_methods = dict(_PRIV_COMMON, public_key=E(None, pub))
    pub_methods = dict(_PUB_COMMON)
    if _p in ("rsa", "ec", "dsa", "ed25519", "ed448", "any"):
        priv_methods["sign"] = E(SG)
        pub_methods["verify"] = E(VF)
    if _p in ("rsa", "any"):
        priv_methods["decrypt"] = E(DE)
        pub_methods["encrypt"] = E(EN)
        pub_methods["recover_data_from_signature"] = E(VF)
    if _p in ("ec", "dh", "x25519", "x448", "any"):
        priv_methods["exchange"] = E(KX)
    _t(priv, _alg, PYCA, priv_methods)
    _t(pub, _alg, PYCA, pub_methods)

# "Numbers" objects become keys only when .private_key()/.public_key() is called.
for _alg, _p in [("RSA", "rsa"), ("EC", "ec"), ("DSA", "dsa"), ("DH", "dh")]:
    _t(f"pyca.{_p}.privnums", _alg, PYCA, {"private_key": E(LD, f"pyca.{_p}.priv")},
       {"public_numbers": E(None, f"pyca.{_p}.pubnums")})
    _t(f"pyca.{_p}.pubnums", _alg, PYCA, {"public_key": E(LD, f"pyca.{_p}.pub")})
_t("pyca.dh.params", "DH", PYCA, {"generate_private_key": E(KG, "pyca.dh.priv")})
_t("pyca.dh.paramnums", "DH", PYCA, {"parameters": E(None, "pyca.dh.params")})
_t("pyca.dsa.params", "DSA", PYCA, {"generate_private_key": E(KG, "pyca.dsa.priv")})

# X.509: the certificate's key is classical in every WebPKI deployment today.
_t("pyca.x509.cert", "ANY", PYCA,
   {"public_key": E(LD, "pyca.any.pub"),
    "verify_directly_issued_by": E(VF)})
_t("pyca.x509.csr", "ANY", PYCA, {"public_key": E(LD, "pyca.any.pub")},
   {"is_signature_valid": E(VF)})
# Builders are fluent: every setter returns a new builder, so a chain like
# CertificateBuilder().subject_name(..).add_extension(..).sign(key) keeps the type.
_BUILDER_SETTERS = ("subject_name", "issuer_name", "public_key", "serial_number", "not_valid_before",
                    "not_valid_after", "add_extension", "add_attribute", "add_revoked_certificate",
                    "last_update", "next_update", "revocation_date", "responder_id", "add_response",
                    "certificates", "add_certificate", "set_data", "set_content", "add_signer",
                    "add_recipient", "hash_algorithm", "issuer_key_hash")
_t("pyca.x509.builder", "ANY", PYCA, dict({m: E(None, "pyca.x509.builder") for m in _BUILDER_SETTERS},
                                          sign=E(SG)))

# Scheme / padding objects: argument evidence for .sign/.verify/.encrypt/.exchange
_t("pyca.pad.rsa", "RSA", PYCA, marker=True)
_t("pyca.sig.ecdsa", "ECDSA", PYCA, marker=True)
_t("pyca.kex.ecdh", "ECDH", PYCA, marker=True)

_A = "cryptography.hazmat.primitives.asymmetric"
_S = "cryptography.hazmat.primitives.serialization"
SOURCES: dict = {}


def _src(paths, op, returns=(), algorithm=None, library=PYCA, note="", requires_arg=(), confidence="",
         keygen_unless_arg=()):
    if isinstance(paths, str):
        paths = [paths]
    if isinstance(returns, str):
        returns = (returns,)
    for p in paths:
        SOURCES[p] = Source(op, tuple(returns), algorithm, library, note, tuple(requires_arg), confidence,
                            tuple(keygen_unless_arg))


_src(f"{_A}.rsa.generate_private_key", KG, "pyca.rsa.priv")
_src(f"{_A}.ec.generate_private_key", KG, "pyca.ec.priv")
_src(f"{_A}.ec.derive_private_key", LD, "pyca.ec.priv")
_src(f"{_A}.dsa.generate_private_key", KG, "pyca.dsa.priv")
_src(f"{_A}.dsa.generate_parameters", None, "pyca.dsa.params")
_src(f"{_A}.dh.generate_parameters", None, "pyca.dh.params")
_src(f"{_A}.dh.DHParameterNumbers", None, "pyca.dh.paramnums")
_src(f"{_A}.ec.EllipticCurvePublicKey.from_encoded_point", LD, "pyca.ec.pub")
for _p, _cls in [("x25519", "X25519"), ("x448", "X448"), ("ed25519", "Ed25519"), ("ed448", "Ed448")]:
    _src(f"{_A}.{_p}.{_cls}PrivateKey.generate", KG, f"pyca.{_p}.priv")
    _src(f"{_A}.{_p}.{_cls}PrivateKey.from_private_bytes", LD, f"pyca.{_p}.priv")
    _src(f"{_A}.{_p}.{_cls}PublicKey.from_public_bytes", LD, f"pyca.{_p}.pub")
for _p, _cls in [("rsa", "RSA"), ("ec", "EllipticCurve"), ("dsa", "DSA"), ("dh", "DH")]:
    _src(f"{_A}.{_p}.{_cls}PrivateNumbers", None, f"pyca.{_p}.privnums")
    _src(f"{_A}.{_p}.{_cls}PublicNumbers", None, f"pyca.{_p}.pubnums")
for _fmt in ("pem", "der", "ssh"):
    for _base in (_S, f"{_S}.base", f"{_S}.ssh"):
        _src(f"{_base}.load_{_fmt}_private_key", LD, "pyca.any.priv")
        _src(f"{_base}.load_{_fmt}_public_key", LD, "pyca.any.pub")
_src([f"{_S}.pkcs12.load_key_and_certificates"], LD,
     ("tuple", "pyca.any.priv", "pyca.x509.cert", None))
_src([f"{_S}.pkcs12.load_pkcs12"], LD)
for _fmt in ("pem", "der"):
    _src([f"cryptography.x509.load_{_fmt}_x509_certificate",
          f"cryptography.x509.base.load_{_fmt}_x509_certificate"], None, "pyca.x509.cert")
    _src([f"cryptography.x509.load_{_fmt}_x509_csr",
          f"cryptography.x509.base.load_{_fmt}_x509_csr"], None, "pyca.x509.csr")
_src(["cryptography.x509.CertificateBuilder", "cryptography.x509.CertificateSigningRequestBuilder",
      "cryptography.x509.CertificateRevocationListBuilder", "cryptography.x509.ocsp.OCSPResponseBuilder",
      f"{_S}.pkcs7.PKCS7SignatureBuilder"], None, "pyca.x509.builder")
_src(f"{_A}.padding.PKCS1v15", None, "pyca.pad.rsa")
_src(f"{_A}.padding.PSS", None, "pyca.pad.rsa")
_src(f"{_A}.padding.OAEP", None, "pyca.pad.rsa")
_src(f"{_A}.ec.ECDSA", None, "pyca.sig.ecdsa")
_src(f"{_A}.ec.ECDH", None, "pyca.kex.ecdh")
# pyca's classic RSA private key, deprecated `signer()`/`verifier()` APIs
for _p in ("rsa", "ec", "dsa", "any"):
    KEY_TYPES[f"pyca.{_p}.priv"].methods["signer"] = E(SG)
    KEY_TYPES[f"pyca.{_p}.pub"].methods["verifier"] = E(VF)

# --------------------------------------------------------------------------------------
# PyCryptodome / legacy PyCrypto ("Crypto." and the "Cryptodome." namespace)
# --------------------------------------------------------------------------------------
PCD = "PyCryptodome"
_key_methods = {"publickey": E(None, "pcd.{p}.key"), "public_key": E(None, "pcd.{p}.key"),
                "export_key": E(None), "exportKey": E(None),
                # legacy PyCrypto raw-key operations, still exist on old code paths
                "sign": E(SG), "verify": E(VF), "encrypt": E(EN), "decrypt": E(DE)}
for _alg, _p in [("RSA", "rsa"), ("EC", "ecc"), ("DSA", "dsa")]:
    _t(f"pcd.{_p}.key", _alg, PCD,
       {k: Effect(v.op, tuple(r.format(p=_p) for r in v.returns)) for k, v in _key_methods.items()})
_t("pcd.rsa.sigscheme", "RSA", PCD, {"sign": E(SG), "verify": E(VF)})
_t("pcd.dss.sigscheme", "ANY", PCD, {"sign": E(SG), "verify": E(VF)})
_t("pcd.rsa.cipher", "RSA", PCD, {"encrypt": E(EN), "decrypt": E(DE)})
for _ns in ("Crypto", "Cryptodome"):
    for _alg, _mod in [("rsa", "RSA"), ("ecc", "ECC"), ("dsa", "DSA")]:
        _src(f"{_ns}.PublicKey.{_mod}.generate", KG, f"pcd.{_alg}.key", library=PCD)
        for _fn in ("import_key", "importKey", "construct"):
            _src(f"{_ns}.PublicKey.{_mod}.{_fn}", LD, f"pcd.{_alg}.key", library=PCD)
    _src(f"{_ns}.PublicKey.ECC.EccKey", LD, "pcd.ecc.key", library=PCD)
    _src(f"{_ns}.PublicKey.RSA.RsaKey", LD, "pcd.rsa.key", library=PCD)
    # Scheme constructors take an already-loaded key; constructing one is not a new usage,
    # the .sign()/.verify()/.encrypt() call on the result is.
    for _mod in ("PKCS1_v1_5", "pkcs1_15", "PKCS1_PSS", "pss"):
        _src(f"{_ns}.Signature.{_mod}.new", None, "pcd.rsa.sigscheme", library=PCD)
    _src(f"{_ns}.Signature.DSS.new", None, "pcd.dss.sigscheme", library=PCD)
    for _mod in ("PKCS1_OAEP", "PKCS1_v1_5"):
        _src(f"{_ns}.Cipher.{_mod}.new", None, "pcd.rsa.cipher", library=PCD)
    _src(f"{_ns}.Protocol.DH.key_agreement", KX, algorithm="ECDH", library=PCD)

# --------------------------------------------------------------------------------------
# `rsa` (pure-Python, archived) and `ecdsa` (pure-Python)
# --------------------------------------------------------------------------------------
_t("rsapkg.priv", "RSA", "rsa", {"save_pkcs1": E(None), "blinded_decrypt": E(DE), "blinded_encrypt": E(SG)})
_t("rsapkg.pub", "RSA", "rsa", {"save_pkcs1": E(None)})
_src("rsa.newkeys", KG, ("tuple", "rsapkg.pub", "rsapkg.priv"), library="rsa")
for _m in ("rsa", "rsa.key"):
    for _fn in ("load_pkcs1", "load_pkcs1_openssl_pem", "load_pkcs1_openssl_der"):
        _src(f"{_m}.PublicKey.{_fn}", LD, "rsapkg.pub", library="rsa")
    _src(f"{_m}.PrivateKey.load_pkcs1", LD, "rsapkg.priv", library="rsa")
    _src(f"{_m}.PublicKey", LD, "rsapkg.pub", library="rsa")
    _src(f"{_m}.PrivateKey", LD, "rsapkg.priv", library="rsa")
for _m in ("rsa", "rsa.pkcs1"):
    _src(f"{_m}.sign", SG, algorithm="RSA", library="rsa")
    _src(f"{_m}.sign_hash", SG, algorithm="RSA", library="rsa")
    _src(f"{_m}.verify", VF, algorithm="RSA", library="rsa")
    _src(f"{_m}.encrypt", EN, algorithm="RSA", library="rsa")
    _src(f"{_m}.decrypt", DE, algorithm="RSA", library="rsa")
# Textbook RSA on raw integers (Telethon's MTProto handshake: rsa.core.encrypt_int(m, e, n))
_src("rsa.core.encrypt_int", EN, algorithm="RSA", library="rsa")
_src("rsa.core.decrypt_int", DE, algorithm="RSA", library="rsa")

_t("ecdsa.sk", "ECDSA", "ecdsa",
   {"sign": E(SG), "sign_digest": E(SG), "sign_deterministic": E(SG),
    "sign_digest_deterministic": E(SG), "get_verifying_key": E(None, "ecdsa.vk")},
   {"verifying_key": E(None, "ecdsa.vk")})
_t("ecdsa.vk", "ECDSA", "ecdsa", {"verify": E(VF), "verify_digest": E(VF)})
_t("ecdsa.ecdh", "ECDH", "ecdsa", {"generate_sharedsecret": E(KX), "generate_sharedsecret_bytes": E(KX),
                                   "generate_private_key": E(KG)})
for _m in ("ecdsa", "ecdsa.keys"):
    _src(f"{_m}.SigningKey.generate", KG, "ecdsa.sk", library="ecdsa")
    for _fn in ("from_pem", "from_der", "from_string", "from_secret_exponent"):
        _src(f"{_m}.SigningKey.{_fn}", LD, "ecdsa.sk", library="ecdsa")
    for _fn in ("from_pem", "from_der", "from_string", "from_public_point", "from_public_key_recovery"):
        _src(f"{_m}.VerifyingKey.{_fn}", LD, "ecdsa.vk", library="ecdsa")
_src(["ecdsa.ECDH", "ecdsa.ecdh.ECDH"], None, "ecdsa.ecdh", library="ecdsa")

# --------------------------------------------------------------------------------------
# PyNaCl (libsodium): Ed25519 signatures, X25519 boxes
# --------------------------------------------------------------------------------------
NACL = "PyNaCl"
_t("nacl.sk", "Ed25519", NACL, {"sign": E(SG)}, {"verify_key": E(None, "nacl.vk")})
_t("nacl.vk", "Ed25519", NACL, {"verify": E(VF)})
_t("nacl.priv", "X25519", NACL, {}, {"public_key": E(None, "nacl.pub")})
_t("nacl.pub", "X25519", NACL, {})
_t("nacl.box", "X25519", NACL, {"encrypt": E(EN), "decrypt": E(DE), "shared_key": E(KX)})
_src("nacl.signing.SigningKey.generate", KG, "nacl.sk", library=NACL)
_src("nacl.signing.SigningKey", LD, "nacl.sk", library=NACL)
_src("nacl.signing.VerifyKey", LD, "nacl.vk", library=NACL)
_src("nacl.public.PrivateKey.generate", KG, "nacl.priv", library=NACL)
_src("nacl.public.PrivateKey", LD, "nacl.priv", library=NACL)
_src("nacl.public.PublicKey", LD, "nacl.pub", library=NACL)
_src("nacl.public.Box", KX, "nacl.box", library=NACL)
_src("nacl.public.SealedBox", None, "nacl.box", library=NACL)
_src("nacl.bindings.crypto_scalarmult", KX, algorithm="X25519", library=NACL)
_src("nacl.bindings.crypto_box_keypair", KG, algorithm="X25519", library=NACL)
_src("nacl.bindings.crypto_sign_keypair", KG, algorithm="Ed25519", library=NACL)
_src("nacl.bindings.crypto_sign", SG, algorithm="Ed25519", library=NACL)
_src("nacl.bindings.crypto_sign_open", VF, algorithm="Ed25519", library=NACL)

# --------------------------------------------------------------------------------------
# pyOpenSSL
# --------------------------------------------------------------------------------------
OSSL = "pyOpenSSL"
_t("ossl.pkey", "ANY", OSSL, {"to_cryptography_key": E(None, "pyca.any.priv")})
_t("ossl.x509", "ANY", OSSL, {"get_pubkey": E(LD, "ossl.pkey"), "to_cryptography": E(None, "pyca.x509.cert"),
                              "sign": E(SG)})
_src("OpenSSL.crypto.load_privatekey", LD, "ossl.pkey", library=OSSL)
_src("OpenSSL.crypto.load_publickey", LD, "ossl.pkey", library=OSSL)
_src("OpenSSL.crypto.load_certificate", None, "ossl.x509", library=OSSL)
_src("OpenSSL.crypto.X509.from_cryptography", None, "ossl.x509", library=OSSL)
_src("OpenSSL.crypto.sign", SG, algorithm="ANY", library=OSSL)
_src("OpenSSL.crypto.verify", VF, algorithm="ANY", library=OSSL)
_t("ossl.pkey_new", "ANY", OSSL, {"generate_key": E(KG)})
_src("OpenSSL.crypto.PKey", None, "ossl.pkey_new", library=OSSL)
# Certificates, requests and CRLs signed with a PKey, and TLS contexts/connections given one
_t("ossl.x509req", "ANY", OSSL, {"sign": E(SG), "verify": E(VF), "get_pubkey": E(None, "ossl.pkey")}, holder=True)
_t("ossl.crl", "ANY", OSSL, {"export": E(SG), "sign": E(SG)}, holder=True)
_t("ossl.ctx", "ANY", OSSL, {"use_privatekey": E(LD), "use_privatekey_file": E(LD), "load_tmp_dh": E(KX),
                             "set_tmp_ecdh": E(KX)}, holder=True)
_t("ossl.conn", "ANY", OSSL, {"use_privatekey": E(LD)}, holder=True)
_src("OpenSSL.crypto.X509", None, "ossl.x509", library=OSSL)
_src("OpenSSL.crypto.X509Req", None, "ossl.x509req", library=OSSL)
_src("OpenSSL.crypto.load_certificate_request", None, "ossl.x509req", library=OSSL)
_src("OpenSSL.crypto.CRL", None, "ossl.crl", library=OSSL)
_src("OpenSSL.crypto.load_crl", None, "ossl.crl", library=OSSL)
_src("OpenSSL.SSL.Context", None, "ossl.ctx", library=OSSL)
_src("OpenSSL.SSL.Connection", None, "ossl.conn", library=OSSL)

# --------------------------------------------------------------------------------------
# High-level third-party APIs that do classical crypto inside (labeling rule: the call
# into the dependency is the usage; upgrading that dependency is usually the fix).
# --------------------------------------------------------------------------------------
PMK = "paramiko"
_t("paramiko.pkey", "ANY", PMK, {"sign_ssh_data": E(SG), "verify_ssh_sig": E(VF)})
_t("paramiko.client", "ANY", PMK, {"connect": E(KX)})
_t("paramiko.transport", "ANY", PMK, {"start_client": E(KX), "start_server": E(KX), "connect": E(KX)})
for _mod, _cls, _alg in [("pkey", "PKey", "ANY"), ("rsakey", "RSAKey", "RSA"),
                         ("ecdsakey", "ECDSAKey", "ECDSA"), ("ed25519key", "Ed25519Key", "Ed25519"),
                         ("dsskey", "DSSKey", "DSA")]:
    for _base in ("paramiko", f"paramiko.{_mod}"):
        for _fn in ("from_private_key_file", "from_private_key", "from_path", "from_type_string"):
            _src(f"{_base}.{_cls}.{_fn}", LD, "paramiko.pkey", algorithm=_alg, library=PMK)
        if _cls != "PKey":
            _src(f"{_base}.{_cls}.generate", KG, "paramiko.pkey", algorithm=_alg, library=PMK)
for _base in ("paramiko", "paramiko.client"):
    _src(f"{_base}.SSHClient", None, "paramiko.client", library=PMK)
for _base in ("paramiko", "paramiko.transport"):
    _src(f"{_base}.Transport", None, "paramiko.transport", library=PMK)

# SPAKE2 (python-spake2): an Ed25519-group PAKE
_t("spake2.obj", "SPAKE2-Ed25519", "spake2", {"start": E(KX), "finish": E(KX)})
for _cls in ("SPAKE2_Symmetric", "SPAKE2_A", "SPAKE2_B"):
    _src([f"spake2.{_cls}", f"spake2.spake2.{_cls}"], KG, "spake2.obj", library="spake2")

# Noise protocol framework (noiseprotocol): DH function named in the protocol string.
_t("noise.conn", "X25519", "noiseprotocol", {"write_message": E(KX), "read_message": E(KX)})
for _p in ("noise.connection.NoiseConnection", "noise.NoiseConnection"):
    _src(f"{_p}.from_name", CF, "noise.conn", algorithm="X25519", library="noiseprotocol")

# ACME (certbot's acme package) and josepy (JWS/JWK)
_t("jose.jwk", "ANY", "josepy", {"sign": E(SG), "verify": E(VF)})
_src(["acme.crypto_util.make_csr"], SG, algorithm="ANY", library="acme",
     note="CSR signed with the given private key")
_src(["acme.client.ClientNetwork"], SG, algorithm="ANY", library="acme",
     note="JWS-signing ACME client built around the account key", requires_arg=(0, "key"))
for _jose in ("josepy", "josepy.jwk", "jose"):
    for _cls in ("JWK", "JWKRSA", "JWKEC", "JWKOKP"):
        for _fn in ("load", "json_loads", "from_json"):
            _src(f"{_jose}.{_cls}.{_fn}", LD, "jose.jwk", algorithm="ANY", library="josepy")


# --------------------------------------------------------------------------------------
# coincurve (libsecp256k1): Bitcoin/Ethereum-style ECDSA and Schnorr on secp256k1
# --------------------------------------------------------------------------------------
CC = "coincurve"
_t("cc.priv", "ECDSA", CC,
   {"sign": E(SG), "sign_recoverable": E(SG), "sign_schnorr": E(SG), "ecdh": E(KX),
    "to_hex": E(None), "to_int": E(None), "to_pem": E(None), "to_der": E(None),
    "add": E(None, "cc.priv"), "multiply": E(None, "cc.priv")},
   {"public_key": E(None, "cc.pub"), "public_key_xonly": E(None, "cc.pub")})
_t("cc.pub", "ECDSA", CC,
   {"verify": E(VF), "format": E(None), "point": E(None), "combine": E(None, "cc.pub"),
    "add": E(None, "cc.pub"), "multiply": E(None, "cc.pub")})
for _m in ("coincurve", "coincurve.keys"):
    # PrivateKey() with no secret generates a key; PrivateKey(secret) loads one.
    _src(f"{_m}.PrivateKey", LD, "cc.priv", library=CC, keygen_unless_arg=(0, "secret"))
    for _fn in ("from_hex", "from_int", "from_pem", "from_der"):
        _src(f"{_m}.PrivateKey.{_fn}", LD, "cc.priv", library=CC)
    _src(f"{_m}.PublicKey", LD, "cc.pub", library=CC)
    _src(f"{_m}.PublicKeyXOnly", LD, "cc.pub", library=CC)
    for _fn in ("from_secret", "from_valid_secret", "from_point"):
        _src(f"{_m}.PublicKey.{_fn}", LD, "cc.pub", library=CC)
    _src(f"{_m}.PublicKey.from_signature_and_message", VF, "cc.pub", library=CC,
         note="public key recovery from a signature (ECDSA verify)")
    _src(f"{_m}.PublicKey.combine_keys", None, "cc.pub", library=CC)
for _m in ("coincurve", "coincurve.utils"):
    _src(f"{_m}.verify_signature", VF, algorithm="ECDSA", library=CC)

# --------------------------------------------------------------------------------------
# PyJWT objects (the jwt.encode/jwt.decode calls themselves are in JWT_CALLS below).
# A PyJWT algorithm object can be HMAC, so findings on runtime-chosen ones are 'low'.
# --------------------------------------------------------------------------------------
PJ = "PyJWT"
_t("pyjwt.jws", "ANY", PJ, {"get_algorithm_by_name": E(None, "pyjwt.alg")})
_t("pyjwt.alg", "ANY", PJ, {"prepare_key": E(LD, confidence="low"), "from_jwk": E(LD, confidence="low"),
                            "sign": E(SG, confidence="low"), "verify": E(VF, confidence="low")})
_t("pyjwt.jwkclient", "ANY", PJ, {"get_signing_key_from_jwt": E(LD, "pyjwt.jwk"),
                                  "get_signing_key": E(LD, "pyjwt.jwk"),
                                  "get_signing_keys": E(LD), "get_jwk_set": E(LD)})
_t("pyjwt.jwk", "ANY", PJ, {}, {"key": E(None)})
for _m in ("jwt", "jwt.api_jws"):
    _src(f"{_m}.PyJWS", None, "pyjwt.jws", library=PJ)
for _m in ("jwt", "jwt.jwks_client"):
    _src(f"{_m}.PyJWKClient", None, "pyjwt.jwkclient", library=PJ)
for _m in ("jwt", "jwt.api_jwk"):
    _src([f"{_m}.PyJWK", f"{_m}.PyJWK.from_json", f"{_m}.PyJWK.from_dict",
          f"{_m}.PyJWKSet.from_json", f"{_m}.PyJWKSet.from_dict"], LD, "pyjwt.jwk", algorithm="ANY", library=PJ)
for _cls_name, _alg in [("RSAAlgorithm", "RSA"), ("RSAPSSAlgorithm", "RSA"), ("ECAlgorithm", "ECDSA"),
                        ("OKPAlgorithm", "EdDSA")]:
    _t(f"pyjwt.alg.{_alg}", _alg, PJ, {"prepare_key": E(LD), "sign": E(SG), "verify": E(VF), "from_jwk": E(LD)})
    _src(f"jwt.algorithms.{_cls_name}", None, f"pyjwt.alg.{_alg}", library=PJ)
    _src(f"jwt.algorithms.{_cls_name}.from_jwk", LD, f"pyjwt.alg.{_alg}", library=PJ)

# --------------------------------------------------------------------------------------
# Cloud KMS, HSM and secret-manager SDKs: the private key never leaves the service, but
# the algorithm is still classical (RSA/ECDSA) unless the key is ML-DSA, which we can't
# see statically. Fetching the public key = load; remote sign/verify = sign/verify.
# --------------------------------------------------------------------------------------
_KMS_STR_ALGS = ((r"ML_DSA|MLDSA|ML-DSA|SLH|PQ_SIGN", "PQ"), (r"RSA", "RSA"), (r"ECDSA|EC_SIGN|SECP|P256|P384", "ECDSA"),
                 (r"ED25519|EDDSA", "Ed25519"), (r"HMAC|SYMMETRIC|AES|SM4", None))
# AWS KMS (boto3.client("kms"))
AWS = "boto3 (AWS KMS)"
_t("aws.kms", "ANY", AWS, {"get_public_key": E(LD), "sign": E(SG, str_algs=_KMS_STR_ALGS),
                           "verify": E(VF, str_algs=_KMS_STR_ALGS),
                           "generate_data_key_pair": E(KG, str_algs=_KMS_STR_ALGS),
                           "generate_data_key_pair_without_plaintext": E(KG, str_algs=_KMS_STR_ALGS),
                           "derive_shared_secret": E(KX),
                           "create_key": E(KG, str_algs=_KMS_STR_ALGS, need_evidence=True)})
_t("aws.session", "ANY", AWS, {})
# Sources whose returned type depends on a string argument: path -> {first-arg value: type}
STR_ARG_SOURCES = {
    "boto3.client": {"kms": "aws.kms"},
    "boto3.session.Session.client": {"kms": "aws.kms"},
    "aioboto3.Session.client": {"kms": "aws.kms"},
}
# Same, for methods on tracked types: (type, method) -> {first-arg value: type}
STR_ARG_METHODS = {("aws.session", "client"): {"kms": "aws.kms"}}
_src(["boto3.Session", "boto3.session.Session"], None, "aws.session", library=AWS)

# Google Cloud KMS
GCP = "google-cloud-kms"
_t("gcp.kms", "ANY", GCP, {"get_public_key": E(LD), "asymmetric_sign": E(SG), "asymmetric_decrypt": E(DE)})
for _m in ("google.cloud.kms", "google.cloud.kms_v1", "google.cloud.kms_v1.services.key_management_service"):
    _src([f"{_m}.KeyManagementServiceClient", f"{_m}.KeyManagementServiceAsyncClient"], None, "gcp.kms",
         library=GCP)

# Azure Key Vault keys
AZ = "azure-keyvault-keys"
_t("az.keyclient", "ANY", AZ, {"get_key": E(LD), "create_rsa_key": E(KG), "create_ec_key": E(KG),
                               "create_key": E(KG, str_algs=((r"RSA", "RSA"), (r"EC", "ECDSA"), (r"oct", None)),
                                               need_evidence=True),
                               "import_key": E(LD), "get_cryptography_client": E(None, "az.cryptoclient")})
_t("az.cryptoclient", "ANY", AZ, {"sign": E(SG), "verify": E(VF),
                                  "encrypt": E(EN, arg_algs=((r"^RSA", "RSA"), (r"^A\d+", None)), need_evidence=True),
                                  "decrypt": E(DE, arg_algs=((r"^RSA", "RSA"), (r"^A\d+", None)), need_evidence=True),
                                  "wrap_key": E(EN, arg_algs=((r"^RSA", "RSA"), (r"^A\d+", None)), need_evidence=True),
                                  "unwrap_key": E(DE, arg_algs=((r"^RSA", "RSA"), (r"^A\d+", None)), need_evidence=True)})
for _m in ("azure.keyvault.keys", "azure.keyvault.keys.aio"):
    _src(f"{_m}.KeyClient", None, "az.keyclient", library=AZ)
for _m in ("azure.keyvault.keys.crypto", "azure.keyvault.keys.crypto.aio"):
    _src([f"{_m}.CryptographyClient", f"{_m}.CryptographyClient.from_jwk"], None, "az.cryptoclient", library=AZ)

# PKCS#11 HSMs (python-pkcs11). get_key/generate_keypair are only findings when a
# KeyType argument says RSA/EC/DSA/DH; sign/verify use the Mechanism argument.
P11 = "python-pkcs11"
_P11_KEYTYPE = ((r"^(RSA)$", "RSA"), (r"^(EC|ECDSA)$", "ECDSA"), (r"^DSA$", "DSA"), (r"^DH|^X9_42_DH$", "DH"),
                (r"^EC_EDWARDS$", "EdDSA"), (r"^EC_MONTGOMERY$", "X25519"),
                (r"^(AES|DES|DES2|DES3|GENERIC_SECRET|SECRET_KEY)", None), (r"^ML_DSA|^ML_KEM|^SLH", "PQ"))
_P11_MECH = ((r"HMAC|CMAC|^AES|^DES", None), (r"ML_DSA|ML_KEM|SLH", "PQ"), (r"ECDSA", "ECDSA"), (r"ECDH", "ECDH"),
             (r"RSA", "RSA"), (r"DSA", "DSA"), (r"EDDSA", "EdDSA"), (r"^DH|X9_42", "DH"))
_t("p11.lib", "ANY", P11, {"get_token": E(None, "p11.token"), "get_tokens": E(None, "p11.token"),
                           "get_slots": E(None)})
_t("p11.token", "ANY", P11, {"open": E(None, "p11.session")})
_t("p11.session", "ANY", P11, {"get_key": E(LD, "p11.key", arg_algs=_P11_KEYTYPE, need_evidence=True),
                               "generate_keypair": E(KG, "p11.key", arg_algs=_P11_KEYTYPE, need_evidence=True)})
_t("p11.key", "ANY", P11, {"sign": E(SG, arg_algs=_P11_MECH), "verify": E(VF, arg_algs=_P11_MECH),
                           "encrypt": E(EN, arg_algs=_P11_MECH, need_evidence=True),
                           "decrypt": E(DE, arg_algs=_P11_MECH, need_evidence=True),
                           "derive_key": E(KX, arg_algs=_P11_MECH, need_evidence=True)})
_src("pkcs11.lib", None, "p11.lib", library=P11)

# HashiCorp Vault transit engine (hvac): client.secrets.transit.<op>(...)
HV = "hvac (Vault transit)"
_TRANSIT_TYPES = ((r"ml-dsa|slh-dsa", "PQ"), (r"rsa", "RSA"), (r"ecdsa", "ECDSA"), (r"ed25519", "Ed25519"),
                  (r"aes|chacha|hmac|xchacha", None))
_t("hvac.client", "ANY", HV, {}, {"secrets": E(None, "hvac.secrets")})
_t("hvac.secrets", "ANY", HV, {}, {"transit": E(None, "hvac.transit")})
_t("hvac.transit", "ANY", HV, {"sign_data": E(SG), "verify_signed_data": E(VF), "read_key": E(LD),
                               "export_key": E(LD, str_algs=((r"signing-key|public-key", "ANY"),
                                                             (r"encryption-key|hmac-key", None)),
                                               need_evidence=True),
                               "create_key": E(KG, str_algs=_TRANSIT_TYPES, need_evidence=True)})
for _m in ("hvac", "hvac.v1"):
    _src(f"{_m}.Client", None, "hvac.client", library=HV)

# Sigstore (sigstore-python): keyless ECDSA P-256 signing and bundle verification
SG_LIB = "sigstore"
_t("sigstore.verifier", "ECDSA", SG_LIB, {"verify_artifact": E(VF), "verify_dsse": E(VF)})
_t("sigstore.ctx", "ECDSA", SG_LIB, {"signer": E(None, "sigstore.signer")})
_t("sigstore.signer", "ECDSA", SG_LIB, {"sign_artifact": E(SG), "sign_dsse": E(SG)})
for _fn in ("", ".production", ".staging", "._from_trust_config"):
    _src(f"sigstore.verify.Verifier{_fn}", None, "sigstore.verifier", library=SG_LIB)
    _src(f"sigstore.verify.verifier.Verifier{_fn}", None, "sigstore.verifier", library=SG_LIB)
for _fn in ("", ".production", ".staging", ".from_trust_config"):
    _src(f"sigstore.sign.SigningContext{_fn}", None, "sigstore.ctx", library=SG_LIB)

# --------------------------------------------------------------------------------------
# Crypto CLIs run through subprocess. The argv (list literal, string or f-string) is
# matched against CLI_RULES; findings are 'medium' confidence. If the argv literal is
# passed straight into a project helper (acme-tiny's `_cmd([...])`), the finding sits on
# that call, otherwise on the subprocess call.
# --------------------------------------------------------------------------------------
SUBPROCESS_SINKS = {
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
    "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
    "os.system", "os.popen", "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell",
}
# --------------------------------------------------------------------------------------
# Native OpenSSL libcrypto/libssl calls through cffi or ctypes: pyOpenSSL's `_lib.X(...)`,
# Salt's `libcrypto = ctypes.cdll.LoadLibrary(...)`, oscrypto, mitmproxy/Twisted reaching
# into pyOpenSSL's `_lib`. Matched on the C symbol name called as an attribute of any object
# that is not a tracked type or project code; the names are specific enough that the
# receiver is not checked. 'medium' confidence. Init/update steps, serialization (i2d_*),
# signature parsing, X.509 parsing, RSA_check_key and *_check_private_key are left out
# (labeling rules: only the call that loads/generates/uses the key counts).
# --------------------------------------------------------------------------------------
NATIVE_CALLS = {}
for _sym, _op, _alg in [
    ("RSA_generate_key_ex", KG, "RSA"), ("RSA_generate_key", KG, "RSA"), ("EVP_RSA_gen", KG, "RSA"),
    ("DSA_generate_parameters_ex", KG, "DSA"), ("DSA_generate_key", KG, "DSA"),
    ("EC_KEY_generate_key", KG, "ECDSA"), ("EC_KEY_new_by_curve_name", KG, "ECDSA"), ("EVP_EC_gen", KG, "ECDSA"),
    ("DH_generate_parameters_ex", KG, "DH"), ("DH_generate_key", KX, "DH"), ("DH_compute_key", KX, "DH"),
    ("ECDH_compute_key", KX, "ECDH"), ("EVP_PKEY_derive", KX, "ANY"),
    ("EVP_PKEY_keygen", KG, "ANY"), ("EVP_PKEY_generate", KG, "ANY"), ("EVP_PKEY_Q_keygen", KG, "ANY"),
    ("PEM_read_bio_PrivateKey", LD, "ANY"), ("PEM_read_bio_PUBKEY", LD, "ANY"),
    ("PEM_read_bio_RSAPrivateKey", LD, "RSA"), ("PEM_read_bio_RSA_PUBKEY", LD, "RSA"),
    ("PEM_read_bio_RSAPublicKey", LD, "RSA"), ("PEM_read_bio_DSAPrivateKey", LD, "DSA"),
    ("PEM_read_bio_ECPrivateKey", LD, "ECDSA"), ("PEM_read_bio_EC_PUBKEY", LD, "ECDSA"),
    ("PEM_read_bio_DHparams", KX, "DH"),
    ("d2i_PrivateKey_bio", LD, "ANY"), ("d2i_PUBKEY_bio", LD, "ANY"), ("d2i_PUBKEY", LD, "ANY"),
    ("d2i_AutoPrivateKey", LD, "ANY"), ("d2i_PrivateKey", LD, "ANY"), ("d2i_PublicKey", LD, "ANY"),
    ("d2i_RSAPrivateKey", LD, "RSA"), ("d2i_RSAPublicKey", LD, "RSA"), ("d2i_RSA_PUBKEY", LD, "RSA"),
    ("d2i_ECPrivateKey", LD, "ECDSA"), ("d2i_EC_PUBKEY", LD, "ECDSA"), ("d2i_DSAPrivateKey", LD, "DSA"),
    ("X509_get_pubkey", LD, "ANY"), ("X509_get0_pubkey", LD, "ANY"), ("X509_REQ_get_pubkey", LD, "ANY"),
    ("SSL_CTX_use_PrivateKey", LD, "ANY"), ("SSL_CTX_use_PrivateKey_file", LD, "ANY"),
    ("SSL_CTX_use_PrivateKey_ASN1", LD, "ANY"), ("SSL_use_PrivateKey", LD, "ANY"),
    ("SSL_use_PrivateKey_file", LD, "ANY"), ("SSL_CTX_use_RSAPrivateKey", LD, "RSA"),
    ("SSL_CTX_use_RSAPrivateKey_file", LD, "RSA"),
    ("SSL_CTX_set_tmp_dh", KX, "DH"), ("SSL_set_tmp_dh", KX, "DH"),
    ("SSL_CTX_set_tmp_ecdh", KX, "ECDH"), ("SSL_set_tmp_ecdh", KX, "ECDH"),
    ("X509_sign", SG, "ANY"), ("X509_REQ_sign", SG, "ANY"), ("X509_CRL_sign", SG, "ANY"),
    ("NETSCAPE_SPKI_sign", SG, "ANY"), ("EVP_SignFinal", SG, "ANY"), ("EVP_DigestSignFinal", SG, "ANY"),
    ("EVP_DigestSign", SG, "ANY"), ("EVP_PKEY_sign", SG, "ANY"), ("PKCS7_sign", SG, "ANY"), ("CMS_sign", SG, "ANY"),
    ("RSA_sign", SG, "RSA"), ("RSA_private_encrypt", SG, "RSA"),
    ("ECDSA_sign", SG, "ECDSA"), ("ECDSA_do_sign", SG, "ECDSA"), ("DSA_sign", SG, "DSA"), ("DSA_do_sign", SG, "DSA"),
    ("X509_verify", VF, "ANY"), ("X509_REQ_verify", VF, "ANY"), ("X509_CRL_verify", VF, "ANY"),
    ("NETSCAPE_SPKI_verify", VF, "ANY"), ("EVP_VerifyFinal", VF, "ANY"), ("EVP_DigestVerifyFinal", VF, "ANY"),
    ("EVP_DigestVerify", VF, "ANY"), ("EVP_PKEY_verify", VF, "ANY"), ("EVP_PKEY_verify_recover", VF, "ANY"),
    ("PKCS7_verify", VF, "ANY"), ("CMS_verify", VF, "ANY"),
    ("RSA_verify", VF, "RSA"), ("RSA_public_decrypt", VF, "RSA"), ("RSA_verify_PKCS1_PSS", VF, "RSA"),
    ("RSA_verify_PKCS1_PSS_mgf1", VF, "RSA"),
    ("ECDSA_verify", VF, "ECDSA"), ("ECDSA_do_verify", VF, "ECDSA"), ("DSA_verify", VF, "DSA"),
    ("DSA_do_verify", VF, "DSA"),
    ("RSA_public_encrypt", EN, "RSA"), ("EVP_PKEY_encrypt", EN, "ANY"), ("PKCS7_encrypt", EN, "ANY"),
    ("CMS_encrypt", EN, "ANY"),
    ("RSA_private_decrypt", DE, "RSA"), ("EVP_PKEY_decrypt", DE, "ANY"), ("PKCS7_decrypt", DE, "ANY"),
    ("CMS_decrypt", DE, "ANY"),
    # Setting/parsing EC key material on an EC_KEY (python-bitcoinlib's ctypes wrapper)
    ("EC_KEY_set_private_key", LD, "ECDSA"), ("EC_KEY_set_public_key", LD, "ECDSA"),
    ("EC_KEY_set_public_key_affine_coordinates", LD, "ECDSA"), ("o2i_ECPublicKey", LD, "ECDSA"),
    # libsecp256k1 (bitcoin-core/secp256k1) through ctypes/cffi
    ("secp256k1_ecdsa_sign", SG, "ECDSA"), ("secp256k1_ecdsa_sign_recoverable", SG, "ECDSA"),
    ("secp256k1_ecdsa_verify", VF, "ECDSA"), ("secp256k1_ecdsa_recover", VF, "ECDSA"),
    ("secp256k1_schnorrsig_sign", SG, "ECDSA"), ("secp256k1_schnorrsig_sign32", SG, "ECDSA"),
    ("secp256k1_schnorrsig_verify", VF, "ECDSA"), ("secp256k1_ecdh", KX, "ECDH"),
    ("secp256k1_ec_pubkey_parse", LD, "ECDSA"), ("secp256k1_keypair_create", KG, "ECDSA"),
]:
    NATIVE_CALLS[_sym] = (_op, _alg)

# Registry sources that build a *symmetric* key when a keyword argument has a literal value:
# path -> (keyword, regex). jwcrypto's `JWK(kty="oct", k=...)` is an HMAC/AES key.
SYMMETRIC_KWARG = {}

# External constructors/functions that only do classical crypto when an argument says so:
# path -> (operation, ((regex on the last dotted component of a constant argument, alg), ...), library).
# alg None = that argument value means no classical public-key crypto.
ARG_EVIDENCE_SOURCES = {}

# Functions that pass a command string through unchanged (shlex.split(f"openssl ...")).
# Unresolved callees whose name says they run a command (Salt's `__salt__["cmd.run"](cmd)`,
# a framework's `run_command(argv)`): a crypto argv literal passed to them counts as run.
COMMAND_RUNNER_RE = r"(?i)(^|[._])(cmd\.\w+|run|run_command|run_cmd|exec_command|execute_command|check_output|check_call|popen|spawn|system)$"
STRING_PASSTHROUGH = {"shlex.split", "shlex.join", "shlex.quote", "str", "list", "tuple"}
CLI_TOOLS = {"xmlsec1": r"(^|[\s/\\|'\"])xmlsec1(\.exe)?(\s|$)|--(privkey|pubkey|pubkey-cert)-(pem|der)\b",
             "debsign": r"(^|[\s/\\|'\"])debsign(\s|$)",
             "openssl": r"(^|[\s/\\|'\"])openssl(\.exe)?(\s|$)",
             "gpg": r"(^|[\s/\\|'\"])gpg(2|sm)?(\.exe)?(\s|$)|--detach-sign|--clear-?sign",
             "ssh-keygen": r"(^|[\s/\\|'\"])ssh-keygen(\.exe)?(\s|$)"}
# (tool, regex on the whole command, operation); first match per tool wins.
CLI_RULES = [
    ("openssl", r"\s(genrsa|gendsa|genpkey|dhparam)\b|\secparam\b.*-genkey|\sreq\b.*-newkey", KG),
    ("openssl", r"\s(dgst|pkeyutl|rsautl|smime|cms|ts)\b.*\s-sign\b|\sca\s|\sx509\b.*-(signkey|CAkey)\b|"
                r"\sreq\b.*\s-key\s", SG),
    ("openssl", r"\s(dgst|pkeyutl|rsautl|smime|cms)\b.*\s-verify\b", VF),
    ("openssl", r"\s(rsautl|pkeyutl|smime|cms)\b.*\s-encrypt\b", EN),
    ("openssl", r"\s(rsautl|pkeyutl|smime|cms)\b.*\s-decrypt\b", DE),
    ("openssl", r"\spkeyutl\b.*\s-derive\b", KX),
    ("openssl", r"\s(rsa|ec|pkey|dsa)\s.*-in\b", LD),
    # xmlsec1 (XML-DSig/XML-Enc CLI): the binary path is often a config value (pysaml2's
    # `self.xmlsec`), so its key flags (--privkey-pem, --pubkey-cert-pem) also identify it.
    ("xmlsec1", r"--sign\b", SG),
    ("xmlsec1", r"--verify\b", VF),
    ("xmlsec1", r"--encrypt\b", EN),
    ("xmlsec1", r"--decrypt\b", DE),
    ("debsign", r".", SG),
    ("gpg", r"--(detach-sign|clear-?sign|sign)\b", SG),
    ("gpg", r"--verify\b", VF),
    ("gpg", r"--(gen-key|full-gen-key|full-generate-key|generate-key|quick-gen-key|quick-generate-key)\b", KG),
    ("gpg", r"--encrypt\b", EN),
    ("gpg", r"--decrypt\b", DE),
    ("ssh-keygen", r"-Y\s+sign\b", SG),
    ("ssh-keygen", r"-Y\s+(verify|check-novalidate)\b", VF),
    ("ssh-keygen", r"\s-(l|F|R|L|e|i|p|r|Y|y|k|Q|H|D|K|s|A)\b", None),   # inspect/convert/sign-cert etc.: not a keygen
    ("ssh-keygen", r".", KG),
]
# Algorithm named on the command line; first match wins, otherwise ANY.
CLI_ALGS = [(r"ml-?dsa|ml-?kem|slh-?dsa|mlkem|mldsa", "PQ"), (r"ed25519", "Ed25519"), (r"ed448", "Ed448"),
            (r"x25519", "X25519"), (r"\b(genrsa|rsautl|rsa)\b|rsa:\d|-t\s+rsa", "RSA"),
            (r"ecdsa|ecparam|\bec\b|prime256v1|secp\d|-t\s+ecdsa|ec:", "ECDSA"), (r"\b(gendsa|dsa)\b", "DSA"),
            (r"dhparam|\bdh\b", "DH")]

# --------------------------------------------------------------------------------------
# JWT libraries: jwt.encode/jwt.decode. A literal RS*/ES*/PS*/EdDSA algorithm gives a
# 'config' finding (CONFIG_CALLS below). An algorithm that is only known at runtime
# (a setting, an attribute, a parameter) gives a sign/verify finding with confidence
# 'low', because the configured value may well be HMAC. Literal HS* is never a finding.
# path -> (operation, algorithm keyword, positional index of the algorithm or None)
# --------------------------------------------------------------------------------------
JWT_CALLS = {
    "jwt.encode": (SG, "algorithm", None), "jwt.api_jwt.encode": (SG, "algorithm", None),
    "jwt.api_jws.encode": (SG, "algorithm", None), "jwt.PyJWT.encode": (SG, "algorithm", None),
    "jwt.decode": (VF, "algorithms", None), "jwt.api_jwt.decode": (VF, "algorithms", None),
    "jwt.api_jws.decode": (VF, "algorithms", None), "jwt.decode_complete": (VF, "algorithms", None),
    "jose.jwt.encode": (SG, "algorithm", None), "jose.jwt.decode": (VF, "algorithms", None),
    "jose.jws.sign": (SG, "algorithm", None), "jose.jws.verify": (VF, "algorithms", 2),
}
JWT_METHODS = {("pyjwt.jws", "encode"): (SG, "algorithm", None), ("pyjwt.jws", "decode"): (VF, "algorithms", None)}
JWT_SYMMETRIC_RE = r"^(HS\d+|none|dir|A\d+(GCM)?KW|PBES2.*)$"

# --------------------------------------------------------------------------------------
# Classes / aliases -> tracked types, for annotations, isinstance() and cast()
# --------------------------------------------------------------------------------------
CLASS_TYPES: dict = {}


def _cls(paths, *types):
    if isinstance(paths, str):
        paths = [paths]
    for p in paths:
        CLASS_TYPES[p] = tuple(types)


for _p, _pre in [("rsa", "RSA"), ("ec", "EllipticCurve"), ("dsa", "DSA"), ("dh", "DH")]:
    _cls([f"{_A}.{_p}.{_pre}PrivateKey", f"{_A}.{_p}.{_pre}PrivateKeyWithSerialization"], f"pyca.{_p}.priv")
    _cls([f"{_A}.{_p}.{_pre}PublicKey", f"{_A}.{_p}.{_pre}PublicKeyWithSerialization"], f"pyca.{_p}.pub")
for _p, _pre in [("x25519", "X25519"), ("x448", "X448"), ("ed25519", "Ed25519"), ("ed448", "Ed448")]:
    _cls(f"{_A}.{_p}.{_pre}PrivateKey", f"pyca.{_p}.priv")
    _cls(f"{_A}.{_p}.{_pre}PublicKey", f"pyca.{_p}.pub")
_cls([f"{_A}.types.PrivateKeyTypes", f"{_A}.types.CertificateIssuerPrivateKeyTypes",
      f"{_A}.types.PRIVATE_KEY_TYPES"], "pyca.any.priv")
_cls([f"{_A}.types.PublicKeyTypes", f"{_A}.types.CertificatePublicKeyTypes",
      f"{_A}.types.CertificateIssuerPublicKeyTypes", f"{_A}.types.PUBLIC_KEY_TYPES"], "pyca.any.pub")
# Post-quantum key classes. Tracked so isinstance()/cast()/annotation narrowing can tell the
# scanner a value is NOT classical; these types have no reportable operations, ever.
# "pq.kem" (ML-KEM) also marks its class/function as the PQ half of a hybrid key exchange.
_t("pq.sig", "PQ", PYCA)
_t("pq.kem", "PQ", PYCA)
for _n in ("44", "65", "87"):
    _cls([f"{_A}.mldsa.MLDSA{_n}PrivateKey", f"{_A}.mldsa.MLDSA{_n}PublicKey"], "pq.sig")
    for _fn in ("generate", "from_seed_bytes", "from_private_bytes"):
        _src(f"{_A}.mldsa.MLDSA{_n}PrivateKey.{_fn}", None, "pq.sig")
    _src(f"{_A}.mldsa.MLDSA{_n}PublicKey.from_public_bytes", None, "pq.sig")
for _n in ("512", "768", "1024"):
    _cls([f"{_A}.mlkem.MLKEM{_n}PrivateKey", f"{_A}.mlkem.MLKEM{_n}PublicKey"], "pq.kem")
    for _fn in ("generate", "from_seed_bytes", "from_private_bytes"):
        _src(f"{_A}.mlkem.MLKEM{_n}PrivateKey.{_fn}", None, "pq.kem")
    _src(f"{_A}.mlkem.MLKEM{_n}PublicKey.from_public_bytes", None, "pq.kem")

# Whole packages / modules that only contain post-quantum (or hybrid-PQ) primitives.
# Any call under these prefixes yields a PQ value and is never reported.
# value: "pq.kem" or "pq.sig" (what kind of PQ object calls there produce by default)
PQ_PREFIXES = {
    f"{_A}.mlkem": "pq.kem",
    f"{_A}.mldsa": "pq.sig",
    f"{_A}.slhdsa": "pq.sig",
    "oqs.KeyEncapsulation": "pq.kem",          # liboqs-python
    "oqs.Signature": "pq.sig",
    "oqs.StatefulSignature": "pq.sig",
    "pqcrypto.kem": "pq.kem",                  # pqcrypto (PQClean bindings)
    "pqcrypto.sign": "pq.sig",
    "kyber_py": "pq.kem",
    "dilithium_py": "pq.sig",
    "pqc.kem": "pq.kem",
    "pqc.sign": "pq.sig",
    "quantcrypt.kem": "pq.kem",
    "quantcrypt.dss": "pq.sig",
}
_cls(["oqs.KeyEncapsulation"], "pq.kem")
_cls(["oqs.Signature", "oqs.StatefulSignature"], "pq.sig")
# Words that, in a JOSE/COSE/SSH algorithm name, mean the algorithm is post-quantum or a
# PQ hybrid (e.g. "ML-DSA-65", "mlkem768x25519-sha256", "X25519MLKEM768", "sntrup761x25519").
PQ_NAME_WORDS = ("ml-dsa", "mldsa", "ml-kem", "mlkem", "kyber", "sntrup", "slh-dsa", "slhdsa",
                 "falcon", "dilithium", "frodo", "hqc", "mceliece")
_cls(["cryptography.x509.Certificate", "cryptography.x509.base.Certificate"], "pyca.x509.cert")
_cls(["cryptography.x509.CertificateSigningRequest"], "pyca.x509.csr")
for _ns in ("Crypto", "Cryptodome"):
    _cls(f"{_ns}.PublicKey.RSA.RsaKey", "pcd.rsa.key")
    _cls(f"{_ns}.PublicKey.ECC.EccKey", "pcd.ecc.key")
    _cls(f"{_ns}.PublicKey.DSA.DsaKey", "pcd.dsa.key")
_cls(["rsa.PublicKey", "rsa.key.PublicKey"], "rsapkg.pub")
_cls(["rsa.PrivateKey", "rsa.key.PrivateKey"], "rsapkg.priv")
_cls(["ecdsa.SigningKey", "ecdsa.keys.SigningKey"], "ecdsa.sk")
_cls(["ecdsa.VerifyingKey", "ecdsa.keys.VerifyingKey"], "ecdsa.vk")
_cls("nacl.signing.SigningKey", "nacl.sk")
_cls("nacl.signing.VerifyKey", "nacl.vk")
_cls("nacl.public.PrivateKey", "nacl.priv")
_cls("nacl.public.PublicKey", "nacl.pub")
_cls(["OpenSSL.crypto.PKey"], "ossl.pkey")
_cls(["OpenSSL.crypto.X509"], "ossl.x509")
_cls(["OpenSSL.crypto.X509Req"], "ossl.x509req")
_cls(["OpenSSL.crypto.CRL"], "ossl.crl")
_cls(["OpenSSL.SSL.Context"], "ossl.ctx")
_cls(["OpenSSL.SSL.Connection"], "ossl.conn")
for _mod, _cls_name in [("pkey", "PKey"), ("rsakey", "RSAKey"), ("ecdsakey", "ECDSAKey"),
                        ("ed25519key", "Ed25519Key"), ("dsskey", "DSSKey")]:
    _cls([f"paramiko.{_cls_name}", f"paramiko.{_mod}.{_cls_name}"], "paramiko.pkey")
_cls(["paramiko.SSHClient", "paramiko.client.SSHClient"], "paramiko.client")
_cls(["coincurve.PrivateKey", "coincurve.keys.PrivateKey"], "cc.priv")
_cls(["coincurve.PublicKey", "coincurve.keys.PublicKey", "coincurve.PublicKeyXOnly"], "cc.pub")
_cls(["jwt.PyJWKClient", "jwt.jwks_client.PyJWKClient"], "pyjwt.jwkclient")
_cls(["jwt.PyJWS", "jwt.api_jws.PyJWS"], "pyjwt.jws")
_cls([f"{_m}.KeyManagementServiceClient" for _m in ("google.cloud.kms", "google.cloud.kms_v1")], "gcp.kms")
_cls(["azure.keyvault.keys.KeyClient", "azure.keyvault.keys.aio.KeyClient"], "az.keyclient")
_cls(["azure.keyvault.keys.crypto.CryptographyClient", "azure.keyvault.keys.crypto.aio.CryptographyClient"],
     "az.cryptoclient")
_cls(["pkcs11.Session"], "p11.session")
_cls(["pkcs11.Token"], "p11.token")
_cls(["pkcs11.SignMixin", "pkcs11.VerifyMixin", "pkcs11.PrivateKey", "pkcs11.PublicKey", "pkcs11.Key",
      "pkcs11.EncryptMixin", "pkcs11.DecryptMixin", "pkcs11.DeriveMixin"], "p11.key")
_cls(["hvac.Client", "hvac.v1.Client"], "hvac.client")
_cls(["sigstore.verify.Verifier"], "sigstore.verifier")
_cls(["sigstore.sign.SigningContext"], "sigstore.ctx")
_cls(["sigstore.sign.Signer"], "sigstore.signer")
_cls(["paramiko.Transport", "paramiko.transport.Transport"], "paramiko.transport")

# --------------------------------------------------------------------------------------
# Argument evidence: `<anything>.sign(data, padding.PKCS1v15(), h)` is RSA even if we
# could not type the receiver, because only an RSA key accepts an RSA padding object.
# --------------------------------------------------------------------------------------
EVIDENCE_METHODS = {"sign": SG, "verify": VF, "encrypt": EN, "decrypt": DE, "exchange": KX}

# --------------------------------------------------------------------------------------
# Config strings: algorithm picked by name and handed to a library.
# path -> (keyword argument names, positional index or None)
# --------------------------------------------------------------------------------------
CONFIG_CALLS = {
    "jwt.encode": (("algorithm",), None),
    "jwt.decode": (("algorithms",), None),
    "jwt.api_jwt.encode": (("algorithm",), None),
    "jwt.api_jwt.decode": (("algorithms",), None),
    "jwt.api_jws.encode": (("algorithm",), None),
    "jose.jwt.encode": (("algorithm",), None),
    "jose.jwt.decode": (("algorithms",), None),
    "jose.jws.sign": (("algorithm",), None),
}
# JOSE algorithm names -> classical algorithm (RFC 7518 / RFC 8037)
JOSE_ALGS = {
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA", "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "RSA-OAEP": "RSA", "RSA-OAEP-256": "RSA", "RSA1_5": "RSA",
    "ES256": "ECDSA", "ES384": "ECDSA", "ES512": "ECDSA", "ES256K": "ECDSA",
    "EdDSA": "EdDSA", "Ed25519": "Ed25519", "Ed448": "Ed448",
    "ECDH-ES": "ECDH", "ECDH-ES+A128KW": "ECDH", "ECDH-ES+A192KW": "ECDH", "ECDH-ES+A256KW": "ECDH",
}

# --------------------------------------------------------------------------------------
# Severity
# --------------------------------------------------------------------------------------
BASE_SEVERITY = {
    "RSA": 7, "ECDSA": 7, "ECDH": 7, "DSA": 6, "DH": 6, "X25519": 7, "X448": 7,
    "Ed25519": 6, "Ed448": 6, "EdDSA": 6, "SPAKE2-Ed25519": 6, "BLS": 6, "ANY": 6,
}
OPERATION_SEVERITY_MODIFIER = {
    Category.SIGNING: 0,
    Category.VERIFICATION: -1,
    Category.ENCRYPTION: +2,       # confidentiality -> direct harvest-now-decrypt-later target
    Category.DECRYPTION: +1,
    Category.KEY_EXCHANGE: +2,     # session secrecy -> also a strong HNDL target
    Category.KEY_GENERATION: 0,
    Category.KEY_LOADING: 0,
    Category.CONFIGURATION: 0,
}

# Lifetime heuristic. Matched against whole identifier *words* of the enclosing function
# name (snake_case / camelCase split), so "attempt" no longer matches "temp".
# Still a name-based guess; see docs/LIMITATIONS.md.
LIFETIME_HINTS = {
    "archive": 3, "backup": 3, "storage": 3, "store": 3, "record": 3, "records": 3, "vault": 3,
    "session": -2, "handshake": -2, "ephemeral": -2, "tmp": -2, "temp": -2, "temporary": -2,
}

# Sources whose algorithm is spelled inside a string argument (e.g. a Noise protocol name
# "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s"). path -> [(substring, algorithm)], first match wins.
NAME_ARG_ALGORITHMS = {
    "noise.connection.NoiseConnection.from_name": [("448", "X448"), ("25519", "X25519")],
    "noise.NoiseConnection.from_name": [("448", "X448"), ("25519", "X25519")],
}


# --------------------------------------------------------------------------------------
# Structural fallback for libraries the registry does not model (round 3).
#
# The registry above is precise but closed: a library missing from it used to be a
# silent 0%. The fallback adds 'low' confidence findings for external calls into
# packages that are NOT modeled here, using three generic signals:
#   F1  a package whose name says asymmetric crypto (FALLBACK_PKG_*), calling a
#       key constructor / loader / generator by name (FALLBACK_KEYCTOR_RE ...);
#   F2  an operation by name (sign/verify/encrypt/decrypt/ecdh...) on a key object from
#       F1/F3, or a module-level operation function in such a package;
#   F3  any non-stdlib unknown call given key material: a key keyword argument
#       (private_key=..., FALLBACK_KEY_KWARGS) or a classical key object the scanner is
#       already tracking. The result is treated as a key object; if the callee's name is
#       an operation, that operation is reported.
# Packages listed in FALLBACK_SKIP_PREFIXES are modeled precisely and never fall back.
# --------------------------------------------------------------------------------------
FALLBACK_SKIP_PREFIXES = (
    "cryptography", "Crypto", "Cryptodome", "rsa", "ecdsa", "nacl", "OpenSSL", "paramiko", "coincurve",
    "jwt", "jose", "josepy", "acme", "spake2", "noise", "boto3", "aioboto3", "botocore", "google.cloud.kms",
    "google.cloud.kms_v1", "azure.keyvault", "pkcs11", "hvac", "sigstore", "oqs", "pqcrypto", "kyber_py",
    "dilithium_py", "pqc", "quantcrypt", "subprocess", "typing", "typing_extensions", "builtins",
    "signedjson", "gpg", "pysequoia", "sshsig", "rfc3161ng",
)
# Substrings of a package/module/class component that mean asymmetric crypto.
FALLBACK_PKG_SUBSTR = (
    "ecdsa", "eddsa", "ed25519", "ed448", "x25519", "x448", "curve25519", "secp256", "secp384", "secp521",
    "elliptic", "schnorr", "crypt", "nacl", "sodium", "gnupg", "openpgp", "pgpy", "pkcs", "ecies", "signing",
    "signature", "keypair",
)
# Whole words (after splitting on _ - . and camelCase) that mean asymmetric crypto.
FALLBACK_PKG_WORDS = {
    "rsa", "dsa", "ecc", "ecdh", "bls", "pgp", "gpg", "ssh", "jwk", "jws", "jwt", "jwe", "jose", "cose",
    "x509", "keys", "pki", "dh",
}
# Anything whose path says hashing / symmetric / passwords is never a fallback finding.
FALLBACK_SYMMETRIC_RE = (r"(^|[._])(hmac|hashlib|bcrypt|scrypt|argon2|passlib|pbkdf2?|fernet|aes\w*|chacha\w*|"
                         r"salsa\w*|secretbox|cipher\w*|blake\w*|sha\d*|md5|crc\w*|totp|hotp|pyotp|otp|"
                         r"password\w*|pwhash|secrets|itsdangerous|cryptocode|simplecrypt|ige|cryptg)([._]|$)")
# Last path component that constructs / loads / generates a key.
FALLBACK_KEYCTOR_RE = (r"^(?:(?:Private|Public|Signing|Verify|Verifying|Secret|EC|Ec|ECC|Ecc|RSA|Rsa|DSA|Dsa|"
                       r"Ed25519|X25519|OKP|SSH|Ssh|PGP|Pgp)_?Key(?:Pair)?|Key|KeyPair|JWK|JsonWebKey)$")
FALLBACK_KEYFN_RE = (r"(?i)^(?:(?:generate|gen|new|create|make)_?(?:private_?|signing_?|secret_?|ec_?|rsa_?)?"
                     r"(?:key|keys|keypair|key_pair)|keygen|newkeys|(?:load|import|read|parse|deserialize|decode)_?"
                     r"(?:pem_|der_|ssh_|openssh_)?(?:private_|public_|signing_|verifying_|verify_)?"
                     r"(?:key|keys|keypair|key_pair)(?:_from_\w+)?)$")
# Class-method constructors on a key class (PrivateKey.from_hex, Key.load, ...).
FALLBACK_KEYCLASS_METHOD_RE = r"^(?:from_\w+|from[A-Z]\w*|load\w*|import\w*|parse\w*|deserialize\w*|generate\w*)$"
FALLBACK_GENERATE_RE = r"(?i)(generate|^gen_|^gen[A-Z]|^new_|keygen|newkeys|create|make)"
# Keyword arguments that carry key material (or a path to it) into a call.
FALLBACK_KEY_KWARGS = r"^(?:private_?key\w*|priv_?key\w*|public_?key\w*|pub_?key\w*|signing_?key\w*|" \
                      r"verify(?:ing)?_?key\w*|key_?file|keyfile|key_?pem|pem_?key)$"
# Operation names (split into words). 'validate' only counts when a key is passed in.
FALLBACK_OP_WORDS = {
    "sign": SG, "signs": SG, "verify": VF, "verifies": VF, "recover": VF, "encrypt": EN, "seal": EN,
    "decrypt": DE, "unseal": DE, "ecdh": KX, "exchange": KX, "agree": KX, "agreement": KX,
}
FALLBACK_KEYED_OP_WORDS = {"validate": VF, "check": VF}
# Algorithm hints from the package path (first match wins), else ANY.
FALLBACK_ALG_HINTS = (
    (r"ed25519|eddsa|ed448", "EdDSA"), (r"x25519|curve25519", "X25519"), (r"bls", "BLS"),
    (r"secp256k1|secp\d|ecdsa|elliptic|\becc?\b|schnorr|eth", "ECDSA"), (r"ecdh|ecies", "ECDH"),
    (r"(^|[._])rsa", "RSA"), (r"(^|[._])dsa", "DSA"),
)
for _a in ("ANY", "ECDSA", "ECDH", "EdDSA", "X25519", "RSA", "DSA", "BLS"):
    _t(f"fb.key.{_a}", _a, "unknown library (fallback)")

import os as _os
if not _os.environ.get("PQC_NO_CURATED"):
    from pqc_sentinel import crypto_registry_extra  # noqa: E402,F401  (adds rows to the tables above)
