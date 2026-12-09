"""Round 11 (2026-12-08): detector gaps found by the v11-fresh set.

signedjson (Matrix), GPGME / pysequoia / sshsig / gpgsm, rfc3161ng, textbook RSA in `rsa.core`,
EC_KEY setters and libsecp256k1 through ctypes, `super()` in a subclass of a pyca key class,
key classes kept in a namedtuple table, imports in `try:` with an `except ImportError:`
fallback, PQ-only classes (jwcrypto's `_RawMLDSA`), and symmetric `JWK(kty="oct")`.
"""

import textwrap
from pathlib import Path

from pqc_sentinel.crypto_scanner import scan_project


def scan(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    res = scan_project([str(tmp_path)])
    return {(Path(f.file).name, f.line, f.operation, f.algorithm.value) for f in res.findings}


def lines(found, name):
    return {line for n, line, _, _ in found if n == name}


def test_signedjson(tmp_path):
    found = scan(tmp_path, {"m.py": """
        from signedjson.key import decode_verify_key_bytes, generate_signing_key, encode_verify_key_base64
        from signedjson.sign import sign_json, verify_signed_json

        def make():
            key = generate_signing_key("a")
            return sign_json({}, "srv", key)

        def check(obj, raw):
            vk = decode_verify_key_bytes("ed25519:a", raw)
            print(encode_verify_key_base64(vk))
            verify_signed_json(obj, "srv", vk)
    """})
    assert ("m.py", 6, "keygen", "Ed25519") in found
    assert ("m.py", 7, "sign", "Ed25519") in found
    assert ("m.py", 10, "load", "Ed25519") in found
    assert ("m.py", 12, "verify", "Ed25519") in found
    assert 11 not in lines(found, "m.py")       # encoding a public key is not a use


def test_openpgp_and_ssh_signature_libraries(tmp_path):
    found = scan(tmp_path, {"m.py": """
        import subprocess

        def gpgme(data, key_blob):
            import gpg
            with gpg.Context(armor=True) as c:
                c.key_import(key_blob)
                sig, _ = c.sign(data, mode=gpg.constants.sig.mode.DETACH)
                c.verify(data, signature=sig)

        def sequoia(signer, data, certs):
            import pysequoia
            sig = pysequoia.sign(signer, data)
            return pysequoia.verify(bytes=data, store=lambda k: certs, signature=sig)

        def ssh(f, data, sig):
            import sshsig.allowed_signers
            import sshsig.sshsig
            signers = list(sshsig.allowed_signers.load_allowed_signers_file(f))
            sshsig.sshsig.verify(msg_in=data, armored_signature=sig, allowed_signers=signers, namespace="git")

        def gpgsm(sig_path, data_path, gpgsm_command="gpgsm"):
            return subprocess.run([gpgsm_command, "--verify", sig_path, data_path])
    """})
    assert {7, 8, 9, 13, 14, 19, 20, 23} <= lines(found, "m.py")
    assert 6 not in lines(found, "m.py")         # the context itself is not a key use


def test_textbook_rsa_rfc3161_and_ctypes(tmp_path):
    found = scan(tmp_path, {"m.py": """
        import ctypes
        import rsa
        import rfc3161ng

        _ssl = ctypes.cdll.LoadLibrary("libcrypto.so")
        _secp = ctypes.cdll.LoadLibrary("libsecp256k1.so")

        def handshake(payload, key):
            return rsa.core.encrypt_int(payload, key.e, key.n)

        def stamp(url, cert, tsr, data):
            return rfc3161ng.RemoteTimestamper(url, certificate=cert).check(tsr, data=data)

        def load(k, priv, pub, ctx, sig, h, raw):
            _ssl.EC_KEY_set_private_key(k, priv)
            _ssl.o2i_ECPublicKey(k, pub, 33)
            _secp.secp256k1_ecdsa_sign(ctx, sig, h, raw, None, None)
            _ssl.EC_KEY_get0_group(k)
    """})
    assert ("m.py", 10, "encrypt", "RSA") in found
    assert ("m.py", 13, "verify", "ANY") in found
    assert {16, 17, 18} <= lines(found, "m.py")
    assert 19 not in lines(found, "m.py")


def test_super_in_subclass_of_pyca_key(tmp_path):
    found = scan(tmp_path, {"keys.py": """
        from cryptography.hazmat.primitives.asymmetric import ed25519

        class PrivateKey(ed25519.Ed25519PrivateKey):
            @classmethod
            def from_bytes(cls, raw):
                return super().from_private_bytes(raw)

        def sign(raw, data):
            key = PrivateKey.from_bytes(raw)
            return key.sign(data)
    """})
    assert ("keys.py", 7, "load", "Ed25519") in found
    assert ("keys.py", 11, "sign", "Ed25519") in found


def test_namedtuple_table_and_try_import_fallback(tmp_path):
    found = scan(tmp_path, {"jwk.py": """
        from collections import namedtuple

        class Unimplemented:
            @classmethod
            def generate(cls):
                raise NotImplementedError

        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError:
            Ed25519PrivateKey = Unimplemented

        _CURVE = namedtuple("Ed25519", "pubkey privkey")
        TABLE = {"Ed25519": _CURVE(None, Ed25519PrivateKey)}

        def generate(crv):
            return TABLE[crv].privkey.generate()
    """})
    assert ("jwk.py", 18, "keygen", "Ed25519") in found


def test_pq_only_class_and_symmetric_jwk(tmp_path):
    found = scan(tmp_path, {"m.py": """
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
        from jwcrypto import jwk

        def get_key(kind, raw):
            if kind == "pq":
                return mldsa.MLDSA44PrivateKey.from_seed_bytes(raw)
            return ed25519.Ed25519PrivateKey.from_private_bytes(raw)

        class _RawMLDSA:
            def sign(self, raw, data):
                return get_key("pq", raw).sign(data)

        class _Ed25519:
            def sign(self, raw, data):
                return get_key("ed", raw).sign(data)

        def hmac_key(secret):
            return jwk.JWK(kty="oct", k=secret)

        def any_key(params):
            return jwk.JWK(**params)
    """})
    got = lines(found, "m.py")
    assert 12 not in got          # sign inside an ML-DSA-only class
    assert 16 in got
    assert 19 not in got          # kty="oct" is an HMAC key
    assert 22 in got
