"""Round 6 classifier changes: curve library != chain, test/dummy helpers, protocol borrowed
from importers, families that run over another (webrtc over tls, cms over x509)."""

import textwrap
from pathlib import Path

from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings


def classify(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    res = scan_project([str(tmp_path)])
    return [(Path(f.file).relative_to(tmp_path).as_posix(), f, c)
            for f, c in classify_findings(res.findings, res.files)]


def test_curve_library_alone_is_not_a_chain(tmp_path):
    got = classify(tmp_path, {"ecies_own.py": """
        from coincurve import PrivateKey, PublicKey

        def shared_point(sk: bytes, pk: bytes) -> bytes:
            return PublicKey(pk).multiply(sk).format()

        def make_key():
            return PrivateKey()
    """, "chain.py": """
        from coincurve import PrivateKey

        def sign_tx(secret: bytes, tx: bytes) -> bytes:
            '''Sign a Bitcoin transaction hash (BIP-143 sighash).'''
            return PrivateKey(secret).sign(tx)
    """})
    own = [c for n, f, c in got if n == "ecies_own.py"]
    chain = [c for n, f, c in got if n == "chain.py"]
    assert own and all(c.rule != "blockchain" and c.best_guess == "change_code" for c in own)
    assert chain and all(c.rule == "blockchain" for c in chain)


def test_dummy_helper_is_change_code_even_inside_a_protocol(tmp_path):
    got = classify(tmp_path, {"tsa/dummy_server.py": """
        '''Timestamp responses per RFC 3161 (Cryptographic Message Syntax).'''
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        class DummyTimeStamper:
            '''Answers timestamp requests. For testing purposes only.'''
            def __init__(self):
                self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

            def stamp(self, data: bytes) -> bytes:
                return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    """})
    assert got and {c.rule for _, _, c in got} == {"test-helper"}


def test_loader_borrows_protocol_from_importers(tmp_path):
    got = classify(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/keys.py": """
            from cryptography.hazmat.primitives.serialization import load_pem_private_key

            def load_key(pem: bytes):
                return load_pem_private_key(pem, password=None)
        """,
        "pkg/dnssec_signer.py": """
            '''DNSSEC zone signing (RFC 4034 RRSIG records).'''
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from .keys import load_key

            def sign_rrset(pem: bytes, data: bytes) -> bytes:
                return load_key(pem).sign(data, ec.ECDSA(hashes.SHA256()))
        """})
    loader = [c for n, f, c in got if n == "pkg/keys.py"]
    assert loader and loader[0].protocol == "dnssec"
    assert loader[0].migration_class == "blocked_protocol"
    assert any("imported by" in e for e in loader[0].protocol_evidence)


def test_loader_with_disagreeing_importers_gets_no_family(tmp_path):
    got = classify(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/keys.py": """
            from cryptography.hazmat.primitives.serialization import load_pem_private_key

            def load_key(pem: bytes):
                return load_pem_private_key(pem, password=None)
        """,
        "pkg/dns_side.py": "'''DNSSEC RRSIG signing (RFC 4034).'''\nfrom .keys import load_key\n",
        "pkg/cose_side.py": "'''COSE_Sign1 messages (RFC 9052).'''\nfrom .keys import load_key\n",
    })
    loader = [c for n, f, c in got if n == "pkg/keys.py"]
    assert loader and loader[0].protocol == ""


def test_webrtc_absorbs_dtls_evidence(tmp_path):
    got = classify(tmp_path, {"rtc_transport.py": """
        '''DTLS transport for WebRTC (RFC 8827, RFC 9147 DTLS 1.3). The certificate
        fingerprint is signalled in SDP (a=fingerprint).'''
        from cryptography.hazmat.primitives.asymmetric import ec

        def generate_certificate_key():
            return ec.generate_private_key(ec.SECP256R1())
    """})
    assert got and all(c.protocol == "webrtc" and c.migration_class == "blocked_protocol" for _, _, c in got)


def test_lowercase_pkcs7_and_rfc5753_are_cms(tmp_path):
    got = classify(tmp_path, {"envelope.py": """
        '''Public-key encryption of the file key in a pkcs7 envelope (ECDH per RFC 5753).'''
        from cryptography.hazmat.primitives.asymmetric import ec

        def wrap(peer_pub, key):
            eph = ec.generate_private_key(ec.SECP256R1())
            return eph.exchange(ec.ECDH(), peer_pub)
    """})
    assert got and all(c.protocol == "cms" for _, _, c in got)


def test_jose_cose_key_wrap_is_blocked_but_signing_is_change_code(tmp_path):
    # round 7: ECDH-ES / RSA-OAEP key wrap in JOSE/COSE has no registered PQ KEM; signatures do (RFC 9964)
    got = classify(tmp_path, {"jose_algs.py": """
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        ALGS = {"ES256": -7, "ECDH-ES": -25}

        def key_wrap(pub, data):
            return pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                  algorithm=hashes.SHA256(), label=None))

        def ecdh_es(priv, peer):
            return priv.exchange(ec.ECDH(), peer)

        def sign_es256(priv, data):
            return priv.sign(data, ec.ECDSA(hashes.SHA256()))
    """})
    by_op = {f.operation: c for _, f, c in got}
    assert by_op["encrypt"].rule == "jose-own-kex" and by_op["encrypt"].migration_class == "blocked_protocol"
    assert by_op["key_exchange"].rule == "jose-own-kex"
    assert by_op["sign"].rule == "jose-own" and by_op["sign"].migration_class == "change_code"
