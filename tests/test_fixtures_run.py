"""The fixtures are meant to be real code, not scanner bait. This runs them with
the real libraries (skipped when a library is not installed)."""

import importlib.util
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    spec = importlib.util.spec_from_file_location(f"fx_{name}", FIXTURES / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_archive_signer_runs():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import ec
    m = load("archive_signer")
    assert len(m.sign_archive_record(b"record")) == 256
    peer = ec.generate_private_key(ec.SECP384R1()).public_key()
    assert len(m.negotiate_session_key(peer)) == 48


def test_legacy_wallet_runs():
    pytest.importorskip("Crypto")
    pytest.importorskip("ecdsa")
    m = load("legacy_wallet")
    pem, blob = m.backup_wallet_seed(b"seed words")
    assert m.restore_wallet_seed(pem, blob) == b"seed words"
    assert m.sign_transaction(b"tx")


def test_rsa_pkg_backup_runs():
    pytest.importorskip("rsa")
    m = load("rsa_pkg_backup")
    priv, ct = m.encrypt_backup_key(b"k" * 16)
    assert m.decrypt_backup_key(priv, ct) == b"k" * 16


def test_token_service_runs():
    pytest.importorskip("jwt")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    m = load("token_service")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    signer = m.TokenSigner.from_pem(pem, key_id="k1")
    sig = signer.sign(b"msg")
    assert m.TokenVerifier(key.public_key()).verify(b"msg", sig)
    assert signer.issue({"sub": "a"}, pem).count(".") == 2


def test_x25519_handshake_runs():
    pytest.importorskip("nacl")
    m = load("x25519_handshake")
    a, b = m.Handshake(), m.Handshake()
    pa, pb = a.start(), b.start()
    assert a.finish(pb) == b.finish(pa)
    import nacl.signing
    seed = b"s" * 32
    sig = m.sign_manifest(seed, b"manifest")
    vk = bytes(nacl.signing.SigningKey(seed).verify_key)
    assert m.verify_manifest(vk, b"manifest", sig) == b"manifest"


def test_ssh_deploy_keygen_runs(tmp_path):
    pytest.importorskip("paramiko")
    m = load("ssh_deploy")
    m.make_host_key(str(tmp_path / "host_rsa"))
    assert (tmp_path / "host_rsa").read_text().startswith("-----BEGIN")


def test_dh_handrolled_runs():
    m = load("dh_handrolled")
    p = 2 ** 127 - 1
    a, b = m.ClassicDH(p), m.ClassicDH(p)
    assert a.shared_secret(b.public_value()) == b.shared_secret(a.public_value())
    assert m.modular_inverse(3, 7) == 5


def test_keystore_package_runs():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    sys.path.insert(0, str(FIXTURES))
    try:
        from keystore.service import ReceiptSigner
    finally:
        sys.path.pop(0)
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    assert ReceiptSigner(pem).sign_receipt(b"receipt")


def test_not_vulnerable_runs():
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    m = load("not_vulnerable")
    assert m.pq_sign(b"x")
    assert m.seal(b"x")


def test_pq_verifier_runs():
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    m = load("pq_verifier")
    priv = ec.generate_private_key(ec.SECP256R1())
    pem = priv.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    m.Key(pem, "ecdsa").verify(priv.sign(b"d", m.ECDSA(m.SHA256())), b"d")
    pq = mldsa.MLDSA44PrivateKey.generate()
    pq_pem = pq.public_key().public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    m.Key(pq_pem, "ml-dsa-44").verify(pq.sign(b"d"), b"d")
    m.pq_only(pq_pem, pq.sign(b"d"), b"d")
    assert m.pq_keygen()


def test_hybrid_kex_runs():
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mlkem")
    m = load("hybrid_kex")
    a, b = m.HybridKex(), m.HybridKex()
    secret, reply = b.respond(a.public_bytes())
    assert a.finish(reply) == secret


def test_coincurve_wallet_runs():
    pytest.importorskip("coincurve")
    m = load("coincurve_wallet")
    hexed, pub = m.new_wallet()
    key = m.restore(hexed)
    sig = m.sign_tx(key.secret, b"tx")
    assert m.check(sig, b"tx", key.public_key.format())


def test_jwt_runtime_runs():
    pytest.importorskip("jwt")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    m = load("jwt_runtime")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    backend = m.TokenBackend("RS256", pem, pub)
    assert backend.decode(backend.encode({"sub": "a"}))["sub"] == "a"
    assert m.peek(m.hmac_session({"sub": "b"}, "s" * 32))["sub"] == "b"
