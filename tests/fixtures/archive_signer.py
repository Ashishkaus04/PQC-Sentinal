"""Signs long-term archive records with RSA-PSS, and negotiates a short-lived
session key with ECDH. Deliberately mixed lifetimes (severity differs)."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def sign_archive_record(record_bytes: bytes) -> bytes:
    # Long-lived signing key for records that must stay verifiable for decades.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signature = private_key.sign(
        record_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return signature


def negotiate_session_key(peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
    # Short-lived key exchange for a single handshake.
    ephemeral_key = ec.generate_private_key(ec.SECP384R1())
    shared_secret = ephemeral_key.exchange(ec.ECDH(), peer_public_key)
    return shared_secret
