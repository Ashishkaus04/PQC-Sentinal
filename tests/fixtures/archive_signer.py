"""Sample vulnerable module: signs long-term archive records with RSA,
and negotiates a session key with ECDH — deliberately mixed severity."""

from cryptography.hazmat.primitives.asymmetric import rsa, ec


def sign_archive_record(record_bytes: bytes):
    # Long-lived signing key for records that must remain verifiable for decades.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signature = private_key.sign(record_bytes)
    return signature


def negotiate_session_key(peer_public_key):
    # Short-lived key exchange for a single handshake.
    ephemeral_key = ec.generate_private_key(ec.SECP384R1())
    shared_secret = ephemeral_key.exchange(peer_public_key)
    return shared_secret
