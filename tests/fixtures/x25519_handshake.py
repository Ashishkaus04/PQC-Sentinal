"""X25519 key agreement (pyca) and Ed25519 signatures (PyNaCl)."""

import nacl.signing
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


class Handshake:
    def __init__(self):
        self.key = None

    def start(self) -> bytes:
        self.key = X25519PrivateKey.generate()
        return self.key.public_key().public_bytes_raw()

    def finish(self, peer_bytes: bytes) -> bytes:
        peer = X25519PublicKey.from_public_bytes(peer_bytes)
        return self.key.exchange(peer)


def sign_manifest(seed: bytes, manifest: bytes) -> bytes:
    signing_key = nacl.signing.SigningKey(seed)
    return signing_key.sign(manifest).signature


def verify_manifest(verify_key_bytes: bytes, manifest: bytes, signature: bytes) -> bytes:
    verify_key = nacl.signing.VerifyKey(verify_key_bytes)
    return verify_key.verify(manifest, signature)
