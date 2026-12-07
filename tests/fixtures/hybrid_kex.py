"""Hybrid ML-KEM-768 + X25519 key agreement (the shape of SSH's mlkem768x25519-sha256).
The X25519 half is real classical crypto, but the combined secret is already
post-quantum: a tool should report it as hybrid, not as something to fix."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


class HybridKex:
    def __init__(self):
        self.kem_key = mlkem.MLKEM768PrivateKey.generate()
        self.x_key = X25519PrivateKey.generate()

    def public_bytes(self) -> bytes:
        return self.kem_key.public_key().public_bytes_raw() + self.x_key.public_key().public_bytes_raw()

    def respond(self, init: bytes):
        kem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(init[:-32])
        k_pq, ct = kem_pub.encapsulate()
        peer = X25519PublicKey.from_public_bytes(init[-32:])
        k_cl = self.x_key.exchange(peer)
        return hashlib.sha256(k_pq + k_cl).digest(), ct + self.x_key.public_key().public_bytes_raw()

    def finish(self, reply: bytes) -> bytes:
        k_pq = self.kem_key.decapsulate(reply[:-32])
        k_cl = self.x_key.exchange(X25519PublicKey.from_public_bytes(reply[-32:]))
        return hashlib.sha256(k_pq + k_cl).digest()


def classical_only(peer_bytes: bytes) -> bytes:
    """Same module, but no ML-KEM here: still a plain X25519 exchange."""
    return X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(peer_bytes))
