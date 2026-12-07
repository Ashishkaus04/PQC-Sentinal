"""Verifier that dispatches on key type, like securesystemslib's SSlibKey.verify_signature.
The ML-DSA classes come from a guarded import, and every branch reuses the name `key`.
Only the RSA and ECDSA branches are classical."""
from typing import cast

from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import load_pem_public_key

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey, MLDSA65PublicKey
except ImportError:
    MLDSA44PublicKey = None  # type: ignore[assignment, misc]
    MLDSA65PublicKey = None  # type: ignore[assignment, misc]


class Key:
    def __init__(self, pem: bytes, scheme: str):
        self.pem = pem
        self.scheme = scheme

    def _crypto_key(self):
        return load_pem_public_key(self.pem)

    def verify(self, sig: bytes, data: bytes) -> None:
        if self.scheme == "rsa":
            key = cast(RSAPublicKey, self._crypto_key())
            key.verify(sig, data, PKCS1v15(), SHA256())
        elif self.scheme == "ecdsa":
            key = cast(EllipticCurvePublicKey, self._crypto_key())
            key.verify(sig, data, ECDSA(SHA256()))
        elif self.scheme == "ml-dsa-44":
            key = cast(MLDSA44PublicKey, self._crypto_key())
            key.verify(sig, data)
        elif self.scheme == "ml-dsa-65":
            key = cast(MLDSA65PublicKey, self._crypto_key())
            key.verify(sig, data)
        else:
            raise ValueError(self.scheme)


def pq_only(pem: bytes, sig: bytes, data: bytes) -> None:
    """A loader whose key is only ever used as ML-DSA: not a classical usage."""
    pub = load_pem_public_key(pem)
    if isinstance(pub, MLDSA44PublicKey):
        pub.verify(sig, data)


def pq_keygen() -> bytes:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    sk = MLDSA44PrivateKey.generate()
    kem = MLKEM768PrivateKey.generate()
    shared, ct = kem.public_key().encapsulate()
    return sk.sign(b"msg") + kem.decapsulate(ct) + shared

