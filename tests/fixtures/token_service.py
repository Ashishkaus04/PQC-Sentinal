"""A JWT-issuing service. Keys arrive as PEM, live on `self`, and are used in
other methods: the scanner has to follow them through the class."""

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


class TokenSigner:
    def __init__(self, private_key, key_id=None):
        self._key = private_key
        self._key_id = key_id

    @classmethod
    def from_pem(cls, pem: bytes, key_id=None):
        private_key = serialization.load_pem_private_key(pem, password=None)
        return cls(private_key, key_id=key_id)

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message, padding.PKCS1v15(), hashes.SHA256())

    def issue(self, claims: dict, pem: bytes) -> str:
        return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": self._key_id})


class TokenVerifier:
    def __init__(self, public_key):
        self._pubkey = public_key

    @classmethod
    def from_certificate(cls, cert_pem: bytes):
        cert = x509.load_pem_x509_certificate(cert_pem)
        return cls(cert.public_key())

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self._pubkey.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            return True
        except Exception:
            return False
