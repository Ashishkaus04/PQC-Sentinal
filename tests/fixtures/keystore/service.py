"""Uses a key loaded in loader.py: the sign() call is only recognisable by
following the value across the module boundary (or from the ECDSA argument)."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .loader import load_signing_key


class ReceiptSigner:
    def __init__(self, pem: bytes):
        self.key = load_signing_key(pem)

    def sign_receipt(self, receipt: bytes) -> bytes:
        return self.key.sign(receipt, ec.ECDSA(hashes.SHA256()))

    def public_pem(self):
        # derivation and serialization: not findings
        return self.key.public_key()
