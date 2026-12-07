"""Nothing here is quantum-vulnerable public-key crypto: post-quantum keys,
symmetric crypto, hashing, and a call to the project's own wrapper.
The scanner must report nothing for this file."""

import hashlib
import hmac
import os

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def pq_sign(message: bytes) -> bytes:
    key = MLDSA65PrivateKey.generate()
    return key.sign(message)


def pq_encapsulate():
    key = MLKEM768PrivateKey.generate()
    return key.public_key().encapsulate()


def seal(data: bytes) -> bytes:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return AESGCM(key).encrypt(nonce, data, None)


def tag(secret: bytes, data: bytes) -> bytes:
    return hmac.new(secret, data, hashlib.sha256).digest()


def attempt_upload(record):
    # "attempt" used to trip the old "temp" substring check
    return tag(b"k", record)
