"""Bitcoin-style wallet on coincurve (libsecp256k1), like ofek/bit."""
from coincurve import PrivateKey, PublicKey, verify_signature


def new_wallet():
    key = PrivateKey()                       # no secret: generates a key
    return key.to_hex(), key.public_key.format()


def restore(hexed: str) -> PrivateKey:
    return PrivateKey.from_hex(hexed)


def sign_tx(secret: bytes, tx: bytes) -> bytes:
    key = PrivateKey(secret)                 # secret given: loads a key
    return key.sign(tx)


def check(sig: bytes, tx: bytes, pub: bytes) -> bool:
    return PublicKey(pub).verify(sig, tx) and verify_signature(sig, tx, pub)
