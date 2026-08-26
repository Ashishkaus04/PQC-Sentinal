"""Sample vulnerable module using PyCryptodome for wallet-style encryption —
this is the kind of ECDSA/RSA usage the harvest-now-decrypt-later threat
model cares about most, since wallet keys are long-lived and high-value."""

from Crypto.PublicKey import RSA as RSAKey
import ecdsa


def create_wallet_keypair():
    key = RSAKey.generate(2048)
    encrypted_backup = key.encrypt(b"seed-phrase-placeholder", 32)
    return encrypted_backup


def sign_transaction(tx_bytes: bytes):
    signing_key = ecdsa.SigningKey.generate()
    signature = signing_key.sign(tx_bytes)
    return signature
