"""Wallet-style code on PyCryptodome and the `ecdsa` package: long-lived keys,
RSA-OAEP encrypted seed backup, ECDSA transaction signatures."""

import ecdsa
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA as RSAKey


def backup_wallet_seed(seed: bytes) -> tuple[bytes, bytes]:
    key = RSAKey.generate(2048)
    cipher = PKCS1_OAEP.new(key.publickey())
    encrypted_backup = cipher.encrypt(seed)
    return key.export_key(), encrypted_backup


def restore_wallet_seed(pem: bytes, encrypted_backup: bytes) -> bytes:
    key = RSAKey.import_key(pem)
    return PKCS1_OAEP.new(key).decrypt(encrypted_backup)


def sign_transaction(tx_bytes: bytes) -> bytes:
    signing_key = ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1)
    signature = signing_key.sign(tx_bytes)
    return signature
