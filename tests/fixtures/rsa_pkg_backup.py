"""The pure-Python `rsa` package: tuple-unpacked keys from rsa.newkeys()."""

import rsa


def encrypt_backup_key(data_key: bytes):
    (pub, priv) = rsa.newkeys(1024)
    ciphertext = rsa.encrypt(data_key, pub)
    return priv, ciphertext


def decrypt_backup_key(priv: rsa.PrivateKey, ciphertext: bytes) -> bytes:
    return rsa.decrypt(ciphertext, priv)
