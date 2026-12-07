"""Loads the service's signing key. Used from another module (service.py)."""

from cryptography.hazmat.primitives.serialization import load_pem_private_key


def load_signing_key(pem: bytes):
    key = load_pem_private_key(pem, password=None)
    return key
