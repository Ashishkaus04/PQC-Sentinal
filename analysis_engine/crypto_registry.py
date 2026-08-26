"""
Registry of classical (quantum-vulnerable) cryptographic APIs across the
Python libraries most commonly used in real open-source code.

This is intentionally a plain data table, not logic, so it's easy to extend
as we cover more libraries/languages in later phases (Layer 4).

Each entry maps a fully-qualified call path -> metadata used by the scanner
and the risk scorer.
"""

from dataclasses import dataclass
from enum import Enum


class Algorithm(Enum):
    RSA = "RSA"
    ECDSA = "ECDSA"
    ECDH = "ECDH"
    DSA = "DSA"
    DH = "DH"  # classical (non-EC) Diffie-Hellman


class Category(Enum):
    KEY_GENERATION = "key_generation"
    SIGNING = "signing"
    VERIFICATION = "verification"
    ENCRYPTION = "encryption"
    DECRYPTION = "decryption"
    KEY_EXCHANGE = "key_exchange"


@dataclass(frozen=True)
class CryptoAPI:
    qualified_name: str      # dotted path as it appears after import resolution
    algorithm: Algorithm
    category: Category
    base_severity: int       # 1-10, before harvest-now-decrypt-later context adjustment


# --- `cryptography` (pyca/cryptography) -------------------------------------------------
CRYPTOGRAPHY_LIB = [
    CryptoAPI("cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
              Algorithm.RSA, Category.KEY_GENERATION, 7),
    CryptoAPI("cryptography.hazmat.primitives.asymmetric.ec.generate_private_key",
              Algorithm.ECDSA, Category.KEY_GENERATION, 7),
    CryptoAPI("cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key",
              Algorithm.DSA, Category.KEY_GENERATION, 6),
    CryptoAPI("cryptography.hazmat.primitives.asymmetric.dh.generate_parameters",
              Algorithm.DH, Category.KEY_GENERATION, 6),
]

# --- PyCryptodome / PyCrypto --------------------------------------------------------------
PYCRYPTODOME_LIB = [
    CryptoAPI("Crypto.PublicKey.RSA.generate", Algorithm.RSA, Category.KEY_GENERATION, 7),
    CryptoAPI("Crypto.PublicKey.ECC.generate", Algorithm.ECDSA, Category.KEY_GENERATION, 7),
    CryptoAPI("Crypto.PublicKey.DSA.generate", Algorithm.DSA, Category.KEY_GENERATION, 6),
]

# --- `rsa` (pure-Python rsa package) -------------------------------------------------------
RSA_PKG = [
    CryptoAPI("rsa.newkeys", Algorithm.RSA, Category.KEY_GENERATION, 7),
]

# --- `ecdsa` (pure-Python ecdsa package) ---------------------------------------------------
ECDSA_PKG = [
    CryptoAPI("ecdsa.SigningKey.generate", Algorithm.ECDSA, Category.KEY_GENERATION, 7),
]

ALL_KEYGEN_APIS = CRYPTOGRAPHY_LIB + PYCRYPTODOME_LIB + RSA_PKG + ECDSA_PKG

# Method names that, when called on an object produced by one of the above,
# indicate the *operation* being performed with the vulnerable key material.
OPERATION_METHODS = {
    "sign": Category.SIGNING,
    "verify": Category.VERIFICATION,
    "encrypt": Category.ENCRYPTION,
    "decrypt": Category.DECRYPTION,
    "exchange": Category.KEY_EXCHANGE,
    "public_key": Category.KEY_GENERATION,  # derivation, not new risk, but worth recording
}

OPERATION_SEVERITY_MODIFIER = {
    Category.SIGNING: 0,
    Category.VERIFICATION: -1,
    Category.ENCRYPTION: +2,       # confidentiality -> direct harvest-now-decrypt-later target
    Category.DECRYPTION: +1,
    Category.KEY_EXCHANGE: +2,     # session secrecy -> also a strong HNDL target
    Category.KEY_GENERATION: 0,
}

# Crude, filename-based heuristic for data lifetime context, refined properly
# in Phase 2 with real data-flow lifetime tracing (see proposal Section 4.1 /
# semester plan Phase 2). Longer-lived data = higher harvest-now-decrypt-later
# priority even if the *code* looks identical.
LIFETIME_HINTS = {
    "archive": 3, "backup": 3, "storage": 3, "record": 3, "vault": 3,
    "session": -2, "handshake": -2, "ephemeral": -2, "tmp": -2, "temp": -2,
}
