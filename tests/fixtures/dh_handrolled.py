"""Hand-rolled finite-field Diffie-Hellman with builtin pow() (RFC 3526 group 14
generator; modulus passed in)."""

import secrets


class ClassicDH:
    G = 2

    def __init__(self, prime: int):
        self.P = prime
        self.x = secrets.randbelow(prime - 2) + 1

    def public_value(self) -> int:
        return pow(self.G, self.x, self.P)

    def shared_secret(self, peer_value: int) -> int:
        return pow(peer_value, self.x, self.P)


def modular_inverse(a: int, m: int) -> int:
    # not key exchange: literal exponent
    return pow(a, -1, m)
