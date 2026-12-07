"""Round 3: chained certificate builder calls and eth_keys."""
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from eth_keys import keys, KeyAPI


def issue(subject, issuer, key):
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private_key=key, algorithm=hashes.SHA256())       # 15 sign
    )


def eth_sign(raw: bytes, digest: bytes):
    pk = keys.PrivateKey(raw)                                    # 20 load
    sig = pk.sign_msg_hash(digest)                               # 21 sign
    return sig.recover_public_key_from_msg_hash(digest)          # 22 verify (recovery)


class Account:
    def __init__(self, backend=None):
        self._keys = KeyAPI(backend)

    def load(self, raw):
        return self._keys.PrivateKey(raw)                        # 30 load


def make_key():
    return ec.generate_private_key(ec.SECP256R1())              # 34 keygen
