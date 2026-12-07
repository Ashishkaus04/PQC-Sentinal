"""Round 3: libraries the registry does not model (made-up names), plus traps.
Every finding here must come from the structural fallback, with confidence 'low'."""
import hmac
import bcrypt
import itsdangerous
import zz_bls_curve
import zz_webpush_sender
from cryptography.hazmat.primitives.asymmetric import ec
from zz_secp256k1_wallet import SigningKey, PublicKey as WPub
from zz_jose_tools import jws


def wallet_sign(secret: bytes, msg: bytes) -> bytes:
    sk = SigningKey(secret)                        # 14 load (crypto-named package, key class)
    return sk.sign_digest(msg)                     # 15 sign on the fallback key


def wallet_check(pub: bytes, msg: bytes, sig: bytes) -> bool:
    pk = WPub.from_hex(pub)                        # 19 load (key class method)
    return pk.schnorr_verify(msg, sig)             # 20 verify


def bls_sign(sk, msg):
    return zz_bls_curve.sign(sk, msg)              # 24 sign: op function in a crypto-named package


def push(data, receiver):
    eph = ec.generate_private_key(ec.SECP256R1())  # 28 keygen (registry)
    return zz_webpush_sender.encrypt(data, private_key=eph, dh=receiver)   # 29 fallback: key into an op


def vapid_claims(path, claims):
    v = zz_webpush_sender.Vapid.from_file(private_key_file=path)   # 33 load (key keyword)
    return v.sign(claims)                          # 34 sign


def token_check(token, key):
    return jws.verify(token, key, "RS256")         # 38 verify (crypto-named package)


def traps(secret, data, pw):
    hmac.new(secret, data, "sha256").digest()      # stdlib: never
    bcrypt.hashpw(pw, bcrypt.gensalt())            # password hashing: never
    itsdangerous.Signer(secret).sign(data)         # HMAC signer: never
    zz_webpush_sender.send(data)                   # unknown, but no key and no crypto name: never
