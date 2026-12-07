"""PyJWT consumers, like djangorestframework-simplejwt: the algorithm is a setting."""
import jwt
from jwt import PyJWKClient

SECRET_ALG = "HS256"


class TokenBackend:
    def __init__(self, algorithm: str, signing_key, verifying_key=None, jwks_url=None):
        self.algorithm = algorithm
        self.signing_key = signing_key
        self.verifying_key = verifying_key or signing_key
        self.jwks_client = PyJWKClient(jwks_url) if jwks_url else None

    def prepared_key(self, key):
        return jwt.PyJWS().get_algorithm_by_name(self.algorithm).prepare_key(key)

    def encode(self, payload: dict) -> str:
        return jwt.encode(payload, self.prepared_key(self.signing_key), algorithm=self.algorithm)

    def decode(self, token: str) -> dict:
        key = self.jwks_client.get_signing_key_from_jwt(token).key if self.jwks_client else self.verifying_key
        return jwt.decode(token, key, algorithms=[self.algorithm])


def hmac_session(payload: dict, secret: str) -> str:
    """Literal HS256: symmetric, not a finding."""
    return jwt.encode(payload, secret, algorithm=SECRET_ALG)


def peek(token: str) -> dict:
    """No signature check at all: not a finding."""
    return jwt.decode(token, options={"verify_signature": False}, algorithms=["HS256"])
