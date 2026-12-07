"""Remote signers, like securesystemslib's signer/ package. Imports are lazy, as in
real code that treats each SDK as optional."""
import hashlib


class AWSSigner:
    def __init__(self, key_id: str):
        import boto3
        self.client = boto3.client("kms")
        self.key_id = key_id

    def public_key(self):
        return self.client.get_public_key(KeyId=self.key_id)["PublicKey"]

    def sign(self, data: bytes) -> bytes:
        return self.client.sign(KeyId=self.key_id, Message=hashlib.sha256(data).digest(),
                                MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_256")["Signature"]

    def sign_pq(self, data: bytes) -> bytes:
        """ML-DSA key in KMS: post-quantum, not a finding."""
        return self.client.sign(KeyId=self.key_id, Message=data, SigningAlgorithm="ML_DSA_SHAKE_256")["Signature"]

    def encrypt_secret(self, data: bytes) -> bytes:
        """Symmetric KMS key: not a finding."""
        return self.client.encrypt(KeyId=self.key_id, Plaintext=data)["CiphertextBlob"]


class GCPSigner:
    def __init__(self, name: str):
        from google.cloud import kms
        self.client = kms.KeyManagementServiceClient()
        self.name = name

    def sign(self, data: bytes):
        return self.client.asymmetric_sign({"name": self.name, "digest": {"sha256": hashlib.sha256(data).digest()}})


class AzureSigner:
    def __init__(self, vault_url: str, key_name: str, cred):
        from azure.keyvault.keys import KeyClient
        from azure.keyvault.keys.crypto import CryptographyClient, SignatureAlgorithm
        key = KeyClient(vault_url=vault_url, credential=cred).get_key(key_name)
        self.crypto = CryptographyClient(key, credential=cred)
        self.alg = SignatureAlgorithm.es256

    def sign(self, digest: bytes):
        return self.crypto.sign(self.alg, digest).signature


class HSMSigner:
    def __init__(self, lib_path: str, label: str):
        import pkcs11
        self.token = pkcs11.lib(lib_path).get_token(token_label=label)

    def sign(self, pin: str, data: bytes) -> bytes:
        import pkcs11
        with self.token.open(user_pin=pin) as session:
            key = session.get_key(pkcs11.ObjectClass.PRIVATE_KEY, pkcs11.KeyType.EC)
            return key.sign(hashlib.sha256(data).digest(), mechanism=pkcs11.Mechanism.ECDSA)

    def wrap(self, pin: str, data: bytes) -> bytes:
        """AES key on the HSM: not a finding."""
        import pkcs11
        with self.token.open(user_pin=pin) as session:
            key = session.get_key(pkcs11.ObjectClass.SECRET_KEY, pkcs11.KeyType.AES)
            return key.encrypt(data, mechanism=pkcs11.Mechanism.AES_GCM)


class VaultSigner:
    def __init__(self, key: str):
        import hvac
        self.client = hvac.Client()
        self.key = key

    def sign(self, data: bytes):
        return self.client.secrets.transit.sign_data(name=self.key, hash_input=data)

    def public(self):
        return self.client.secrets.transit.read_key(self.key)

    def make_aes_key(self):
        return self.client.secrets.transit.create_key(name="data", key_type="aes256-gcm96")


def sigstore_sign_and_verify(token, data: bytes, identity):
    from sigstore.sign import SigningContext
    from sigstore.verify import Verifier
    ctx = SigningContext.production()
    with ctx.signer(token) as signer:
        bundle = signer.sign_artifact(data)
    Verifier.production().verify_artifact(data, bundle, identity)
    return bundle
