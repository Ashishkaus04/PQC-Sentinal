"""Round 10 (2026-12-08): detection gaps from the v9-popular run.

Native OpenSSL calls through cffi/ctypes, pyOpenSSL's object API (X509.sign, CRL.export,
Context.use_privatekey...), eth-account, securesystemslib, awscrt SigV4a, xmlsec1 driven by
its key flags, crypto argv literals reaching subprocess directly, and command-runner callees.
"""

import textwrap
from pathlib import Path

from pqc_sentinel.crypto_scanner import scan_project


def scan(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    res = scan_project([str(tmp_path)])
    return {(Path(f.file).name, f.line, f.operation, f.algorithm.value) for f in res.findings}


def test_native_openssl_calls(tmp_path):
    got = scan(tmp_path, {"native.py": """
        import ctypes
        from OpenSSL._util import lib as _lib

        libcrypto = ctypes.cdll.LoadLibrary("libcrypto.so.3")

        def keygen(rsa, bits, e):
            return _lib.RSA_generate_key_ex(rsa, bits, e, None)

        def load(bio):
            return libcrypto.PEM_read_bio_RSAPrivateKey(bio, None, None, None)

        def sign(n, data, buf, rsa, pad):
            return libcrypto.RSA_private_encrypt(n, data, buf, rsa, pad)

        def not_findings(rsa, ctx, x509):
            _lib.RSA_check_key(rsa)               # validity probe
            _lib.SSL_CTX_use_certificate(ctx, x509)  # X.509 handled inside OpenSSL
            _lib.EVP_DigestSignInit(ctx, None, None, None, None)  # init step
            _lib.i2d_RSAPrivateKey(rsa, None)     # serialization
    """})
    assert got == {("native.py", 8, "keygen", "RSA"), ("native.py", 11, "load", "RSA"),
                   ("native.py", 14, "sign", "RSA")}


def test_native_name_on_project_code_is_not_native(tmp_path):
    got = scan(tmp_path, {"wrap.py": """
        class Wrapper:
            def RSA_generate_key_ex(self, bits):
                return bits

        def use(w: Wrapper):
            return w.RSA_generate_key_ex(2048)
    """})
    assert got == set()


def test_pyopenssl_object_api(tmp_path):
    got = scan(tmp_path, {"ossl.py": """
        from OpenSSL import SSL, crypto

        def make(key, ca_cert, ca_key, dh_file):
            cert = crypto.X509()
            cert.sign(key, "sha256")
            req = crypto.X509Req()
            req.sign(key, "sha256")
            crl = crypto.CRL()
            crl.export(ca_cert, ca_key, crypto.FILETYPE_PEM, 30, b"sha256")
            ctx = SSL.Context(SSL.TLS_METHOD)
            ctx.use_privatekey_file("server.key")
            ctx.load_tmp_dh(dh_file)
            ctx.use_certificate_file("server.crt")   # not a finding
            return ctx
    """})
    assert got == {("ossl.py", 6, "sign", "ANY"), ("ossl.py", 8, "sign", "ANY"),
                   ("ossl.py", 10, "sign", "ANY"), ("ossl.py", 12, "load", "ANY"),
                   ("ossl.py", 13, "key_exchange", "ANY")}


def test_tls_context_is_not_key_material_for_fallback(tmp_path):
    # service_identity is unknown to the registry; passing it a TLS connection must not make
    # the structural fallback treat the call as a keyed operation
    got = scan(tmp_path, {"verify.py": """
        from OpenSSL import SSL
        import service_identity.pyopenssl

        def check(ctx, host):
            conn = SSL.Connection(ctx)
            service_identity.pyopenssl.verify_hostname(conn, host)
    """})
    assert got == set()


def test_eth_account(tmp_path):
    got = scan(tmp_path, {"wallet.py": """
        from eth_account import Account
        from eth_account.messages import encode_defunct

        def run(hexkey, password, keystore, tx):
            acct = Account.from_key(hexkey)
            acct.sign_transaction(tx)
            Account.sign_message(encode_defunct(text="hi"), hexkey)
            Account.recover_message(encode_defunct(text="hi"), signature=b"x")
            new, words = Account.create_with_mnemonic()
            Account.decrypt(keystore, password)      # keystore (scrypt + AES): not a finding
    """})
    assert got == {("wallet.py", 6, "load", "ECDSA"), ("wallet.py", 7, "sign", "ECDSA"),
                   ("wallet.py", 8, "sign", "ECDSA"), ("wallet.py", 9, "verify", "ECDSA"),
                   ("wallet.py", 10, "keygen", "ECDSA")}


def test_securesystemslib(tmp_path):
    got = scan(tmp_path, {"meta.py": """
        from securesystemslib.signer import Key, Signer

        def sign(signer: Signer, data: bytes):
            return signer.sign(data)

        def verify(keyid, keydict, sig, data):
            key = Key.from_dict(keyid, keydict)
            key.verify_signature(sig, data)
    """})
    assert got == {("meta.py", 5, "sign", "ANY"), ("meta.py", 8, "load", "ANY"),
                   ("meta.py", 9, "verify", "ANY")}


def test_awscrt_sigv4a_only(tmp_path):
    got = scan(tmp_path, {"crt.py": """
        import awscrt.auth
        from awscrt.crypto import EC

        def configs():
            a = awscrt.auth.AwsSigningConfig(algorithm=awscrt.auth.AwsSigningAlgorithm.V4_ASYMMETRIC)
            b = awscrt.auth.AwsSigningConfig(algorithm=awscrt.auth.AwsSigningAlgorithm.V4)
            return a, b

        def dpop(der, msg):
            key = EC.new_key_from_der_data(der)
            return key.sign(msg)
    """})
    assert got == {("crt.py", 6, "sign", "ECDSA"), ("crt.py", 11, "load", "ECDSA"),
                   ("crt.py", 12, "sign", "ECDSA")}


def test_cli_argv_reported_where_written(tmp_path):
    # pysaml2 pattern: the binary path is config, the flags name the operation, and the list
    # is run by a helper method; ansible pattern: >8 argv elements run with Popen directly
    got = scan(tmp_path, {"xml.py": """
        from subprocess import Popen, PIPE

        class Xmlsec:
            def __init__(self, binary):
                self.xmlsec = binary

            def _run(self, com_list):
                return Popen(com_list, stdout=PIPE).communicate()

            def encrypt(self, cert, path):
                com_list = [self.xmlsec, "--encrypt", "--pubkey-cert-pem", cert, "--xml-data", path]
                return self._run(com_list)

        def gpg_verify(keyring, manifest, fd):
            cmd = ["gpg", f"--status-fd={fd}", "--verify", "--batch", "--no-tty",
                   "--no-default-keyring", f"--keyring={keyring}", "-", manifest]
            return Popen(cmd, stdin=PIPE)
    """})
    assert got == {("xml.py", 12, "encrypt", "ANY"), ("xml.py", 16, "verify", "ANY")}


def test_command_runner_callee(tmp_path):
    got = scan(tmp_path, {"salt_like.py": """
        def sign_dsc(keyid, path):
            cmd = f"debsign --re-sign -k {keyid} {path}"
            return __salt__["cmd.retcode"](cmd)

        def not_a_runner(keyid, path):
            cmd = f"debsign --re-sign -k {keyid} {path}"
            return log(cmd)
    """})
    assert got == {("salt_like.py", 3, "sign", "ANY")}
