"""Crypto through command-line tools, like acme-tiny and securesystemslib's GPG code."""
import shlex
import subprocess

GPG = "gpg"


def _cmd(cmd_list, cmd_input=None):
    proc = subprocess.Popen(cmd_list, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, _ = proc.communicate(cmd_input)
    return out


def account_thumbprint(account_key: str) -> bytes:
    return _cmd(["openssl", "rsa", "-in", account_key, "-noout", "-text"])          # reported here


def sign_jws(account_key: str, data: bytes) -> bytes:
    return _cmd(["openssl", "dgst", "-sha256", "-sign", account_key], cmd_input=data)  # and here


def gpg_sign_command(keyid: str) -> list:
    return shlex.split(f"{GPG} --detach-sign --local-user {keyid}")


def gpg_sign(keyid: str, data: bytes) -> bytes:
    return subprocess.run(gpg_sign_command(keyid), input=data, capture_output=True, check=True).stdout


def make_deploy_key(path: str) -> None:
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", path], check=True)


def fingerprint(path: str) -> str:
    """ssh-keygen -l only reads a key's fingerprint: not a finding."""
    return subprocess.check_output(["ssh-keygen", "-l", "-f", path], text=True)


def openssl_version() -> str:
    return subprocess.check_output(["openssl", "version"], text=True)


def make_pq_key(path: str) -> None:
    """ML-DSA key: post-quantum, not a finding."""
    subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", path], check=True)
