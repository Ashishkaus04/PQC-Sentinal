"""Regression tests for the 2026-12-07 round: never flag post-quantum code, mark
hybrid key exchange as hybrid, and the new library coverage (coincurve, PyJWT with
runtime algorithms, cloud KMS / HSM / Vault / Sigstore SDKs, crypto CLIs)."""

from pathlib import Path

from pqc_sentinel.crypto_scanner import classify_cli, scan_file

FIXTURES = Path(__file__).parent / "fixtures"


def found(name):
    r = scan_file(str(FIXTURES / name))
    assert r.errors == []
    return {(f.line, f.operation, f.algorithm.value) for f in r.findings}, r.findings


# ---------------------------------------------------------------- post-quantum
def test_mldsa_branches_are_never_flagged():
    got, _ = found("pq_verifier.py")
    # securesystemslib pattern: guarded ML-DSA import, `key` reused in every branch.
    # Only the RSA and ECDSA branches (and the shared loader they use) are classical.
    assert got == {(25, "load", "ANY"), (30, "verify", "RSA"), (33, "verify", "ECDSA")}


def test_loader_only_used_as_mldsa_is_not_reported():
    got, _ = found("pq_verifier.py")
    assert not any(line in (46, 47) for line, _, _ in got)


def test_pq_keygen_sign_and_kem_are_not_reported():
    got, _ = found("pq_verifier.py")
    assert not any(50 <= line <= 57 for line, _, _ in got)


def test_hybrid_mlkem_x25519_is_marked_hybrid_not_vulnerable():
    _, fs = found("hybrid_kex.py")
    hybrid = {(f.line, f.operation) for f in fs if f.status == "hybrid_ok"}
    plain = {(f.line, f.operation) for f in fs if f.status == "vulnerable"}
    assert hybrid == {(13, "keygen"), (21, "load"), (22, "key_exchange"), (27, "load"), (27, "key_exchange")}
    assert all(f.severity == 1 for f in fs if f.hybrid)
    # same module, no ML-KEM in that function: still plain classical X25519
    assert plain == {(33, "keygen"), (33, "load"), (33, "key_exchange")}


# ---------------------------------------------------------------- coincurve
def test_coincurve_keygen_vs_load_sign_verify():
    got, _ = found("coincurve_wallet.py")
    assert got == {
        (6, "keygen", "ECDSA"),       # PrivateKey() with no secret
        (11, "load", "ECDSA"),        # PrivateKey.from_hex
        (15, "load", "ECDSA"),        # PrivateKey(secret)
        (16, "sign", "ECDSA"),
        (20, "load", "ECDSA"), (20, "verify", "ECDSA"),   # PublicKey(pub).verify + verify_signature
    }


# ---------------------------------------------------------------- PyJWT
def test_pyjwt_runtime_algorithm_is_low_confidence_and_hs256_is_ignored():
    got, fs = found("jwt_runtime.py")
    assert got == {(16, "load", "ANY"), (19, "sign", "ANY"), (22, "load", "ANY"), (23, "verify", "ANY")}
    conf = {f.line: f.confidence for f in fs}
    assert conf[19] == conf[23] == conf[16] == "low"     # may be HMAC at runtime
    assert conf[22] == "high"                           # PyJWKClient keys are public keys


# ---------------------------------------------------------------- KMS / HSM / Vault / Sigstore
def test_cloud_kms_hsm_vault_sigstore():
    got, _ = found("cloud_signers.py")
    assert got == {
        (13, "load", "ANY"), (16, "sign", "ECDSA"),           # AWS KMS (algorithm from SigningAlgorithm)
        (35, "sign", "ANY"),                                  # GCP KMS
        (42, "load", "ANY"), (47, "sign", "ANY"),             # Azure Key Vault
        (58, "load", "ECDSA"), (59, "sign", "ECDSA"),         # PKCS#11 (KeyType.EC / Mechanism.ECDSA)
        (76, "sign", "ANY"), (79, "load", "ANY"),             # Vault transit
        (90, "sign", "ECDSA"), (91, "verify", "ECDSA"),       # Sigstore
    }
    # not findings: KMS ML-DSA sign (21), KMS symmetric encrypt (25), HSM AES key (66-67),
    # Vault aes256-gcm96 key (82)


# ---------------------------------------------------------------- crypto CLIs
def test_crypto_cli_through_subprocess():
    got, fs = found("cli_crypto.py")
    assert got == {
        (15, "load", "RSA"),          # _cmd(["openssl", "rsa", "-in", ...]): on the helper call
        (19, "sign", "ANY"),          # _cmd(["openssl", "dgst", "-sign", ...])
        (27, "sign", "ANY"),          # gpg --detach-sign built by shlex.split(f"...") in a builder function
        (31, "keygen", "Ed25519"),    # ssh-keygen -t ed25519
    }
    assert {f.confidence for f in fs} == {"medium"}


def test_classify_cli_rules():
    tool, op, alg = classify_cli("openssl genrsa -out k.pem 2048")
    assert (tool, op.value, alg) == ("openssl", "key_generation", "RSA")
    assert classify_cli("openssl version") is None
    assert classify_cli("openssl s_client -connect example.com:443") is None
    assert classify_cli("openssl genpkey -algorithm ML-DSA-65") is None
    assert classify_cli("ssh-keygen -l -f id_rsa.pub") is None
    assert classify_cli("ssh-keygen -t rsa -b 4096 -f k")[2] == "RSA"
    assert classify_cli("gpg --verify sig file")[1].value == "verification"
    assert classify_cli("gpg --export KEYID") is None


# ---------------------------------------------------------------- engine
def test_function_local_imports_and_nested_helpers(tmp_path):
    src = (
        "def verify(token, url):\n"
        "    import jwt as jwt_lib\n"
        "    client = jwt_lib.PyJWKClient(url)\n"
        "    key = client.get_signing_key_from_jwt(token)\n"
        "    return key\n"
        "def outer(path):\n"
        "    import subprocess\n"
        "    def run(argv):\n"
        "        return subprocess.run(argv, check=True)\n"
        "    return run(['openssl', 'genrsa', '-out', path, '2048'])\n"
    )
    p = tmp_path / "m.py"
    p.write_text(src)
    got = {(f.line, f.operation, f.algorithm.value) for f in scan_file(str(p)).findings}
    assert got == {(4, "load", "ANY"), (10, "keygen", "RSA")}
