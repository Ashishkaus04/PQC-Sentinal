"""Round 10 (2026-12-08): Salt errors on v9-popular.

- cryptography's pkcs7 module used only for certs-only bundles (.p7b chains) is not CMS.
- A file that signs and verifies (or encrypts and decrypts) and names no standard gets its own
  needs_review rule that says so; it does not commit to change_code (py-libp2p, HAP-python and
  the AWS Encryption SDK look the same and are blocked).
"""
import textwrap
from pathlib import Path

from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings


def classify(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    res = scan_project([str(tmp_path)])
    return [(Path(f.file).relative_to(tmp_path).as_posix(), f, c)
            for f, c in classify_findings(res.findings, res.files)]


BUNDLE = '''
    """Certificate helpers: load a chain in PEM, DER or PKCS7 form and issue certificates."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7

    def load_chain(data):
        return pkcs7.load_pem_pkcs7_certificates(data)

    def issue(builder):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return builder.sign(key, hashes.SHA256())
'''


def test_pkcs7_cert_bundle_is_not_cms(tmp_path):
    got = classify(tmp_path, {"pkg/certs.py": BUNDLE})
    assert got
    for _, f, c in got:
        assert c.protocol != "cms", (f.line, c.rule, c.protocol_evidence)


def test_pkcs7_signature_builder_is_cms(tmp_path):
    src = BUNDLE + '''
    def sign_message(cert, key, data):
        return (pkcs7.PKCS7SignatureBuilder().set_data(data)
                .add_signer(cert, key, hashes.SHA256()).sign(None, []))
    '''
    got = classify(tmp_path, {"pkg/certs.py": src})
    assert any(c.protocol == "cms" for _, f, c in got)


LOOP = '''
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    def gen():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def sign(key, data):
        return key.sign(data, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())

    def verify(pub, sig, data):
        pub.verify(sig, data, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
'''


def test_closed_loop_is_reported_but_not_committed(tmp_path):
    got = classify(tmp_path, {"app/crypt.py": LOOP})
    rules = {c.rule for _, f, c in got}
    assert "no-protocol-evidence-closed-loop" in rules
    for _, f, c in got:
        if c.rule == "no-protocol-evidence-closed-loop":
            assert c.migration_class == "needs_review"
            assert c.best_guess == "change_code"
            assert "sign+verify" in c.fix


def test_one_sided_file_is_plain_no_evidence(tmp_path):
    src = LOOP.split("def verify")[0]
    got = classify(tmp_path, {"app/crypt.py": src})
    assert got and all(c.rule != "no-protocol-evidence-closed-loop" for _, f, c in got)
