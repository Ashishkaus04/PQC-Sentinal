"""Round 13: OpenPGP implemented on primitives (PGPy-style) is change_code, not blocked."""

import textwrap
from pathlib import Path

from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings


def test_openpgp_implementation_on_primitives_is_change_code(tmp_path):
    p = tmp_path / "pgpy" / "packet" / "fields.py"
    p.parent.mkdir(parents=True)
    (tmp_path / "pgpy" / "__init__.py").write_text('"""PGPy: Pretty Good Privacy for Python (OpenPGP, RFC 4880)."""\n')
    (p.parent / "__init__.py").write_text("")
    p.write_text(textwrap.dedent("""
        \"\"\"OpenPGP key material packets (RFC 4880 section 5.5).\"\"\"
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes

        def sign(key: rsa.RSAPrivateKey, data):
            return key.sign(data, padding.PKCS1v15(), hashes.SHA256())

        def verify(pub: rsa.RSAPublicKey, sig, data):
            pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        """))
    res = scan_project([str(tmp_path)])
    got = [c for _, c in classify_findings(res.findings, res.files)]
    assert got
    assert {c.rule for c in got} == {"openpgp-impl"}
    assert {c.migration_class for c in got} == {"change_code"}
    assert all("RFC 9980" in c.fix and "ML-DSA-65+Ed25519" in c.fix for c in got)


def test_openpgp_verify_only_stays_blocked(tmp_path):
    # securesystemslib-style: parses and verifies signatures GnuPG made; never signs or makes keys
    p = tmp_path / "pkg" / "_gpg" / "rsa.py"
    p.parent.mkdir(parents=True)
    p.write_text(textwrap.dedent("""
        \"\"\"Verify OpenPGP RSA signatures produced by GnuPG (RFC 4880).\"\"\"
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes

        def verify(pub: rsa.RSAPublicKey, sig, data):
            pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        """))
    res = scan_project([str(tmp_path)])
    got = [c for _, c in classify_findings(res.findings, res.files)]
    assert got and {c.rule for c in got} == {"openpgp-own"}
    assert {c.migration_class for c in got} == {"blocked_protocol"}
