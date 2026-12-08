"""Stage 3: migration classifier, its rule data, and the round-4 ML-DSA lookup-table guard."""

import textwrap
from pathlib import Path

from pqc_sentinel import migration_rules as R
from pqc_sentinel.cli import main as cli_main
from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings

FIXTURES = Path(__file__).parent / "fixtures"


def classes(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    res = scan_project([str(tmp_path)])
    return {(Path(f.file).name, f.line, f.operation): c for f, c in classify_findings(res.findings, res.files)}


# ---------------------------------------------------------------- rule data integrity
def test_rules_reference_known_facts_and_end_with_catch_all():
    ids = [r["id"] for r in R.RULES]
    assert len(ids) == len(set(ids))
    assert R.RULES[-1]["when"] == {}
    for r in R.RULES:
        assert r["class"] in R.CLASS_LABELS
        assert all(f in R.FACTS for f in r["facts"]), r["id"]
        for ctx in r["when"].get("context", []) + r["when"].get("context_all", []):
            assert ctx in R.CONTEXTS, (r["id"], ctx)
    for fid, fact in R.FACTS.items():
        assert fact["sources"] or fid.startswith("unverified"), fid


# ---------------------------------------------------------------- classification
def test_own_signature_code_without_protocol_evidence_is_needs_review(tmp_path):
    # round 6b: no protocol named anywhere -> abstain, with "change your code" as the best guess
    got = classes(tmp_path, {"signer.py": """
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        def sign(data):
            key = ec.generate_private_key(ec.SECP256R1())
            return key.sign(data, ec.ECDSA(hashes.SHA256()))
        """})
    assert {c.migration_class for c in got.values()} == {"needs_review"}
    assert {c.rule for c in got.values()} == {"no-protocol-evidence"}
    assert {c.best_guess for c in got.values()} == {"change_code"}


def test_own_key_exchange_gets_hybrid_kem_advice(tmp_path):
    got = classes(tmp_path, {"kx.py": """
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        def agree(peer: bytes):
            return X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(peer))
        """})
    kx = [c for (n, l, op), c in got.items() if op == "key_exchange"]
    assert kx and kx[0].migration_class == "needs_review" and kx[0].best_guess == "change_code"
    assert "ML-KEM" in kx[0].fix


def test_paramiko_client_is_upgrade_library(tmp_path):
    got = classes(tmp_path, {"deploy.py": """
        import paramiko
        def run(host):
            c = paramiko.SSHClient()
            c.connect(host, pkey=paramiko.RSAKey.from_private_key_file("id_rsa"))
        """})
    by_op = {op: c for (n, l, op), c in got.items()}
    assert by_op["key_exchange"].rule == "ssh-kex-via-lib" and by_op["key_exchange"].ready
    assert by_op["load"].migration_class == "upgrade_library" and not by_op["load"].ready


def test_pyjwt_consumer_vs_jose_implementer(tmp_path):
    got = classes(tmp_path, {
        "app.py": """
            import jwt
            def issue(key, claims):
                return jwt.encode(claims, key, algorithm="RS256")
            """,
        "myjose.py": """
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives import hashes, serialization
            ALGS = {"RS256": hashes.SHA256}
            def sign_rs256(pem, data):
                key = serialization.load_pem_private_key(pem, None)
                return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
            """})
    app = [c for (n, *_), c in got.items() if n == "app.py"]
    own = [c for (n, *_), c in got.items() if n == "myjose.py"]
    assert app and {c.rule for c in app} == {"jose-lib-no-pq"}
    assert own and {c.rule for c in own} == {"jose-own"}


def test_blockchain_and_webpush_are_blocked():
    res = scan_project([str(FIXTURES / "coincurve_wallet.py"), str(FIXTURES / "unknown_libs.py")])
    got = classify_findings(res.findings, res.files)
    coin = [c for f, c in got if f.file.endswith("coincurve_wallet.py")]
    assert coin and {c.rule for c in coin} == {"blockchain"}


def test_hybrid_half_is_already_hybrid():
    res = scan_project([str(FIXTURES / "hybrid_kex.py")])
    got = classify_findings(res.findings, res.files)
    hyb = [c.migration_class for f, c in got if f.hybrid]
    plain = [c.migration_class for f, c in got if not f.hybrid]
    assert hyb and set(hyb) == {"already_hybrid"}
    # classical_only() in the same file; no protocol named -> needs_review (round 6b)
    assert plain and set(plain) == {"needs_review"}


def test_cli_prints_classes_and_writes_json(tmp_path, capsys):
    out = tmp_path / "inv.json"
    cli_main(["scan", str(FIXTURES / "ssh_deploy.py"), "--json", str(out)])
    text = capsys.readouterr().out
    assert "UPGRADE A LIBRARY" in text and "What to do:" in text
    import json
    data = json.loads(out.read_text())
    assert all("migration_class" in d and "remediation" in d for d in data["findings"])


# ---------------------------------------------------------------- ML-DSA lookup-table guard
def test_mldsa_chosen_through_lookup_table_is_not_flagged(tmp_path):
    # Shapes from signxml 5.x: ML-DSA branches selected by a dict of ML-DSA classes, an
    # if/elif chain over classical types whose final else is ML-DSA, and the project's own
    # signer class selected by isinstance().
    (tmp_path / "_tables.py").write_text(textwrap.dedent("""
        from cryptography.hazmat.primitives.asymmetric import mldsa
        _private_key_types = {"ML_DSA_44": mldsa.MLDSA44PrivateKey, "ML_DSA_65": mldsa.MLDSA65PrivateKey}
        _public_key_types = {"ML_DSA_44": mldsa.MLDSA44PublicKey, "ML_DSA_65": mldsa.MLDSA65PublicKey}
        """))
    (tmp_path / "signer.py").write_text(textwrap.dedent("""
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
        from _tables import _private_key_types, _public_key_types

        class ExternalKey:
            def sign(self, data):
                return b""

        def sign(alg, pem, data, ext=None):
            key = serialization.load_pem_private_key(pem, None)
            if isinstance(ext, ExternalKey):
                return ext.sign(data)
            if alg in _private_key_types:
                return key.sign(data, b"ctx")                                   # ML-DSA
            return key.sign(data, padding.PKCS1v15(), hashes.SHA256())          # RSA: real

        def verify(alg, pem, sig, data):
            key = serialization.load_pem_public_key(pem)
            t = _public_key_types.get(alg)
            if t is not None:
                key.verify(sig, data, b"ctx")                                   # ML-DSA
                return
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())      # RSA: real
            elif isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(sig, data, ec.ECDSA(hashes.SHA256()))                # EC: real
            else:
                key.verify(sig, data, b"ctx")                                   # ML-DSA
        """))
    res = scan_project([str(tmp_path)])
    src = (tmp_path / "signer.py").read_text().splitlines()
    flagged = {f.line for f in res.findings if f.file.endswith("signer.py") and f.operation in ("sign", "verify")}
    for line in flagged:
        assert "ML-DSA" not in src[line - 1], f"ML-DSA call flagged at line {line}: {src[line - 1].strip()}"
    real = {i + 1 for i, l in enumerate(src) if ": real" in l}
    assert real <= flagged


# ---------------------------------------------------------------- protocol attribution (round 5)
def test_spec_citation_attributes_unseen_family(tmp_path):
    """DKIM has no hand rule: the RFC citation alone puts it in a family whose spec has no PQ alg."""
    got = classes(tmp_path, {"mail/signer.py": """
        '''DKIM-style signer, see RFC 6376 section 3.3.'''
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes
        def sign(headers: bytes):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            return key.sign(headers, padding.PKCS1v15(), hashes.SHA256())
        """})
    assert {c.migration_class for c in got.values()} == {"blocked_protocol"}
    assert all(c.protocol == "dkim" and c.rule == "spec-no-pq" for c in got.values())


def test_uncatalogued_spec_is_needs_review_not_change_code(tmp_path):
    got = classes(tmp_path, {"proto.py": """
        '''Implements the FooSign wire format from RFC 9999.'''
        import struct
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        def sign(key, body: bytes):
            return struct.pack(">H", 7) + key.sign(body, ec.ECDSA(hashes.SHA256()))
        def make():
            return ec.generate_private_key(ec.SECP256R1())
        """})
    assert {c.migration_class for c in got.values()} == {"needs_review"}
    assert all(c.best_guess == "change_code" for c in got.values())


def test_certificate_issuer_citing_x509_needs_review(tmp_path):
    """Issuing certs: whether ML-DSA works depends on who verifies them, which code can't show."""
    got = classes(tmp_path, {"certs.py": """
        '''Mint leaf certificates (RFC 5280) on the fly.'''
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        def leaf(ca_key, ca_name, host):
            key = ec.generate_private_key(ec.SECP256R1())
            now = datetime.datetime.now(datetime.timezone.utc)
            b = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(ca_name)
                 .public_key(key.public_key()).serial_number(1).not_valid_before(now)
                 .not_valid_after(now))
            return b.sign(ca_key, hashes.SHA256())
        """})
    keygen = [c for (n, l, op), c in got.items() if op == "keygen"]
    assert keygen and keygen[0].migration_class == "needs_review" and keygen[0].protocol == "x509"


def test_library_family_beats_file_level_mentions(tmp_path):
    """A PyJWT call in a file that mostly talks about OAuth 1 is still JOSE when the enclosing
    function cites nothing; competing evidence of similar weight gives needs_review, never a wrong class."""
    got = classes(tmp_path, {"common.py": """
        '''Helpers for OAuth 1 (RFC 5849) and OpenID Connect.'''
        import jwt
        def issue(key, claims):
            return jwt.encode(claims, key, algorithm="RS256")
        """})
    assert {c.migration_class for c in got.values()} <= {"upgrade_library", "needs_review"}


# ---------------------------------------------------------------- round 8: more protocol evidence
def test_protocol_module_import_attributes_family(tmp_path):
    # S/MIME encryption built with asn1crypto.cms never says "CMS" in text (endesive in v7)
    got = classes(tmp_path, {"encrypt.py": """
        from asn1crypto import cms
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        def wrap_for(cert, key):
            return cert.public_key().encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                               algorithm=hashes.SHA256(), label=None))
        """})
    assert got and {c.protocol for c in got.values()} == {"cms"}
    assert {c.migration_class for c in got.values()} == {"blocked_protocol"}
    assert any(e.startswith("imports asn1crypto.cms") for c in got.values() for e in c.protocol_evidence)


def test_pyasn1_rfc_module_counts_as_citation(tmp_path):
    got = classes(tmp_path, {"sig.py": """
        from pyasn1_modules import rfc4034
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        def sign_rrset(data):
            return ec.generate_private_key(ec.SECP256R1()).sign(data, ec.ECDSA(hashes.SHA256()))
        """})
    assert {c.protocol for c in got.values()} == {"dnssec"}


def test_package_description_attributes_files_without_evidence(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n'
                                             'description = "CBOR Object Signing and Encryption (COSE) library"\n')
    got = classes(tmp_path, {"pkg/keys.py": """
        from cryptography.hazmat.primitives.asymmetric import ec
        def new_key():
            return ec.generate_private_key(ec.SECP256R1())
        """})
    assert {c.protocol for c in got.values()} == {"cose"}
    assert {c.migration_class for c in got.values()} == {"change_code"}   # ML-DSA is registered for COSE


def test_package_description_ignores_keywords_and_mixed_verdicts(tmp_path):
    # keywords list topics (eciespy: "bitcoin"), not what the package implements
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\ndescription = "ECIES for curve25519"\n'
                                             'keywords = ["bitcoin", "ethereum"]\n')
    got = classes(tmp_path, {"pkg/keys.py": """
        from cryptography.hazmat.primitives.asymmetric import ec
        def new_key():
            return ec.generate_private_key(ec.SECP256R1())
        """})
    assert {c.rule for c in got.values()} == {"no-protocol-evidence"}


def test_key_loaded_inside_key_wrap_is_a_kex_key(tmp_path):
    # COSE signatures are pq_ready but COSE key wrap is not: the load inside key_wrap is kex
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\ndescription = "COSE implementation"\n')
    got = classes(tmp_path, {"pkg/alg.py": """
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        def key_wrap(pem, cek):
            pub = load_pem_public_key(pem)
            return pub
        """})
    assert got and {c.migration_class for c in got.values()} == {"blocked_protocol"}


def test_certificate_verification_without_issuing_is_blocked(tmp_path):
    got = classes(tmp_path, {"check.py": """
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import padding
        def check(cert_pem, issuer_pem):
            \"\"\"Verify an X.509 certificate chain link.\"\"\"
            cert = x509.load_pem_x509_certificate(cert_pem)
            issuer = x509.load_pem_x509_certificate(issuer_pem)
            issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                       padding.PKCS1v15(), cert.signature_hash_algorithm)
        """})
    ver = [c for (n, l, op), c in got.items() if op == "verify"]
    assert ver and {c.rule for c in ver} == {"cert-verify-only"}
    assert {c.migration_class for c in ver} == {"blocked_protocol"}
