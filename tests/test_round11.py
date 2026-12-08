"""Round 11 (2026-12-08): own-protocol code in a project that calls itself a system or tool.

Positive evidence, not a default flip: the package description must call the project a system,
tool, platform, application, service or automation and must not call it a library, implementation,
SDK, client, bindings, framework or protocol, name an ecosystem, or name a protocol family. Only
then does code with no protocol evidence that signs+verifies (or only produces) commit to
change_code, and certificate building becomes "own CA".
"""
import textwrap
from pathlib import Path

from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings
from pqc_sentinel.protocol_attribution import Attributor


def classify(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    res = scan_project([str(tmp_path)])
    return [(Path(f.file).relative_to(tmp_path).as_posix(), f, c)
            for f, c in classify_findings(res.findings, res.files)]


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

CA = '''
    """Our certificate authority (RFC 5280 certificates for our own agents)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    def make_ca(name):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return x509.CertificateBuilder().subject_name(name).sign(key, hashes.SHA256())

    def load_ca_key(pem):
        return serialization.load_pem_private_key(pem, None)
'''


def pyproject(desc):
    return f'[project]\nname = "x"\ndescription = "{desc}"\n'


def test_own_system_description(tmp_path):
    cases = {
        "Portable, distributed, remote execution and configuration management system": True,
        "TPM-based key bootstrapping and system integrity measurement system for cloud": True,
        "libp2p: The Python implementation of the libp2p networking stack": False,
        "HomeKit Accessory Protocol implementation in python": False,
        "A public-key signature system based on Ed25519 for the NATS ecosystem.": False,
        "Full-featured Telegram client library for Python 3": False,
        "An interactive, SSL/TLS-capable intercepting proxy for HTTP/1, HTTP/2, and WebSockets.": False,
        "An SSH server & client configuration security auditing tool": False,
        "": False,
    }
    for i, (desc, want) in enumerate(cases.items()):
        d = tmp_path / str(i)
        (d / "pkg").mkdir(parents=True)
        (d / "pyproject.toml").write_text(pyproject(desc))
        (d / "pkg" / "m.py").write_text("x = 1\n")
        assert bool(Attributor({}).own_system(str(d / "pkg" / "m.py"))) == want, desc


def test_closed_loop_in_own_system_is_change_code(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("Remote execution and configuration management system"),
                              "app/crypt.py": LOOP})
    assert got
    for _, f, c in got:
        assert c.migration_class == "change_code", (f.line, c.rule)
        assert c.rule == "own-protocol"
        assert "configuration management system" in c.fix


def test_closed_loop_in_a_library_still_needs_review(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("A Python implementation of the Foo protocol"),
                              "app/crypt.py": LOOP})
    assert got and all(c.migration_class == "needs_review" for _, f, c in got)


def test_verify_only_in_own_system_still_needs_review(tmp_path):
    # Keylime's IMA and AMD SNP verifiers: someone else signed these, so no commitment
    src = '''
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    def check(pub, sig, data):
        pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
    '''
    got = classify(tmp_path, {"pyproject.toml": pyproject("Integrity measurement system"), "app/v.py": src})
    assert got and all(c.migration_class == "needs_review" for _, f, c in got)


def test_own_system_ca_is_change_code(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("Configuration management system"), "app/ca.py": CA})
    rules = {c.rule for _, f, c in got}
    assert "own-system-ca" in rules
    assert all(c.migration_class == "change_code" for _, f, c in got if c.rule == "own-system-ca")


def test_ca_in_a_library_is_unchanged(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("TLS certificate library"), "app/ca.py": CA})
    assert got and all(c.rule != "own-system-ca" for _, f, c in got)
