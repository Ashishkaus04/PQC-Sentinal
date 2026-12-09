"""Own-protocol detection (round 11, rebuilt on code evidence in round 12, 2026-12-09).

Round 11 decided "this project owns its formats" from the package description ("system", "tool",
...). Round 12 decides it from the repository: the project ships two or more programs of its own
(console scripts / installed scripts in its own package) and holds no wire-format schema
(.proto, .fbs, .tl, ...). The description can only veto (library, implementation, SDK, client,
protocol, ecosystem, a protocol family name). Per finding: a file that signs+verifies (or
encrypts+decrypts) commits to change_code; produce-only code (sign/keygen) needs the consumer
(verify/encrypt) somewhere else in the same project.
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


def pyproject(desc, programs=("x-server", "x-agent")):
    scripts = "".join(f'{p} = "app.cli:{p.replace("-", "_")}"\n' for p in programs)
    return f'[project]\nname = "x"\ndescription = "{desc}"\n\n[project.scripts]\n{scripts}'


def project(tmp_path, desc, programs=("x-server", "x-agent"), extra=()):
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "pyproject.toml").write_text(pyproject(desc, programs))
    for name in extra:
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("syntax = 'proto3';\n")
    return str(tmp_path / "app" / "m.py")


def own(path):
    return bool(Attributor({}).own_system(path))


def test_programs_and_no_schema_is_own(tmp_path):
    assert own(project(tmp_path / "a", "Remote execution and configuration management system"))
    # the description is not needed: no description, or a neutral one, is fine
    assert own(project(tmp_path / "b", ""))
    assert own(project(tmp_path / "c", "Radically simple IT automation"))


def test_saying_system_is_not_enough(tmp_path):
    # Round 11's weak spot: a library that calls itself a "system" (nkeys: "A public-key signature
    # system based on Ed25519 ..."). It ships no programs, so it is not "own" any more.
    assert not own(project(tmp_path / "a", "A public-key signature system based on Ed25519", programs=()))
    # one program is a tool around a format, not evidence of both ends
    assert not own(project(tmp_path / "b", "Signing system", programs=("x-sign",)))


def test_demo_and_example_entry_points_do_not_count(tmp_path):
    root = tmp_path / "a"
    project(root, "Peer networking system", programs=())
    (root / "pyproject.toml").write_text(
        '[project]\nname = "x"\n[project.scripts]\nchat-demo = "examples.chat:main"\n'
        'echo-demo = "app.demo.echo:main"\nother = "otherpkg.cli:main"\n')
    assert not own(str(root / "app" / "m.py"))


def test_installed_scripts_count(tmp_path):
    # Salt ships salt-master, salt-minion, ... as scripts/ files that import the package
    root = tmp_path / "a"
    project(root, "", programs=())
    (root / "pyproject.toml").write_text('[project]\nname = "x"\n')
    (root / "scripts").mkdir()
    for n in ("app-master", "app-minion", "release"):
        (root / "scripts" / n).write_text("#!/usr/bin/env python3\nfrom app.scripts import main\nmain()\n")
    (root / "scripts" / "notpython").write_text("#!/bin/sh\nexec app\n")
    assert own(str(root / "app" / "m.py"))
    assert "app-master" in Attributor({}).own_system(str(root / "app" / "m.py"))


def test_wire_schema_vetoes(tmp_path):
    # libp2p (.proto), Autobahn (WAMP .fbs), Telethon (.tl): the format is shared with other implementations
    assert not own(project(tmp_path / "a", "", extra=("app/pb/msg.proto",)))
    assert not own(project(tmp_path / "b", "", extra=("app/schema/auth.fbs",)))
    # a schema used only by tests doesn't
    assert own(project(tmp_path / "c", "", extra=("tests/data/msg.proto",)))


def test_description_vetoes(tmp_path):
    for i, desc in enumerate([
            "libp2p: The Python implementation of the libp2p networking stack",
            "HomeKit Accessory Protocol implementation in python",
            "A public-key signature system based on Ed25519 for the NATS ecosystem.",
            "Full-featured Telegram client library for Python 3",
            "An interactive, SSL/TLS-capable intercepting proxy for HTTP/1, HTTP/2, and WebSockets.",
            "Homeserver for the Matrix decentralised comms protocol",
            "An asynchronous networking framework written in Python"]):
        assert not own(project(tmp_path / str(i), desc)), desc


def test_closed_loop_in_own_system_is_change_code(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("Remote execution and configuration management system"),
                              "app/__init__.py": "", "app/crypt.py": LOOP})
    assert got
    for _, f, c in got:
        assert c.migration_class == "change_code", (f.line, c.rule)
        assert c.rule == "own-protocol"
        assert "ships 2 programs of its own" in c.fix


def test_closed_loop_without_programs_needs_review(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("Remote execution and configuration management system", ()),
                              "app/__init__.py": "", "app/crypt.py": LOOP})
    assert got and all(c.migration_class == "needs_review" for _, f, c in got)


SIGN_ONLY = '''
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    def sign(data):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
'''

VERIFY_ONLY = '''
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    def check(pub, sig, data):
        pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
'''


def test_produce_needs_consumer_in_repo(tmp_path):
    # cloud-init's Azure transport key: generated here, only the Azure fabric uses it
    got = classify(tmp_path / "a", {"pyproject.toml": pyproject(""), "app/__init__.py": "", "app/s.py": SIGN_ONLY})
    assert got and all(c.migration_class == "needs_review" for _, f, c in got)
    # the verifier lives in another file of the same project: both ends are here
    got = classify(tmp_path / "b", {"pyproject.toml": pyproject(""), "app/__init__.py": "",
                                    "app/s.py": SIGN_ONLY, "app/v.py": VERIFY_ONLY})
    produce = [(f, c) for n, f, c in got if n == "app/s.py"]
    assert produce and all(c.migration_class == "change_code" and c.rule == "own-protocol-produce"
                           for f, c in produce)


def test_closed_loop_in_a_library_still_needs_review(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("A Python implementation of the Foo protocol"),
                              "app/__init__.py": "", "app/crypt.py": LOOP})
    assert got and all(c.migration_class == "needs_review" for _, f, c in got)


def test_verify_only_in_own_system_still_needs_review(tmp_path):
    # Keylime's IMA and AMD SNP verifiers: someone else signed these, so no commitment
    src = '''
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    def check(pub, sig, data):
        pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
    '''
    got = classify(tmp_path, {"pyproject.toml": pyproject("Integrity measurement system"), "app/__init__.py": "",
                              "app/v.py": src})
    assert got and all(c.migration_class == "needs_review" for _, f, c in got)


def test_own_system_ca_is_change_code(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("Configuration management system"), "app/__init__.py": "",
                              "app/ca.py": CA})
    rules = {c.rule for _, f, c in got}
    assert "own-system-ca" in rules
    assert all(c.migration_class == "change_code" for _, f, c in got if c.rule == "own-system-ca")


def test_ca_in_a_library_is_unchanged(tmp_path):
    got = classify(tmp_path, {"pyproject.toml": pyproject("TLS certificate library"), "app/__init__.py": "",
                              "app/ca.py": CA})
    assert got and all(c.rule != "own-system-ca" for _, f, c in got)
