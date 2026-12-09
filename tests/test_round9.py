"""Round 9 (2026-12-08): bugs found by the popular-projects scan and the v8 probe.

Scanner: branch-aware hybrid detection (aioquic), and results/speed that no longer depend on
PYTHONHASHSEED. Classifier: text-only SSH context yields to JOSE, project-wide text signals only
reach nearby files, SSH key-exchange wrappers, neutral RFCs, identity-provider fix text.
"""

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

from pqc_sentinel import migration_rules as R
from pqc_sentinel import protocol_specs as S
from pqc_sentinel.crypto_scanner import MAX_SET, MAX_STR_SET, _cap, _vkey, scan_project
from pqc_sentinel.migration_classifier import classify_findings

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


def write(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))


def classify(tmp_path, files):
    write(tmp_path, files)
    res = scan_project([str(tmp_path)])
    return [(Path(f.file).relative_to(tmp_path).as_posix(), f, c)
            for f, c in classify_findings(res.findings, res.files)]


# ---------------------------------------------------------------- scanner: hybrid by branch
GROUPS = """
    from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519, x448

    class KeyExchange:
        def __init__(self, group):
            self._mlkem = None
            if group == "X25519MLKEM768":
                self._mlkem = mlkem.MLKEM768PrivateKey.generate()
                self._key = x25519.X25519PrivateKey.generate()
            elif group == "x25519":
                self._key = x25519.X25519PrivateKey.generate()
            elif group == "x448":
                self._key = x448.X448PrivateKey.generate()
            else:
                self._key = ec.generate_private_key(ec.SECP256R1())

        def complete(self, peer: bytes) -> bytes:
            pq = b""
            if self._mlkem is not None:
                pq = self._mlkem.decapsulate(peer[:1088])
                peer = peer[1088:]
            return pq + self._key.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
"""


def test_only_the_branch_that_runs_ml_kem_is_hybrid(tmp_path):
    write(tmp_path, {"groups.py": GROUPS})
    fs = scan_project([str(tmp_path)]).findings
    hybrid = {f.line for f in fs if f.hybrid}
    plain = {(f.line, f.algorithm.value) for f in fs if not f.hybrid}
    # line 9: X25519 next to ML-KEM in the X25519MLKEM768 branch
    assert hybrid == {9}
    # the plain X25519 / X448 / P-256 groups, and the exchange shared by all groups
    assert {11, 13, 15} <= {line for line, _ in plain}
    assert any(line == 22 for line, _ in plain)


def test_class_level_ml_kem_still_marks_other_methods_hybrid():
    fs = scan_project([str(FIXTURES / "hybrid_kex.py")]).findings
    assert {(f.line, f.operation) for f in fs if f.hybrid} == \
        {(13, "keygen"), (21, "load"), (22, "key_exchange"), (27, "load"), (27, "key_exchange")}


# ---------------------------------------------------------------- scanner: hash seed
def test_value_sort_key_does_not_use_set_order():
    a = frozenset({("t", "rsa.priv", ("x.py", 1, 0)), ("seq", frozenset({("str", "b"), ("str", "a")}))})
    b = frozenset({("seq", frozenset({("str", "a"), ("str", "b")})), ("t", "rsa.priv", ("x.py", 1, 0))})
    assert _vkey(a) == _vkey(b)
    big = frozenset(("str", str(i)) for i in range(100))
    assert _cap(big) == frozenset(sorted(big)[:MAX_STR_SET])
    classes = frozenset(("cls", f"m.C{i:03d}") for i in range(100))
    assert _cap(classes) == frozenset(sorted(classes)[:MAX_SET])


def test_report_is_the_same_for_every_hash_seed(tmp_path):
    outs = []
    for seed in ("1", "2", "3"):
        out = tmp_path / f"r{seed}.json"
        env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(ROOT))
        subprocess.run([sys.executable, "-m", "pqc_sentinel", "scan", str(FIXTURES), "--format", "json",
                        "-o", str(out)], env=env, check=False, capture_output=True)
        outs.append(json.loads(out.read_text())["findings"])
    assert outs[0] == outs[1] == outs[2]


# ---------------------------------------------------------------- classifier
def test_jose_code_that_parses_ssh_public_keys_is_not_ssh(tmp_path):
    got = classify(tmp_path, {"jwt/algorithms.py": '''
        """RSA JWS algorithms (RFC 7518 section 3.3)."""
        from cryptography.hazmat.primitives.serialization import load_pem_public_key, load_ssh_public_key

        def prepare_key(key_bytes: bytes):
            if key_bytes.startswith(b"ssh-rsa"):
                return load_ssh_public_key(key_bytes)
            return load_pem_public_key(key_bytes)
    '''})
    rules = {c.rule for _, _, c in got}
    assert got and "ssh-sig-own" not in rules
    assert rules == {"jose-own"}


def test_project_text_only_reaches_files_below_it(tmp_path):
    got = classify(tmp_path, {
        "pkg/ssh/transport.py": "MSG_KEXINIT = 20\n",
        "pkg/ssh/keys.py": """
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            def load(b):
                return load_pem_private_key(b, None)
        """,
        "docs/examples/tls_server.py": """
            from OpenSSL import crypto
            def key(pem):
                return crypto.load_privatekey(crypto.FILETYPE_PEM, pem)
        """,
    })
    by_file = {path: c for path, _, c in got}
    assert "ssh" in by_file["pkg/ssh/keys.py"].contexts
    assert "ssh" not in by_file["docs/examples/tls_server.py"].contexts


def test_identity_provider_url_in_docs_does_not_decide_library_code(tmp_path):
    got = classify(tmp_path, {
        "docs/provider.py": 'GOOGLE = "https://accounts.google.com"\n',
        "lib/jose/jws_algs.py": '''
            """JWS RSA algorithms (RFC 7518)."""
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            def sign(key, msg):
                return key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
        ''',
        "lib/oauth/google.py": '''
            TOKEN_URI = "https://oauth2.googleapis.com/token"
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            def signer(pem):
                return load_pem_private_key(pem, None)
        ''',
    })
    by_file = {path: c for path, _, c in got}
    assert by_file["lib/jose/jws_algs.py"].rule != "idp-fixed-alg"
    assert by_file["lib/oauth/google.py"].rule == "idp-fixed-alg"


def test_ssh_key_exchange_wrappers_get_kex_rules(tmp_path):
    got = classify(tmp_path, {
        "sshlib/kex_hybrid.py": 'NAME = b"mlkem768x25519-sha256"\n',
        "sshlib/crypto/ec.py": """
            import paramiko
            from cryptography.hazmat.primitives.asymmetric import ec
            class ECDH:
                def __init__(self):
                    self._priv = ec.generate_private_key(ec.SECP256R1())
                def shared(self, peer):
                    return self._priv.exchange(ec.ECDH(), peer)
        """,
    })
    mine = [(f, c) for path, f, c in got if path == "sshlib/crypto/ec.py"]
    assert mine and all(f.algorithm.value == "ECDH" for f, _ in mine)
    assert {(c.rule, c.migration_class) for _, c in mine} == {("ssh-kex-alg-legacy", "blocked_protocol")}


def test_compression_and_http_rfcs_are_neutral():
    for rfc in (1950, 1951, 1952, 7617, 4343):
        assert rfc in S.NEUTRAL_RFCS


def test_idp_fix_text_covers_certificates_too():
    fix = next(r for r in R.RULES if r["id"] == "idp-fixed-alg")["fix"]
    assert "certificate" in fix
