"""Scanner tests. Each fixture is real, runnable code (see test_fixtures_run.py);
expectations are written per line so a regression shows exactly what changed."""

from pathlib import Path

import pytest

from pqc_sentinel.crypto_registry import Algorithm, Category
from pqc_sentinel.crypto_scanner import _lifetime_adjustment, scan_file, scan_paths, scan_project

FIXTURES = Path(__file__).parent / "fixtures"


def found(result, name=None):
    return {(Path(f.file).name, f.line, f.operation, f.algorithm.value)
            for f in result.findings if name is None or Path(f.file).name == name}


def test_pyca_rsa_pss_sign_and_ecdh_exchange():
    r = scan_file(str(FIXTURES / "archive_signer.py"))
    assert found(r) == {
        ("archive_signer.py", 10, "keygen", "RSA"),
        ("archive_signer.py", 11, "sign", "RSA"),
        # ec.generate_private_key is ECDH here because the key is only used in exchange()
        ("archive_signer.py", 21, "keygen", "ECDH"),
        ("archive_signer.py", 22, "key_exchange", "ECDH"),
    }


def test_pycryptodome_schemes_and_ecdsa_package():
    r = scan_file(str(FIXTURES / "legacy_wallet.py"))
    assert found(r) == {
        ("legacy_wallet.py", 10, "keygen", "RSA"),
        ("legacy_wallet.py", 12, "encrypt", "RSA"),     # PKCS1_OAEP cipher built from the key
        ("legacy_wallet.py", 17, "load", "RSA"),        # RSA.import_key
        ("legacy_wallet.py", 18, "decrypt", "RSA"),
        ("legacy_wallet.py", 22, "keygen", "ECDSA"),
        ("legacy_wallet.py", 23, "sign", "ECDSA"),
    }


def test_rsa_newkeys_tuple_unpacking():
    r = scan_file(str(FIXTURES / "rsa_pkg_backup.py"))
    assert found(r) == {
        ("rsa_pkg_backup.py", 7, "keygen", "RSA"),
        ("rsa_pkg_backup.py", 8, "encrypt", "RSA"),
        ("rsa_pkg_backup.py", 13, "decrypt", "RSA"),
    }


def test_keys_followed_through_self_classmethods_and_jwt_config():
    r = scan_file(str(FIXTURES / "token_service.py"))
    assert found(r) == {
        ("token_service.py", 17, "load", "RSA"),     # algorithm learnt from the PKCS1v15 sign
        ("token_service.py", 21, "sign", "RSA"),     # self._key, set via cls(private_key)
        ("token_service.py", 24, "config", "RSA"),   # jwt.encode(..., algorithm="RS256")
        ("token_service.py", 34, "load", "RSA"),     # cert.public_key()
        ("token_service.py", 38, "verify", "RSA"),   # self._pubkey
    }


def test_x25519_attribute_flow_and_pynacl():
    r = scan_file(str(FIXTURES / "x25519_handshake.py"))
    assert found(r) == {
        ("x25519_handshake.py", 12, "keygen", "X25519"),
        ("x25519_handshake.py", 16, "load", "X25519"),
        ("x25519_handshake.py", 17, "key_exchange", "X25519"),   # self.key set in another method
        ("x25519_handshake.py", 21, "load", "Ed25519"),
        ("x25519_handshake.py", 22, "sign", "Ed25519"),
        ("x25519_handshake.py", 26, "load", "Ed25519"),
        ("x25519_handshake.py", 27, "verify", "Ed25519"),
    }


def test_paramiko_high_level_apis():
    r = scan_file(str(FIXTURES / "ssh_deploy.py"))
    assert found(r) == {
        ("ssh_deploy.py", 8, "keygen", "RSA"),
        ("ssh_deploy.py", 13, "load", "ANY"),
        ("ssh_deploy.py", 16, "key_exchange", "ANY"),   # SSHClient.connect does kex + host key check
    }


def test_handrolled_dh_with_pow_is_low_confidence():
    r = scan_file(str(FIXTURES / "dh_handrolled.py"))
    assert found(r) == {
        ("dh_handrolled.py", 15, "keygen", "DH"),
        ("dh_handrolled.py", 18, "key_exchange", "DH"),
    }
    assert {f.confidence for f in r.findings} == {"low"}


def test_cross_module_flow_needs_project_scan():
    project = scan_project([str(FIXTURES / "keystore")])
    assert found(project) == {
        ("loader.py", 7, "load", "ECDSA"),
        ("service.py", 15, "sign", "ECDSA"),
    }
    # On its own, service.py still gets the sign() from the ECDSA argument, but
    # cannot know where the key came from.
    alone = scan_file(str(FIXTURES / "keystore" / "service.py"))
    assert found(alone) == {("service.py", 15, "sign", "ECDSA")}
    assert alone.findings[0].evidence == "argument"


def test_no_findings_for_pq_symmetric_hashes_or_own_wrappers():
    r = scan_file(str(FIXTURES / "not_vulnerable.py"))
    assert r.findings == []


def test_severity_reflects_operation_and_lifetime():
    r = scan_file(str(FIXTURES / "archive_signer.py"))
    sign = next(f for f in r.findings if f.category == Category.SIGNING)
    exchange = next(f for f in r.findings if f.category == Category.KEY_EXCHANGE)
    # sign_archive_record: RSA 7 + sign 0 + "archive" 3 + "record" 3, capped at 10
    assert sign.severity == 10
    # negotiate_session_key: ECDH 7 + exchange 2 - "session" 2
    assert exchange.severity == 7


def test_lifetime_heuristic_matches_whole_words_only():
    assert _lifetime_adjustment("attempt_upload") == 0          # used to match "temp"
    assert _lifetime_adjustment("contemplate") == 0
    assert _lifetime_adjustment("write_temp_file") == -2
    assert _lifetime_adjustment("negotiateSessionKey") == -2    # camelCase split
    assert _lifetime_adjustment("backup_vault") == 6


def test_scan_paths_walks_directory_and_aggregates():
    r = scan_paths([str(FIXTURES)])
    files = {Path(f.file).name for f in r.findings}
    assert files == {"archive_signer.py", "legacy_wallet.py", "rsa_pkg_backup.py", "token_service.py",
                     "x25519_handshake.py", "ssh_deploy.py", "dh_handrolled.py", "loader.py", "service.py",
                     "pq_verifier.py", "hybrid_kex.py", "coincurve_wallet.py", "jwt_runtime.py",
                     "cloud_signers.py", "cli_crypto.py", "unknown_libs.py", "cert_chain_and_eth.py"}
    assert r.errors == []


def test_skips_virtualenvs_and_build_dirs(tmp_path):
    vuln = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"
    (tmp_path / "app.py").write_text(vuln)
    for d in (".venv/lib/python3.12/site-packages", "venv", "custom_env/lib", "build", "node_modules/x"):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        (tmp_path / d / "dep.py").write_text(vuln)
    (tmp_path / "custom_env" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    r = scan_paths([str(tmp_path)])
    assert {Path(f.file).relative_to(tmp_path).as_posix() for f in r.findings} == {"app.py"}


def test_non_utf8_and_unparseable_files_do_not_crash(tmp_path):
    latin1 = ("# -*- coding: latin-1 -*-\n# Schl\xfcssel\n"
              "from cryptography.hazmat.primitives.asymmetric import ec\n"
              "k = ec.generate_private_key(ec.SECP256R1())\n").encode("latin-1")
    (tmp_path / "latin1_mod.py").write_bytes(latin1)
    (tmp_path / "no_cookie.py").write_bytes(b"x = '\xff\xfe'\nimport rsa\npub, priv = rsa.newkeys(512)\n")
    (tmp_path / "py2.py").write_text("print 'hello'\n")
    r = scan_paths([str(tmp_path)])
    assert {(Path(f.file).name, f.line) for f in r.findings} == {("latin1_mod.py", 4), ("no_cookie.py", 3)}
    assert [Path(e["file"]).name for e in r.errors] == ["py2.py"]


def test_exclude_tests_option(tmp_path):
    vuln = "import rsa\npub, priv = rsa.newkeys(512)\n"
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text(vuln)
    (tmp_path / "lib.py").write_text(vuln)
    names = lambda r: {Path(f.file).name for f in r.findings}
    assert names(scan_paths([str(tmp_path)])) == {"lib.py", "test_x.py"}
    assert names(scan_paths([str(tmp_path)], include_tests=False)) == {"lib.py"}


def test_json_output_is_serialisable(tmp_path):
    import json
    from pqc_sentinel.cli import main
    out = tmp_path / "inv.json"
    main(["scan", str(FIXTURES), "--json", str(out)])
    data = json.loads(out.read_text())
    assert len(data["findings"]) == 85     # 32 original + 37 round 2 + 16 round 3 fixtures
    assert {"algorithm", "operation", "confidence", "line", "file", "status"} <= set(data["findings"][0])
