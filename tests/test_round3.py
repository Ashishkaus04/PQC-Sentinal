"""Round 3: chained builders, eth_keys, and the structural fallback for unknown libraries."""
import os
import subprocess
import sys
from pathlib import Path

from pqc_sentinel.crypto_scanner import scan_file

FIXTURES = Path(__file__).parent / "fixtures"


def found(name):
    r = scan_file(str(FIXTURES / name))
    assert r.errors == []
    return {(f.line, f.operation) for f in r.findings}, r.findings


def test_chained_builder_and_eth_keys():
    got, fs = found("cert_chain_and_eth.py")
    assert got == {(10, "sign"), (20, "load"), (21, "sign"), (22, "verify"), (30, "load"), (34, "keygen")}
    assert all(f.confidence == "high" for f in fs)


def test_fallback_finds_unknown_libraries_with_low_confidence():
    got, fs = found("unknown_libs.py")
    expected = {(14, "load"), (15, "sign"), (19, "load"), (20, "verify"), (24, "sign"), (28, "keygen"),
                (29, "encrypt"), (33, "load"), (34, "sign"), (38, "verify")}
    assert got == expected
    for f in fs:
        assert f.confidence == ("high" if f.line == 28 else "low"), f


def test_fallback_algorithm_hints():
    _, fs = found("unknown_libs.py")
    alg = {f.line: f.algorithm.value for f in fs}
    assert alg[24] == "BLS"
    assert alg[29] == "ECDSA"     # from the tracked pyca EC key passed in


def test_fallback_never_flags_symmetric_or_stdlib():
    got, _ = found("unknown_libs.py")
    assert not any(line >= 41 for line, _ in got)


def test_curated_rows_can_be_switched_off():
    # With PQC_NO_CURATED=1, eth_keys is unknown again and only the fallback sees it.
    code = ("from pqc_sentinel.crypto_scanner import scan_file;"
            f"r=scan_file({str(FIXTURES / 'cert_chain_and_eth.py')!r});"
            "print(sorted((f.line, f.confidence) for f in r.findings))")
    env = dict(os.environ, PQC_NO_CURATED="1")
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                         cwd=Path(__file__).parent.parent, check=True).stdout
    got = dict(eval(out))
    assert got[10] == "high" and got[34] == "high"
    assert got.get(20) == "low" and got.get(21) == "low"
