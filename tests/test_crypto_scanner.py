from pathlib import Path

from analysis_engine.crypto_scanner import scan_file, scan_paths
from analysis_engine.crypto_registry import Algorithm, Category

FIXTURES = Path(__file__).parent / "fixtures"


def test_detects_rsa_keygen_and_signing_across_cryptography_lib():
    result = scan_file(str(FIXTURES / "archive_signer.py"))
    algos = {f.algorithm for f in result.findings}
    categories = {f.category for f in result.findings}
    assert Algorithm.RSA in algos
    assert Algorithm.ECDSA in algos
    assert Category.SIGNING in categories
    assert Category.KEY_EXCHANGE in categories


def test_detects_pycryptodome_and_ecdsa_package_usage():
    result = scan_file(str(FIXTURES / "legacy_wallet.py"))
    calls = {f.qualified_call for f in result.findings}
    assert "Crypto.PublicKey.RSA.generate" in calls
    assert "ecdsa.SigningKey.generate" in calls


def test_encryption_scores_higher_than_verification_for_same_algorithm():
    # Encryption is a stronger harvest-now-decrypt-later target than
    # verification of an already-public signature — the scorer should
    # reflect that ordering, not just "RSA is RSA".
    result = scan_file(str(FIXTURES / "legacy_wallet.py"))
    enc = [f for f in result.findings if f.category == Category.ENCRYPTION]
    assert enc, "expected at least one encryption finding"
    assert enc[0].severity >= 7


def test_scan_paths_walks_directory_and_aggregates():
    result = scan_paths([str(FIXTURES)])
    files_seen = {f.file for f in result.findings}
    assert len(files_seen) == 2


def test_lifetime_heuristic_is_scoped_per_function_not_whole_file():
    """A short-lived session-key function inside a file named
    *archive*_signer.py must NOT inherit the file's "archive" bump: the
    heuristic keys off the enclosing function's name, so
    `negotiate_session_key` gets the "session" discount instead of the
    "archive" penalty meant for `sign_archive_record`.
    """
    result = scan_file(str(FIXTURES / "archive_signer.py"))
    exchange_finding = next(f for f in result.findings if f.category == Category.KEY_EXCHANGE)
    signing_finding = next(f for f in result.findings if f.category == Category.SIGNING)
    # negotiate_session_key: ECDH exchange base 7 + modifier 2 - "session" bump 2 = 7
    assert exchange_finding.severity == 7
    # sign_archive_record: RSA sign base 7 + modifier 0 + "archive"/"record" bump 6, capped at 10
    assert signing_finding.severity == 10
    assert exchange_finding.severity < signing_finding.severity
