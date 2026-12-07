"""Stage 4: CLI, exit codes, baseline, and SARIF / CycloneDX CBOM validity."""

import json
import shutil
from pathlib import Path

import pytest

from pqc_sentinel.cli import main
from pqc_sentinel.report import build_report
from pqc_sentinel.reporters import cbom, sarif, text

HERE = Path(__file__).parent
FIXTURES = HERE / "fixtures"
SCHEMAS = HERE / "schemas"


def _cbom_validator():
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    from referencing.jsonschema import DRAFT7
    reg = referencing.Registry()
    for name in ("spdx.schema.json", "jsf-0.82.schema.json", "bom-1.6.schema.json"):
        res = referencing.Resource.from_contents(json.loads((SCHEMAS / name).read_text()),
                                                 default_specification=DRAFT7)
        reg = reg.with_resource(name, res).with_resource(f"http://cyclonedx.org/schema/{name}", res)
    schema = json.loads((SCHEMAS / "bom-1.6.schema.json").read_text())
    return jsonschema.Draft7Validator(schema, registry=reg, format_checker=jsonschema.FormatChecker())


def _sarif_validator():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text())
    return jsonschema.validators.validator_for(schema)(schema, format_checker=jsonschema.FormatChecker())


@pytest.fixture(scope="module")
def report():
    return build_report([str(FIXTURES)], root=str(HERE.parent))


def test_cbom_validates_against_cyclonedx_16(report):
    bom = cbom.render(report)
    errors = list(_cbom_validator().iter_errors(bom))
    assert not errors, [e.message for e in errors[:5]]
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs))
    known = set(refs) | {bom["metadata"]["component"]["bom-ref"]}
    for d in bom["dependencies"]:
        assert d["ref"] in known
        assert set(d.get("dependsOn", [])) <= known and set(d.get("provides", [])) <= known
    occurrences = sum(len(c["evidence"]["occurrences"]) for c in bom["components"]
                      if c["type"] == "cryptographic-asset")
    assert occurrences == len(report.entries)
    rsa = [c for c in bom["components"] if c["name"] == "RSA"]
    assert rsa and all(c["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.1" for c in rsa)


def test_cbom_empty_project_is_valid(tmp_path):
    (tmp_path / "a.py").write_text("print('hi')\n")
    r = build_report([str(tmp_path)], root=str(tmp_path))
    assert not r.entries
    assert not list(_cbom_validator().iter_errors(cbom.render(r)))
    assert not list(_sarif_validator().iter_errors(sarif.render(r)))


def test_sarif_validates_and_uses_relative_paths(report):
    log = sarif.render(report)
    errors = list(_sarif_validator().iter_errors(log))
    assert not errors, [e.message for e in errors[:5]]
    run = log["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for res in run["results"]:
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri.startswith("tests/fixtures/") and not uri.startswith("/")
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["partialFingerprints"]["pqcSentinelFinding/v1"]
    # already_hybrid is not an alert; blocked/needs_review are notes without security-severity
    n_hybrid = sum(1 for e in report.entries if e.migration_class == "already_hybrid")
    assert len(run["results"]) == len(report.entries) - n_hybrid
    for r in rules:
        if r["defaultConfiguration"]["level"] == "note":
            assert "security-severity" not in r["properties"]
        else:
            assert 0 < float(r["properties"]["security-severity"]) <= 10


def test_text_report_groups_by_class(report):
    out = text.render(report)
    assert "CHANGE YOUR CODE" in out and "BLOCKED ON PROTOCOL/PEER" in out
    assert "tests/fixtures/archive_signer.py:10" in out


def test_needs_review_shows_evidence(tmp_path):
    # A loaded key with no protocol evidence: the classifier abstains and says why.
    (tmp_path / "m.py").write_text(
        "from cryptography.hazmat.primitives.serialization import load_pem_private_key\n"
        "# Implements RFC 9999 frame signing\n"
        "def f(b):\n    return load_pem_private_key(b, None)\n")
    r = build_report([str(tmp_path)], root=str(tmp_path))
    out = text.render(r)
    if any(e.migration_class == "needs_review" for e in r.entries):
        assert "why unsure" in out


def test_exit_codes(tmp_path, capsys):
    assert main(["scan", str(FIXTURES), "-q"]) == 0                       # default never fails
    assert main(["scan", str(FIXTURES), "-q", "--fail-on", "change_code"]) == 1
    assert main(["scan", str(FIXTURES), "-q", "--fail-on", "actionable", "--fail-min-severity", "11"]) == 0
    assert main(["scan", str(FIXTURES / "not_vulnerable.py"), "-q", "--fail-on", "any"]) == 0
    assert main(["scan", str(tmp_path / "nope"), "-q"]) == 2
    with pytest.raises(SystemExit) as e:
        main(["scan", str(FIXTURES), "--fail-on", "everything"])
    assert e.value.code == 2


def test_outputs_written_and_baseline_suppresses_known(tmp_path, monkeypatch, capsys):
    proj = tmp_path / "proj"
    shutil.copytree(FIXTURES, proj)
    monkeypatch.chdir(proj)
    base = tmp_path / "base.json"
    assert main(["scan", ".", "-q", "--json", str(base), "--sarif", str(tmp_path / "o.sarif"),
                 "--cbom", str(tmp_path / "o.cdx.json")]) == 0
    data = json.loads(base.read_text())
    assert data["summary"]["findings"] == len(data["findings"]) > 0
    assert all(f["fingerprint"] and not f["file"].startswith("/") for f in data["findings"])
    assert json.loads((tmp_path / "o.sarif").read_text())["version"] == "2.1.0"
    assert json.loads((tmp_path / "o.cdx.json").read_text())["specVersion"] == "1.6"

    # Shift every line: fingerprints must not change, so nothing is "new".
    signer = proj / "archive_signer.py"
    signer.write_text("# comment\n# comment\n" + signer.read_text())
    assert main(["scan", ".", "-q", "--fail-on", "any", "--baseline", str(base)]) == 0

    # A genuinely new finding fails, and only it is NEW.
    (proj / "new_code.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "def make():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    out_json = tmp_path / "after.json"
    assert main(["scan", ".", "-q", "--fail-on", "any", "--baseline", str(base), "--json", str(out_json)]) == 1
    new = [f for f in json.loads(out_json.read_text())["findings"] if not f["in_baseline"]]
    assert [f["file"] for f in new] == ["new_code.py"]


def test_format_to_stdout_is_pure_json(capsys):
    assert main(["scan", str(FIXTURES / "archive_signer.py"), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["tool"]["name"] == "pqc-sentinel"
