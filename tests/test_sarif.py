"""SARIF validity is the load-bearing claim (the resume bullet is about SARIF).
We validate emitted logs against the vendored official OASIS 2.1.0 schema."""

import json
from pathlib import Path

from gatekeeper.models import Finding, Severity
from gatekeeper.sarif import (SARIF_VERSION, build_sarif, validate_sarif,
                              write_sarif)


def _findings():
    return [
        Finding(tool="semgrep", rule_id="sqli", message="SQL injection",
                severity=Severity.HIGH, file="app.py", line=28, end_line=28,
                cwe="CWE-89", snippet="query = '...' % x", category="sast"),
        # a line-less dependency finding (the case that previously broke SARIF)
        Finding(tool="pip-audit", rule_id="CVE-1", message="vuln dep",
                severity=Severity.HIGH, file="requirements.txt", line=0,
                cwe="CWE-1395", snippet="flask==0.1", category="sca"),
    ]


def test_emitted_sarif_validates_against_official_schema():
    log = build_sarif(_findings(), merged=True)
    ok, errors = validate_sarif(log)
    assert ok, f"SARIF must validate; errors: {errors}"


def test_sarif_required_shape():
    log = build_sarif(_findings(), merged=True)
    assert log["version"] == SARIF_VERSION == "2.1.0"
    assert "$schema" in log
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "GATEKEEPER"
    for result in run["results"]:
        assert result["ruleId"]
        assert result["message"]["text"]
        assert result["locations"]
        # the line-independent baseline fingerprint must be present
        assert result["partialFingerprints"]["gatekeeper/v1"]


def test_lineless_finding_has_no_invalid_region():
    """A region with only a snippet and no startLine is invalid SARIF. The
    line-less dependency finding must omit the region entirely."""
    log = build_sarif(_findings(), merged=True)
    dep = [r for r in log["runs"][0]["results"]
           if r["properties"]["tool"] == "pip-audit"][0]
    ploc = dep["locations"][0]["physicalLocation"]
    assert "region" not in ploc


def test_one_run_per_tool_mode():
    log = build_sarif(_findings(), merged=False)
    names = {run["tool"]["driver"]["name"] for run in log["runs"]}
    assert names == {"semgrep", "pip-audit"}
    ok, errors = validate_sarif(log)
    assert ok, errors


def test_write_sarif_roundtrip(tmp_path):
    path = tmp_path / "out.sarif"
    write_sarif(_findings(), path, merged=True)
    reloaded = json.loads(path.read_text(encoding="utf-8"))
    ok, _ = validate_sarif(reloaded)
    assert ok


def test_forward_slash_uris_only():
    f = Finding(tool="semgrep", rule_id="r", message="m",
                severity=Severity.HIGH, file="src\\win\\path.py", line=3,
                cwe="CWE-89")
    log = build_sarif([f], merged=True)
    uri = log["runs"][0]["results"][0]["locations"][0][
        "physicalLocation"]["artifactLocation"]["uri"]
    assert "\\" not in uri
    assert uri == "src/win/path.py"
