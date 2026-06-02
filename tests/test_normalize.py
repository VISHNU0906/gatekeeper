"""Normalization: every adapter parses its native fixture into the common
Finding model, and the CWE rule-class axis resolves correctly."""

from pathlib import Path

import pytest

from gatekeeper.adapters import (CheckovAdapter, GitleaksAdapter,
                                 PipAuditAdapter, SemgrepAdapter, TrivyAdapter)
from gatekeeper.models import Severity, normalize_cwe

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = REPO_ROOT / "sample-vulnerable"


def test_semgrep_parses_fixture_into_findings():
    res = SemgrepAdapter(force_fixture=True).run(SAMPLE)
    assert res.source == "fixture"
    assert len(res.findings) >= 5
    sqli = [f for f in res.findings if f.cwe == "CWE-89"]
    assert sqli, "SQL injection (CWE-89) must be normalized"
    f = sqli[0]
    assert f.tool == "semgrep"
    assert f.file == "sample-vulnerable/app.py"   # forward slashes
    assert f.line == 28
    assert f.severity == Severity.HIGH            # Semgrep ERROR -> HIGH


def test_pip_audit_parses_each_vuln_as_a_finding():
    res = PipAuditAdapter(force_fixture=True).run(SAMPLE)
    # 5 vulnerable packages in the fixture, each a distinct finding
    assert len(res.findings) == 5
    assert all(f.cwe == "CWE-1395" for f in res.findings)
    assert all(f.file == "requirements.txt" for f in res.findings)
    assert all(f.line == 0 for f in res.findings)   # dependencies have no line


def test_gitleaks_redacts_secret_and_maps_to_cwe798():
    res = GitleaksAdapter(force_fixture=True).run(SAMPLE)
    assert len(res.findings) == 2
    aws = [f for f in res.findings if f.line == 20][0]
    assert aws.cwe == "CWE-798"
    assert aws.severity == Severity.CRITICAL
    # the raw secret must never appear verbatim in the snippet
    assert "AKIAIOSFODNN7EXAMPLEKEYAKIAIOSFODNN7EXAMPLE" not in aws.snippet
    assert "..." in aws.snippet


def test_trivy_parses_vulnerabilities_with_explicit_cwe():
    res = TrivyAdapter(force_fixture=True).run(SAMPLE)
    assert len(res.findings) >= 3
    pyyaml = [f for f in res.findings if "PyYAML" in f.snippet]
    assert pyyaml and pyyaml[0].cwe == "CWE-502"   # from Trivy CweIDs


def test_checkov_parses_only_failed_checks():
    res = CheckovAdapter(force_fixture=True).run(SAMPLE)
    # 4 failed_checks in the fixture (passed_checks ignored)
    assert len(res.findings) == 4
    classes = {f.cwe for f in res.findings}
    assert "CWE-284" in classes   # open security group
    assert "CWE-732" in classes   # public S3


@pytest.mark.parametrize("rule_id,explicit,expected", [
    ("python.lang.security.audit.formatted-sql-query", None, "CWE-89"),
    ("B608", None, "CWE-89"),
    ("aws-access-token", None, "CWE-798"),
    ("CKV_AWS_24", None, "CWE-284"),
    ("anything", "CWE-79: Cross-site Scripting", "CWE-79"),
    ("anything", ["CWE-502"], "CWE-502"),
])
def test_cwe_normalization(rule_id, explicit, expected):
    exp = explicit[0] if isinstance(explicit, list) else explicit
    assert normalize_cwe(rule_id, exp) == expected


def test_unknown_rule_gets_stable_fallback_not_a_false_merge():
    a = normalize_cwe("totally-unknown-rule-a")
    b = normalize_cwe("totally-unknown-rule-b")
    assert a != b           # different unknown rules never collapse together
    assert a.startswith("RULE:")
