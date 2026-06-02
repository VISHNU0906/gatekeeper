"""Baseline-diffing: new vs existing vs fixed, and the critical property that
identity is line-INDEPENDENT so code drift doesn't flood 'new'."""

from pathlib import Path

from gatekeeper.baseline import diff, load_baseline_fingerprints
from gatekeeper.models import Finding, Severity
from gatekeeper.sarif import write_sarif


def _f(rule_id="r", file="a.py", line=10, cwe="CWE-89", snippet="x = 1"):
    return Finding(tool="semgrep", rule_id=rule_id, message="m",
                   severity=Severity.HIGH, file=file, line=line, cwe=cwe,
                   snippet=snippet)


def test_no_baseline_marks_everything_new():
    findings = [_f(), _f(rule_id="r2", cwe="CWE-78")]
    d = diff(findings, set())
    assert d["new_count"] == 2
    assert d["existing_count"] == 0
    assert d["has_baseline"] is False
    assert all(f.baseline_status == "new" for f in findings)


def test_matching_baseline_marks_existing(tmp_path):
    findings = [_f(), _f(rule_id="r2", cwe="CWE-78")]
    baseline = tmp_path / "baseline.sarif"
    write_sarif(findings, baseline, merged=True)

    # rescan: identical findings -> all existing, none new
    findings2 = [_f(), _f(rule_id="r2", cwe="CWE-78")]
    fps = load_baseline_fingerprints(baseline)
    assert len(fps) == 2
    d = diff(findings2, fps)
    assert d["new_count"] == 0
    assert d["existing_count"] == 2
    assert d["has_baseline"] is True


def test_new_finding_after_baseline_is_flagged_new(tmp_path):
    baseline = tmp_path / "baseline.sarif"
    write_sarif([_f()], baseline, merged=True)
    fps = load_baseline_fingerprints(baseline)

    findings = [_f(), _f(rule_id="new-rule", cwe="CWE-22", snippet="open(p)")]
    d = diff(findings, fps)
    assert d["new_count"] == 1
    assert d["existing_count"] == 1
    new = [f for f in findings if f.baseline_status == "new"][0]
    assert new.cwe == "CWE-22"


def test_fixed_finding_detected(tmp_path):
    baseline = tmp_path / "baseline.sarif"
    write_sarif([_f(), _f(rule_id="r2", cwe="CWE-78", snippet="os.system(c)")],
                baseline, merged=True)
    fps = load_baseline_fingerprints(baseline)

    # only the first finding remains -> the second is "fixed"
    d = diff([_f()], fps)
    assert d["fixed_count"] == 1
    assert d["new_count"] == 0


def test_identity_is_line_independent_under_drift(tmp_path):
    """The interview question: insert code above a finding so its line moves.
    The fingerprint must NOT change, so the finding stays 'existing', not 'new'.
    Keying baseline on raw line would (wrongly) flag it new."""
    original = _f(line=10, snippet="query = '...' % user_id")
    baseline = tmp_path / "baseline.sarif"
    write_sarif([original], baseline, merged=True)
    fps = load_baseline_fingerprints(baseline)

    # same finding, same code, but now at line 42 (drifted)
    drifted = _f(line=42, snippet="query = '...' % user_id")
    assert drifted.fingerprint == original.fingerprint
    d = diff([drifted], fps)
    assert d["new_count"] == 0
    assert d["existing_count"] == 1
