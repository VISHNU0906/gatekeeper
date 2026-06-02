"""Policy gating: exit codes are the actual CI gate, so we test them directly."""

from gatekeeper.models import Finding, Severity
from gatekeeper.policy import EXIT_FAIL, EXIT_PASS, Policy, evaluate


def _f(severity, cwe="CWE-89", status="new", fp=False, line=10):
    f = Finding(tool="t", rule_id="r", message="m", severity=severity,
                file="a.py", line=line, cwe=cwe)
    f.baseline_status = status
    f.triage_false_positive = fp
    return f


def test_high_finding_fails_gate():
    res = evaluate([_f(Severity.HIGH)], Policy(fail_on=Severity.HIGH))
    assert res.passed is False
    assert res.exit_code == EXIT_FAIL


def test_low_finding_passes_when_threshold_high():
    res = evaluate([_f(Severity.LOW)], Policy(fail_on=Severity.HIGH))
    assert res.passed is True
    assert res.exit_code == EXIT_PASS


def test_critical_threshold_lets_high_through():
    res = evaluate([_f(Severity.HIGH)], Policy(fail_on=Severity.CRITICAL))
    assert res.passed is True


def test_new_only_ignores_preexisting_with_baseline():
    findings = [_f(Severity.CRITICAL, status="existing")]
    res = evaluate(findings, Policy(fail_on=Severity.HIGH, new_only=True),
                   has_baseline=True)
    assert res.passed is True   # pre-existing critical doesn't gate


def test_new_only_without_baseline_evaluates_all():
    findings = [_f(Severity.CRITICAL, status="new")]
    res = evaluate(findings, Policy(fail_on=Severity.HIGH, new_only=True),
                   has_baseline=False)
    assert res.passed is False  # no baseline -> everything counts


def test_false_positive_suppressed_before_gate():
    findings = [_f(Severity.CRITICAL, fp=True)]
    res = evaluate(findings, Policy(fail_on=Severity.HIGH,
                                    ignore_false_positives=True))
    assert res.passed is True   # the only finding was a triaged FP


def test_false_positive_counts_when_suppression_off():
    findings = [_f(Severity.CRITICAL, fp=True)]
    res = evaluate(findings, Policy(fail_on=Severity.HIGH,
                                    ignore_false_positives=False))
    assert res.passed is False


def test_max_findings_cap():
    findings = [_f(Severity.LOW) for _ in range(5)]
    res = evaluate(findings, Policy(fail_on=Severity.CRITICAL,
                                    max_findings=3, new_only=False))
    assert res.passed is False   # 5 > cap of 3 even though all are LOW


def test_policy_from_config_list_fail_on():
    p = Policy.from_config({"fail_on": ["critical", "high"]})
    assert p.fail_on == Severity.HIGH   # min of the list
