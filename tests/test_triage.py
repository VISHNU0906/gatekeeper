"""Triage: the mock backend is deterministic, offline, and encodes real
remediation knowledge. The LLM factory must never call the network in tests."""

from gatekeeper.models import Finding, Severity
from gatekeeper.triage import MockTriager, get_triager


def _f(cwe="CWE-89", severity=Severity.HIGH, rule_id="sqli", merged=("t1",)):
    f = Finding(tool="t1", rule_id=rule_id, message="m", severity=severity,
                file="a.py", line=10, cwe=cwe)
    f.merged_from = list(merged)
    return f


def test_mock_triage_fills_all_fields():
    f = _f()
    MockTriager().triage([f])
    assert f.triage_explanation
    assert f.triage_fix
    assert f.triage_exploitability in {"high", "medium", "low"}
    assert 0.0 <= f.triage_confidence <= 1.0


def test_known_cwe_gets_specific_guidance():
    f = _f(cwe="CWE-89")
    MockTriager().triage([f])
    assert "parameter" in f.triage_fix.lower()   # parameterized queries


def test_deterministic_across_runs():
    a, b = _f(), _f()
    MockTriager().triage([a])
    MockTriager().triage([b])
    assert a.triage_explanation == b.triage_explanation
    assert a.triage_confidence == b.triage_confidence


def test_corroboration_raises_confidence():
    lone = _f(merged=("t1",))
    both = _f(merged=("t1", "t2"))
    MockTriager().triage([lone, both])
    assert both.triage_confidence > lone.triage_confidence


def test_noisy_low_severity_single_tool_flagged_fp():
    f = _f(cwe="CWE-703", severity=Severity.LOW, rule_id="assert-used",
           merged=("bandit",))
    MockTriager().triage([f])
    assert f.triage_false_positive is True


def test_corroborated_noisy_rule_not_flagged_fp():
    f = _f(cwe="CWE-703", severity=Severity.LOW, rule_id="assert-used",
           merged=("bandit", "semgrep"))
    MockTriager().triage([f])
    assert f.triage_false_positive is False   # agreement clears it


def test_get_triager_defaults_to_mock_offline():
    # no api key -> even asking for llm degrades to mock (no network)
    t = get_triager(use_llm=True)
    assert t.backend == "mock"
