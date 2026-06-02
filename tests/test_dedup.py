"""Dedup is the feature most likely to be a stub, so we test it in BOTH
directions: genuine cross-tool duplicates MUST merge, and distinct findings
MUST NOT collapse."""

from pathlib import Path

from gatekeeper.adapters import ALL_ADAPTERS
from gatekeeper.dedup import dedupe, dedup_stats
from gatekeeper.models import Finding, Severity

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = REPO_ROOT / "sample-vulnerable"


def _scan_raw():
    raw = []
    for cls in ALL_ADAPTERS:
        raw.extend(cls(force_fixture=True).run(SAMPLE).findings)
    return raw


def test_cross_tool_duplicate_merges():
    """gitleaks and semgrep both flag the hardcoded AWS key at app.py:20.
    Same (file, line, CWE-798) -> they MUST merge into one finding that records
    both tools. This is the load-bearing case that proves dedup is real."""
    merged = dedupe(_scan_raw())
    key = ("sample-vulnerable/app.py", 20, "CWE-798")
    hits = [f for f in merged if (f.file, f.line, f.cwe) == key]
    assert len(hits) == 1, "the cross-tool duplicate must collapse to one"
    assert set(hits[0].merged_from) == {"gitleaks", "semgrep"}
    assert hits[0].severity == Severity.CRITICAL   # most-severe kept


def test_distinct_dependencies_do_not_over_merge():
    """Five different vulnerable packages all sit at requirements.txt with
    line=0 and CWE-1395. A naive (file, line, cwe) key would wrongly collapse
    them to one. They must stay as five distinct findings."""
    merged = dedupe(_scan_raw())
    deps = [f for f in merged if f.cwe == "CWE-1395"]
    assert len(deps) == 5
    rule_ids = {f.rule_id for f in deps}
    assert len(rule_ids) == 5   # each advisory id preserved


def test_dedup_counts_are_consistent():
    raw = _scan_raw()
    merged = dedupe(raw)
    assert len(merged) < len(raw)            # something merged
    stats = dedup_stats(len(raw), len(merged))
    assert stats["raw"] == len(raw)
    assert stats["deduped"] == len(merged)
    assert stats["merged"] == len(raw) - len(merged)


def test_single_finding_records_its_own_tool():
    f = Finding(tool="semgrep", rule_id="x", message="m",
                severity=Severity.HIGH, file="a.py", line=1, cwe="CWE-89")
    out = dedupe([f])
    assert out[0].merged_from == ["semgrep"]


def test_line_anchored_same_class_different_rules_merge():
    """Two tools, same real location + class, different raw rule ids -> merge.
    (If rule_id were in the key unconditionally this would wrongly NOT merge.)"""
    a = Finding(tool="gitleaks", rule_id="aws-access-token", message="secret",
                severity=Severity.CRITICAL, file="a.py", line=20, cwe="CWE-798")
    b = Finding(tool="semgrep", rule_id="hardcoded-aws-key", message="secret",
                severity=Severity.HIGH, file="a.py", line=20, cwe="CWE-798")
    out = dedupe([a, b])
    assert len(out) == 1
    assert set(out[0].merged_from) == {"gitleaks", "semgrep"}
