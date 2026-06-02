"""Shared test fixtures. All tests run fully offline against the bundled
``fixtures/`` -- no scanners, no network, no API keys."""

import os
from pathlib import Path

import pytest

# Force fixture mode for every test so results are deterministic even if a
# scanner happens to be installed on the test machine.
os.environ["GATEKEEPER_FORCE_FIXTURES"] = "1"

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = REPO_ROOT / "sample-vulnerable"


@pytest.fixture
def sample_target() -> Path:
    return SAMPLE


@pytest.fixture
def make_finding():
    from gatekeeper.models import Finding, Severity

    def _make(tool="semgrep", rule_id="r1", file="a.py", line=10,
              cwe="CWE-89", severity=Severity.HIGH, message="msg",
              snippet="", category="sast"):
        return Finding(tool=tool, rule_id=rule_id, message=message,
                       severity=severity, file=file, line=line, cwe=cwe,
                       snippet=snippet, category=category)
    return _make
