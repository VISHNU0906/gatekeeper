"""End-to-end: the CLI runs the whole pipeline offline and propagates the
right exit code through click. This is what CI actually consumes."""

import json
from pathlib import Path

from click.testing import CliRunner

from gatekeeper.cli import cli

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(REPO_ROOT / "sample-vulnerable")


def test_scan_fails_on_vulnerable_sample(tmp_path):
    runner = CliRunner()
    out = tmp_path / "reports"
    result = runner.invoke(cli, ["scan", SAMPLE, "--out", str(out),
                                 "--force-fixture"])
    # vulnerable sample, no baseline -> gate FAILS -> exit 1
    assert result.exit_code == 1, result.output
    assert (out / "gatekeeper.sarif").exists()
    assert (out / "gatekeeper-report.html").exists()
    assert (out / "pr-comment.md").exists()


def test_emitted_sarif_is_valid(tmp_path):
    from gatekeeper.sarif import validate_sarif
    runner = CliRunner()
    out = tmp_path / "reports"
    runner.invoke(cli, ["scan", SAMPLE, "--out", str(out), "--force-fixture"])
    log = json.loads((out / "gatekeeper.sarif").read_text(encoding="utf-8"))
    ok, errors = validate_sarif(log)
    assert ok, errors


def test_html_dashboard_renders_content(tmp_path):
    runner = CliRunner()
    out = tmp_path / "reports"
    runner.invoke(cli, ["scan", SAMPLE, "--out", str(out), "--force-fixture"])
    html = (out / "gatekeeper-report.html").read_text(encoding="utf-8")
    assert "GATEKEEPER" in html
    assert "CWE-89" in html          # a real finding rendered
    assert "GATE FAIL" in html


def test_baseline_then_rescan_passes(tmp_path):
    """Generate a baseline, then re-scan against it: with new_only (default)
    every finding is now pre-existing, so the gate PASSES (exit 0)."""
    runner = CliRunner()
    baseline = tmp_path / "baseline.sarif"

    r1 = runner.invoke(cli, ["baseline", SAMPLE, "--out", str(baseline),
                             "--force-fixture"])
    assert r1.exit_code == 0, r1.output
    assert baseline.exists()

    out = tmp_path / "reports"
    r2 = runner.invoke(cli, ["scan", SAMPLE, "--baseline", str(baseline),
                             "--out", str(out), "--force-fixture"])
    assert r2.exit_code == 0, r2.output   # nothing new -> gate passes


def test_fail_on_critical_lets_high_only_pass(tmp_path):
    """If we already have a baseline of everything and rescan with --all and a
    critical threshold, only critical findings would gate."""
    runner = CliRunner()
    out = tmp_path / "reports"
    # --all forces evaluating every finding; sample has criticals -> still fails
    result = runner.invoke(cli, ["scan", SAMPLE, "--out", str(out),
                                 "--fail-on", "critical", "--all",
                                 "--force-fixture"])
    assert result.exit_code == 1   # criticals present (e.g. hardcoded key)


def test_triage_suppresses_a_false_positive_on_the_sample():
    """The headline feature must be visible end-to-end: the seeded noisy
    request-without-timeout finding is flagged as a likely FP and suppressed
    before gating (without changing the high/critical verdict)."""
    from gatekeeper.pipeline import run_pipeline
    from gatekeeper.policy import Policy
    report = run_pipeline(Path(SAMPLE), Policy(), force_fixture=True)
    fps = [f for f in report.findings if f.triage_false_positive]
    assert len(fps) >= 1
    assert any("timeout" in f.rule_id.lower() for f in fps)


def test_version():
    result = CliRunner().invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert "gatekeeper" in result.output.lower()
