"""Reporting: HTML dashboard (Jinja2), Markdown PR comment, and the SARIF file.

All three are derived from the same ``ScanReport`` so they never disagree.
Files are always written UTF-8 (critical on Windows, where cp1252 is the
default and would choke on any non-ASCII in messages/snippets).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .models import Severity
from .pipeline import ScanReport
from .sarif import validate_sarif, write_sarif

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                   Severity.LOW, Severity.INFO]


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["sev_class"] = lambda s: s.lower()
    return env


def _sorted_findings(report: ScanReport):
    """Most severe + new first -- what a reviewer wants at the top."""
    def key(f):
        return (-int(f.severity), 0 if f.baseline_status == "new" else 1, f.file)
    return sorted(report.findings, key=key)


def _context(report: ScanReport) -> dict:
    gate = report.gate
    return {
        "target": report.target,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "findings": _sorted_findings(report),
        "severity_counts": report.severity_counts,
        "severity_order": ["Critical", "High", "Medium", "Low", "Info"],
        "dedup": report.dedup,
        "baseline": report.baseline,
        "tools": report.tools_used,
        "triage_backend": report.triage_backend,
        "gate_passed": gate.passed if gate else True,
        "gate_exit": gate.exit_code if gate else 0,
        "gate_reasons": gate.reasons if gate else [],
        "gate_count": len(gate.gating_findings) if gate else 0,
        "total": len(report.findings),
        "fp_count": sum(1 for f in report.findings if f.triage_false_positive),
        "new_count": report.baseline.get("new_count", 0),
    }


def render_html(report: ScanReport) -> str:
    return _env().get_template("dashboard.html.j2").render(**_context(report))


def render_pr_comment(report: ScanReport) -> str:
    return _env().get_template("pr_comment.md.j2").render(**_context(report))


def write_reports(report: ScanReport, out_dir: Path,
                  merged_sarif: bool = True) -> dict:
    """Write SARIF + HTML + Markdown into ``out_dir``. Returns paths +
    SARIF validity so the CLI can report it."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    sarif_path = out / "gatekeeper.sarif"
    log = write_sarif(report.findings, sarif_path, merged=merged_sarif)
    sarif_ok, sarif_errors = validate_sarif(log)

    html_path = out / "gatekeeper-report.html"
    html_path.write_text(render_html(report), encoding="utf-8")

    md_path = out / "pr-comment.md"
    md_path.write_text(render_pr_comment(report), encoding="utf-8")

    return {
        "sarif": sarif_path,
        "html": html_path,
        "pr_comment": md_path,
        "sarif_valid": sarif_ok,
        "sarif_errors": sarif_errors,
    }
