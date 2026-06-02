"""GATEKEEPER command-line interface.

  gatekeeper scan <path> [--policy cfg] [--baseline b.sarif] [--fail-on high]
                         [--out reports] [--llm] [--new-only/--all]
  gatekeeper baseline <path> [--out baseline.sarif]   # snapshot a baseline
  gatekeeper version

``scan`` exits 0 (gate pass), 1 (gate fail / policy violated), or 2 (error).
That exit code is the actual CI gate.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click

from . import __version__
from .config import load_policy_config
from .models import Severity
from .pipeline import run_pipeline
from .policy import Policy
from .report import write_reports
from .sarif import validate_sarif, write_sarif

EXIT_ERROR = 2


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="gatekeeper")
def cli() -> None:
    """GATEKEEPER — a CI/CD security gate.

    Aggregates SAST, SCA, secret, IaC and container scanners into normalized
    SARIF, dedupes, triages, baseline-diffs, and gates the build by policy.
    """


@cli.command()
@click.argument("path", type=click.Path(exists=True, file_okay=False,
                                         path_type=Path))
@click.option("--policy", "policy_path", type=click.Path(path_type=Path),
              default=None, help="Policy config (YAML/JSON).")
@click.option("--baseline", "baseline_path", type=click.Path(path_type=Path),
              default=None, help="Committed baseline SARIF to diff against.")
@click.option("--fail-on", type=click.Choice(
    ["critical", "high", "medium", "low"], case_sensitive=False),
    default=None, help="Min severity that fails the build (overrides config).")
@click.option("--new-only/--all", "new_only", default=None,
              help="Gate only on NEW findings vs baseline (default) / all.")
@click.option("--out", "out_dir", type=click.Path(path_type=Path),
              default=Path("gatekeeper-reports"),
              help="Output directory for SARIF + HTML + PR comment.")
@click.option("--llm", is_flag=True, default=False,
              help="Use real LLM triage (needs GATEKEEPER_LLM_API_KEY); "
                   "falls back to mock if absent.")
@click.option("--force-fixture", is_flag=True, default=False,
              help="Ignore installed scanners; use fixtures (deterministic).")
@click.option("--quiet", is_flag=True, default=False, help="Less output.")
def scan(path: Path, policy_path, baseline_path, fail_on, new_only,
         out_dir, llm, force_fixture, quiet) -> None:
    """Scan PATH and gate by policy. Exit code 0=pass, 1=fail, 2=error."""
    try:
        cfg = load_policy_config(policy_path)
        if fail_on:
            cfg["fail_on"] = fail_on
        if new_only is not None:
            cfg["new_only"] = new_only
        policy = Policy.from_config(cfg)

        report = run_pipeline(
            target=path,
            policy=policy,
            baseline_path=baseline_path,
            use_llm=llm,
            force_fixture=force_fixture,
        )

        paths = write_reports(report, out_dir)

        if not quiet:
            _print_summary(report, paths, policy)

        # SARIF validity is part of the contract; warn loudly if it's off but
        # don't mask the policy exit code with it.
        if not paths["sarif_valid"]:
            click.echo(click.style(
                "WARNING: emitted SARIF failed validation:", fg="yellow"),
                err=True)
            for e in paths["sarif_errors"][:5]:
                click.echo(f"  - {e}", err=True)

        sys.exit(report.gate.exit_code)

    except SystemExit:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        click.echo(click.style(f"GATEKEEPER error: {exc}", fg="red"), err=True)
        sys.exit(EXIT_ERROR)


@cli.command()
@click.argument("path", type=click.Path(exists=True, file_okay=False,
                                         path_type=Path))
@click.option("--out", "out_path", type=click.Path(path_type=Path),
              default=Path("baseline.sarif"),
              help="Where to write the baseline SARIF.")
@click.option("--force-fixture", is_flag=True, default=False)
def baseline(path: Path, out_path: Path, force_fixture: bool) -> None:
    """Snapshot current findings as a committed baseline SARIF.

    Commit the result; future ``scan --baseline baseline.sarif`` runs will only
    gate on findings introduced *after* this snapshot.
    """
    policy = Policy()
    report = run_pipeline(target=path, policy=policy,
                          force_fixture=force_fixture)
    log = write_sarif(report.findings, out_path, merged=True)
    ok, errors = validate_sarif(log)
    click.echo(f"Wrote baseline with {len(report.findings)} finding(s) -> {out_path}")
    click.echo(f"SARIF valid: {ok}")
    if not ok:
        for e in errors[:5]:
            click.echo(f"  - {e}", err=True)
    sys.exit(0 if ok else EXIT_ERROR)


def _print_summary(report, paths, policy: Policy) -> None:
    g = report.gate
    sc = report.severity_counts
    color = "green" if g.passed else "red"
    click.echo(click.style(f"\n  GATEKEEPER  {report.target}", bold=True))
    click.echo("  " + "-" * 52)
    src = ", ".join(
        f"{t['tool']}={'tool' if t['source']=='tool' else 'fixture'}({t['count']})"
        for t in report.tools_used)
    click.echo(f"  scanners : {src}")
    click.echo(f"  findings : {report.dedup['raw']} raw -> "
               f"{report.dedup['deduped']} after dedup "
               f"({report.dedup['merged']} merged)")
    click.echo(f"  severity : Crit={sc['Critical']} High={sc['High']} "
               f"Med={sc['Medium']} Low={sc['Low']} Info={sc['Info']}")
    click.echo(f"  baseline : {report.baseline['new_count']} new, "
               f"{report.baseline['existing_count']} existing, "
               f"{report.baseline['fixed_count']} fixed")
    click.echo(f"  triage   : backend={report.triage_backend}, "
               f"{sum(1 for f in report.findings if f.triage_false_positive)} "
               f"likely FP suppressed")
    click.echo(f"  reports  : {paths['sarif'].name} (valid={paths['sarif_valid']}), "
               f"{paths['html'].name}, {paths['pr_comment'].name}")
    click.echo("  " + "-" * 52)
    for r in g.reasons:
        click.echo(f"  - {r}")
    verdict = "PASS" if g.passed else "FAIL"
    click.echo(click.style(f"  GATE {verdict}  (exit {g.exit_code})\n",
                           fg=color, bold=True))


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
