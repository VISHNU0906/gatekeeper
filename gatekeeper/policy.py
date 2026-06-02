"""Policy / gate logic.

Turns a set of (triaged, baseline-classified) findings into a build verdict and
an **exit code** the CI system reads. This is the actual "gate".

Policy knobs (from a YAML/JSON config or CLI flags):

  * ``fail_on``        -- minimum severity that fails the build
                          (e.g. ``high`` -> high & critical fail).
  * ``new_only``       -- if true, only *new* findings (vs baseline) count
                          toward the gate; pre-existing debt doesn't block.
  * ``ignore_false_positives`` -- drop findings triage marked as FP before
                          applying the gate (cuts noise).
  * ``max_findings``   -- optional hard cap on total gating findings.

Exit codes:  0 = pass, 1 = fail (policy violated), 2 = error (set by CLI).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import Finding, Severity

EXIT_PASS = 0
EXIT_FAIL = 1


@dataclass
class Policy:
    fail_on: Severity = Severity.HIGH
    new_only: bool = True
    ignore_false_positives: bool = True
    max_findings: int | None = None

    @classmethod
    def from_config(cls, cfg: dict | None) -> "Policy":
        cfg = cfg or {}
        fail_on = cfg.get("fail_on", "high")
        # ``fail_on`` may be a list like ["critical", "high"] -> take the min.
        if isinstance(fail_on, (list, tuple)):
            sevs = [Severity.parse(s) for s in fail_on] or [Severity.HIGH]
            fail_on_sev = min(sevs)
        else:
            fail_on_sev = Severity.parse(fail_on)
        return cls(
            fail_on=fail_on_sev,
            new_only=bool(cfg.get("new_only", True)),
            ignore_false_positives=bool(cfg.get("ignore_false_positives", True)),
            max_findings=cfg.get("max_findings"),
        )


@dataclass
class GateResult:
    passed: bool
    exit_code: int
    gating_findings: list[Finding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    considered: int = 0

    def summary(self) -> str:
        verdict = "PASS" if self.passed else "FAIL"
        return f"GATE {verdict} (exit {self.exit_code}) -- {len(self.gating_findings)} gating finding(s)"


def evaluate(findings: list[Finding], policy: Policy,
             has_baseline: bool = False) -> GateResult:
    """Apply the policy and return a pass/fail verdict + exit code.

    Filtering order matters and is deliberate:
      1. drop triage-confirmed false positives (precision),
      2. restrict to NEW findings if ``new_only`` and a baseline exists,
      3. keep findings at/above ``fail_on`` severity,
      4. fail if any remain (or if ``max_findings`` exceeded).
    """
    reasons: list[str] = []
    pool = list(findings)

    if policy.ignore_false_positives:
        kept = [f for f in pool if not f.triage_false_positive]
        dropped = len(pool) - len(kept)
        if dropped:
            reasons.append(f"triage suppressed {dropped} likely false positive(s)")
        pool = kept

    # new_only only takes effect when we actually have a baseline to compare to;
    # otherwise (first run / no baseline) every finding is fair game.
    if policy.new_only and has_baseline:
        new_pool = [f for f in pool if f.baseline_status == "new"]
        suppressed = len(pool) - len(new_pool)
        if suppressed:
            reasons.append(
                f"baseline-diff excluded {suppressed} pre-existing finding(s)")
        pool = new_pool
    elif policy.new_only and not has_baseline:
        reasons.append("no baseline present: evaluating all findings")

    considered = len(pool)

    gating = [f for f in pool if f.severity >= policy.fail_on]
    if gating:
        reasons.append(
            f"{len(gating)} finding(s) at or above {policy.fail_on.label} "
            f"(threshold: {policy.fail_on.label})")

    over_cap = (policy.max_findings is not None
                and considered > policy.max_findings)
    if over_cap:
        reasons.append(
            f"{considered} findings exceed max_findings={policy.max_findings}")

    failed = bool(gating) or over_cap
    return GateResult(
        passed=not failed,
        exit_code=EXIT_FAIL if failed else EXIT_PASS,
        gating_findings=gating,
        reasons=reasons or ["no gating findings"],
        considered=considered,
    )
