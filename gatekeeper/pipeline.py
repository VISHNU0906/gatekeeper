"""End-to-end orchestration: scan -> normalize -> dedup -> triage ->
baseline-diff -> policy. The CLI and the GitHub Action both call this so there
is exactly one code path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .adapters import ALL_ADAPTERS, Adapter
from .baseline import diff, load_baseline_fingerprints
from .dedup import dedupe, dedup_stats
from .models import Finding
from .policy import GateResult, Policy, evaluate
from .triage import get_triager


@dataclass
class ScanReport:
    target: str
    raw_findings: list[Finding]
    findings: list[Finding]                 # deduped + triaged + classified
    adapter_results: list = field(default_factory=list)
    dedup: dict = field(default_factory=dict)
    baseline: dict = field(default_factory=dict)
    gate: Optional[GateResult] = None
    triage_backend: str = "mock"

    # convenience aggregates for the report layer
    @property
    def severity_counts(self) -> dict:
        out = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in self.findings:
            out[f.severity.label] = out.get(f.severity.label, 0) + 1
        return out

    @property
    def tools_used(self) -> list[dict]:
        return [
            {"tool": r.tool, "source": r.source,
             "available": r.tool_available, "count": len(r.findings),
             "error": r.error}
            for r in self.adapter_results
        ]


def run_pipeline(
    target: Path,
    policy: Policy,
    adapters: Optional[list[Adapter]] = None,
    baseline_path: Optional[Path] = None,
    use_llm: bool = False,
    force_fixture: bool = False,
) -> ScanReport:
    target = Path(target)
    if adapters is None:
        adapters = [cls(force_fixture=force_fixture) for cls in ALL_ADAPTERS]

    # 1. Scan with every adapter (real tool if present, else fixture).
    adapter_results = []
    raw: list[Finding] = []
    for ad in adapters:
        res = ad.run(target)
        adapter_results.append(res)
        raw.extend(res.findings)

    # 2. Dedup / merge across tools on the normalized CWE axis.
    deduped = dedupe(raw)
    dstats = dedup_stats(len(raw), len(deduped))

    # 3. LLM-assisted triage (mock by default).
    triager = get_triager(use_llm=use_llm)
    triager.triage(deduped)

    # 4. Baseline diff (line-independent fingerprints).
    baseline_fps = load_baseline_fingerprints(baseline_path)
    bdiff = diff(deduped, baseline_fps)

    # 5. Policy gate.
    gate = evaluate(deduped, policy, has_baseline=bdiff["has_baseline"])

    return ScanReport(
        target=str(target).replace("\\", "/"),
        raw_findings=raw,
        findings=deduped,
        adapter_results=adapter_results,
        dedup=dstats,
        baseline=bdiff,
        gate=gate,
        triage_backend=triager.backend,
    )
