"""Baseline diffing.

The single most useful property of a security gate is that it only fails on
**new** findings. A repo with 400 pre-existing issues should not block every PR
forever; it should block the PR that *introduces* issue 401. We achieve that by
diffing the current findings against a committed ``baseline.sarif``.

Identity for diffing is deliberately **line-independent** (``Finding.fingerprint``
= hash of file + CWE class + normalized context). Raw line numbers drift when
unrelated code is inserted above a finding; keying on raw line would mark every
shifted finding as "new" after any edit and defeat the feature entirely. The
fingerprint is also written into SARIF ``partialFingerprints`` so any
SARIF-aware platform can diff the same way.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from .models import Finding


def load_baseline_fingerprints(baseline_path: Optional[Path]) -> set[str]:
    """Read fingerprints from a committed baseline SARIF. We look in
    ``result.partialFingerprints.gatekeeper/v1`` (what we emit), falling back
    to a guid/correlationGuid if present."""
    if not baseline_path:
        return set()
    p = Path(baseline_path)
    if not p.exists():
        return set()
    data = json.loads(p.read_text(encoding="utf-8"))
    fps: set[str] = set()
    for run in data.get("runs", []) or []:
        for result in run.get("results", []) or []:
            pf = result.get("partialFingerprints", {}) or {}
            fp = pf.get("gatekeeper/v1") or pf.get("primaryLocationLineHash")
            if fp:
                fps.add(fp)
            elif result.get("guid"):
                fps.add(result["guid"])
    return fps


def diff(findings: list[Finding],
         baseline_fingerprints: set[str]) -> dict:
    """Classify each finding as new / existing relative to the baseline, and
    compute which baseline fingerprints were *fixed* (present in baseline,
    absent now). Mutates each Finding's ``baseline_status``.

    Returns a summary dict: counts + the fixed set.
    """
    current_fps = set()
    new: list[Finding] = []
    existing: list[Finding] = []

    for f in findings:
        fp = f.fingerprint
        current_fps.add(fp)
        if fp in baseline_fingerprints:
            f.baseline_status = "existing"
            existing.append(f)
        else:
            f.baseline_status = "new"
            new.append(f)

    fixed = baseline_fingerprints - current_fps

    return {
        "new": new,
        "existing": existing,
        "new_count": len(new),
        "existing_count": len(existing),
        "fixed_count": len(fixed),
        "fixed_fingerprints": sorted(fixed),
        "has_baseline": bool(baseline_fingerprints),
    }
