"""Cross-tool deduplication and merge.

Aggregating five scanners means the *same* weakness is frequently reported by
more than one tool (e.g. a hardcoded AWS key flagged by both gitleaks and
Semgrep, or the same CVE reported twice). Without dedup the dashboard and the
gate double-count, which destroys *precision*. The normalized rule-class axis
(CWE) is what makes this possible across heterogeneous tools.

Dedup identity = ``(file, line, cwe)`` -- the ``Finding.dedup_key``. Within a
single scan the code state is fixed, so line *is* a legitimate part of the key.
(Baseline diffing across commits uses a different, line-independent identity --
see ``baseline.py``.)
"""

from __future__ import annotations

from .models import Finding


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse duplicate findings, keeping the most severe representative and
    recording every tool that contributed (``merged_from``)."""
    groups: dict[tuple, list[Finding]] = {}
    order: list[tuple] = []
    for f in findings:
        key = f.dedup_key
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    merged: list[Finding] = []
    for key in order:
        group = groups[key]
        if len(group) == 1:
            primary = group[0]
            primary.merged_from = [primary.tool]
            merged.append(primary)
            continue

        # Keep the highest-severity finding as the representative; if tied,
        # keep the one with the richest message.
        primary = max(group, key=lambda f: (int(f.severity), len(f.message)))
        contributors = sorted({f.tool for f in group})
        primary.merged_from = contributors
        # Prefer a non-empty snippet / help_uri from any contributor.
        if not primary.snippet:
            primary.snippet = next((f.snippet for f in group if f.snippet), "")
        if not primary.help_uri:
            primary.help_uri = next((f.help_uri for f in group if f.help_uri), "")
        merged.append(primary)

    return merged


def dedup_stats(before: int, after: int) -> dict:
    removed = max(0, before - after)
    rate = (removed / before) if before else 0.0
    return {"raw": before, "deduped": after, "merged": removed,
            "merge_rate": round(rate, 3)}
