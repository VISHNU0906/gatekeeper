"""Semgrep adapter (SAST).

Real output: ``semgrep --json`` ->
  { "results": [ { "check_id", "path", "start": {"line"}, "end": {"line"},
                   "extra": { "message", "severity",
                              "metadata": {"cwe": [...]},
                              "lines": "<source snippet>" } } ], ... }
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..models import Finding, Severity, normalize_cwe
from .base import Adapter


class SemgrepAdapter(Adapter):
    name = "semgrep"
    binary = "semgrep"
    category = "sast"

    def build_command(self, target: Path) -> Optional[list[str]]:
        return [
            "semgrep",
            "--config", "auto",
            "--json",
            "--quiet",
            "--no-git-ignore",
            str(target),
        ]

    def parse(self, raw: object, target: Path) -> list[Finding]:
        findings: list[Finding] = []
        results = raw.get("results", []) if isinstance(raw, dict) else []
        for r in results:
            extra = r.get("extra", {}) or {}
            metadata = extra.get("metadata", {}) or {}
            cwe_raw = metadata.get("cwe")
            if isinstance(cwe_raw, list):
                cwe_raw = cwe_raw[0] if cwe_raw else None
            rule_id = r.get("check_id", "semgrep.unknown")
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=rule_id,
                    message=(extra.get("message") or rule_id).strip(),
                    severity=Severity.parse(extra.get("severity")),
                    file=r.get("path", ""),
                    line=(r.get("start", {}) or {}).get("line", 0),
                    end_line=(r.get("end", {}) or {}).get("line"),
                    cwe=normalize_cwe(rule_id, cwe_raw),
                    category=self.category,
                    snippet=(extra.get("lines") or "").strip(),
                    help_uri=(metadata.get("source") or metadata.get("references", [""])[0]
                              if isinstance(metadata.get("references"), list)
                              else metadata.get("source", "")) or "",
                )
            )
        return findings

    def _empty_raw(self) -> object:
        return {"results": [], "errors": []}
