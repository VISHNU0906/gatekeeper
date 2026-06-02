"""Checkov adapter (IaC misconfiguration scan).

Real output: ``checkov -d <dir> -o json`` ->
  { "check_type": "terraform",
    "results": { "passed_checks": [...], "failed_checks": [
        {"check_id","check_name","file_path","file_line_range":[s,e],
         "resource","severity","guideline"} ] } }

Checkov can also emit a *list* of such blocks (one per framework). We handle
both. Only ``failed_checks`` become findings.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..models import Finding, Severity, normalize_cwe
from .base import Adapter


class CheckovAdapter(Adapter):
    name = "checkov"
    binary = "checkov"
    category = "iac"

    def build_command(self, target: Path) -> Optional[list[str]]:
        return [
            "checkov",
            "-d", str(target),
            "-o", "json",
            "--compact",
            "--quiet",
        ]

    def parse(self, raw: object, target: Path) -> list[Finding]:
        blocks = raw if isinstance(raw, list) else [raw]
        findings: list[Finding] = []
        for block in blocks:
            if not isinstance(block, dict):
                continue
            results = block.get("results", {}) or {}
            for fc in results.get("failed_checks", []) or []:
                check_id = fc.get("check_id", "CKV_UNKNOWN")
                line_range = fc.get("file_line_range") or [0, 0]
                start = line_range[0] if line_range else 0
                end = line_range[1] if len(line_range) > 1 else start
                resource = fc.get("resource", "")
                name = fc.get("check_name", check_id)
                msg = f"{name} (resource: {resource})." if resource else name
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=check_id,
                        message=msg,
                        severity=Severity.parse(fc.get("severity") or _default_iac_severity(check_id)),
                        file=fc.get("file_path", ""),
                        line=start,
                        end_line=end,
                        cwe=normalize_cwe(check_id),
                        category=self.category,
                        snippet=resource,
                        help_uri=fc.get("guideline", "") or "",
                    )
                )
        return findings

    def _empty_raw(self) -> object:
        return {"check_type": "terraform",
                "results": {"passed_checks": [], "failed_checks": []}}


def _default_iac_severity(check_id: str) -> str:
    """Checkov's community policies often omit severity. Treat exposure /
    public-access checks as HIGH, the rest MEDIUM."""
    cid = check_id.upper()
    high = ("CKV_AWS_24", "CKV_AWS_260", "CKV_AWS_20", "CKV_AWS_57")
    if any(cid == h or cid.startswith(h) for h in high):
        return "HIGH"
    return "MEDIUM"
