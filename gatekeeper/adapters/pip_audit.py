"""pip-audit adapter (SCA - vulnerable Python dependencies).

Real output: ``pip-audit -f json`` is either a bare list (older) or
  { "dependencies": [ {"name","version","vulns":[
        {"id","fix_versions":[...],"aliases":[...],"description"} ]} ] }

We handle both shapes. A dependency with an empty ``vulns`` list is clean and
produces no finding.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..models import Finding, Severity
from .base import Adapter


class PipAuditAdapter(Adapter):
    name = "pip-audit"
    binary = "pip-audit"
    category = "sca"

    def build_command(self, target: Path) -> Optional[list[str]]:
        req = Path(target) / "requirements.txt"
        if req.exists():
            return ["pip-audit", "-f", "json", "-r", str(req)]
        # No requirements file -> nothing to scan; skip to fixture/empty.
        return None

    def parse(self, raw: object, target: Path) -> list[Finding]:
        if isinstance(raw, dict):
            deps = raw.get("dependencies", [])
        elif isinstance(raw, list):
            deps = raw
        else:
            deps = []

        findings: list[Finding] = []
        req_rel = "requirements.txt"
        for dep in deps:
            name = dep.get("name", "?")
            version = dep.get("version", "?")
            for v in dep.get("vulns", []) or []:
                vuln_id = v.get("id", "UNKNOWN")
                aliases = v.get("aliases", []) or []
                fix = v.get("fix_versions", []) or []
                sev = _severity_from_aliases(v)
                fix_txt = f" Fixed in: {', '.join(fix)}." if fix else " No fixed version published."
                msg = (
                    f"{name} {version} is affected by {vuln_id}"
                    + (f" ({', '.join(aliases)})" if aliases else "")
                    + f".{fix_txt} "
                    + (v.get("description", "") or "").strip()
                )
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=vuln_id,
                        message=msg.strip(),
                        severity=sev,
                        file=req_rel,
                        line=0,                       # dependency, not a line
                        cwe="CWE-1395",               # vulnerable component
                        category=self.category,
                        snippet=f"{name}=={version}",
                        help_uri=f"https://osv.dev/vulnerability/{vuln_id}",
                    )
                )
        return findings


def _severity_from_aliases(vuln: dict) -> Severity:
    """pip-audit doesn't carry a CVSS severity in its default JSON. Use an
    explicit field if present, else default vulnerable deps to HIGH (a known
    exploitable dependency in your build is a serious gate signal)."""
    explicit = vuln.get("severity") or vuln.get("cvss_severity")
    if explicit:
        return Severity.parse(explicit)
    return Severity.HIGH
