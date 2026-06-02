"""Trivy adapter (container / filesystem vulnerability scan).

Real output: ``trivy fs --format json`` (or ``trivy config`` / ``trivy image``):
  { "SchemaVersion", "ArtifactName", "Results": [
      { "Target","Class","Type","Vulnerabilities": [
          {"VulnerabilityID","PkgName","InstalledVersion","FixedVersion",
           "Severity","Title","PrimaryURL","CweIDs":[...]} ],
        "Misconfigurations": [...] } ] }

We read the ``Vulnerabilities`` arrays (Dockerfile base-image / package CVEs).
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..models import Finding, Severity, normalize_cwe
from .base import Adapter


class TrivyAdapter(Adapter):
    name = "trivy"
    binary = "trivy"
    category = "container"

    def build_command(self, target: Path) -> Optional[list[str]]:
        # "fs" mode scans a directory (Dockerfiles, lockfiles) without needing
        # a built image -- works offline-ish in CI for the demo.
        return [
            "trivy", "fs",
            "--format", "json",
            "--scanners", "vuln",
            "--quiet",
            str(target),
        ]

    def parse(self, raw: object, target: Path) -> list[Finding]:
        findings: list[Finding] = []
        results = raw.get("Results", []) if isinstance(raw, dict) else []
        artifact = raw.get("ArtifactName", "container") if isinstance(raw, dict) else "container"
        for res in results:
            target_name = res.get("Target", artifact)
            for v in res.get("Vulnerabilities", []) or []:
                vuln_id = v.get("VulnerabilityID", "CVE-UNKNOWN")
                pkg = v.get("PkgName", "?")
                installed = v.get("InstalledVersion", "?")
                fixed = v.get("FixedVersion")
                cwes = v.get("CweIDs") or []
                explicit_cwe = cwes[0] if cwes else None
                fix_txt = f" Fixed in {fixed}." if fixed else " No fix available."
                msg = (
                    f"{vuln_id} in {pkg} {installed} ({v.get('Title', 'vulnerable package')})."
                    + fix_txt
                )
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=vuln_id,
                        message=msg,
                        severity=Severity.parse(v.get("Severity")),
                        # report against the manifest that introduced it
                        file=_manifest_file(target_name),
                        line=0,
                        cwe=normalize_cwe(vuln_id, explicit_cwe) if explicit_cwe else "CWE-1395",
                        category=self.category,
                        snippet=f"{pkg}@{installed}",
                        help_uri=v.get("PrimaryURL", ""),
                    )
                )
        return findings

    def _empty_raw(self) -> object:
        return {"SchemaVersion": 2, "Results": []}


def _manifest_file(target_name: str) -> str:
    """Trivy targets look like 'Dockerfile' or 'alpine:latest (alpine 3.20)'.
    Prefer a real file name if present so findings anchor to a path."""
    t = (target_name or "").strip()
    if "Dockerfile" in t:
        return "Dockerfile"
    if t.lower().endswith((".txt", ".lock", ".json")):
        return t
    return "Dockerfile"
