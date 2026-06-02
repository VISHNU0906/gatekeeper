"""gitleaks adapter (secret detection).

Real output: ``gitleaks detect --report-format json --report-path -`` (or
``gitleaks dir``) is a flat JSON array of findings:
  [ { "Description","StartLine","EndLine","File","RuleID","Match","Secret",
      "Commit","Fingerprint" }, ... ]
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..models import Finding, Severity
from .base import Adapter


class GitleaksAdapter(Adapter):
    name = "gitleaks"
    binary = "gitleaks"
    category = "secret"

    def build_command(self, target: Path) -> Optional[list[str]]:
        # "dir" mode scans a filesystem path without requiring a git repo.
        return [
            "gitleaks",
            "dir",
            str(target),
            "--report-format", "json",
            "--report-path", "-",      # stdout
            "--no-banner",
        ]

    def parse(self, raw: object, target: Path) -> list[Finding]:
        items = raw if isinstance(raw, list) else []
        findings: list[Finding] = []
        for it in items:
            rule_id = it.get("RuleID", "generic-secret")
            secret = it.get("Secret", "") or ""
            redacted = _redact(secret)
            desc = it.get("Description", "Hardcoded secret detected")
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=rule_id,
                    message=f"{desc}. Secret committed in source (redacted: {redacted}).",
                    # A live, committed credential is critical.
                    severity=Severity.CRITICAL,
                    file=it.get("File", ""),
                    line=it.get("StartLine", 0),
                    end_line=it.get("EndLine"),
                    # Every gitleaks hit is, by definition, a hardcoded
                    # credential -> CWE-798. Keeping this fixed (rather than
                    # inferring per rule) is what lets a gitleaks secret merge
                    # with a Semgrep hardcoded-secret hit at the same location.
                    cwe="CWE-798",
                    category=self.category,
                    # Never store the raw secret in the snippet -> redact.
                    snippet=_redact(it.get("Match", "")),
                    help_uri="https://cwe.mitre.org/data/definitions/798.html",
                )
            )
        return findings


def _redact(s: str) -> str:
    s = (s or "").strip()
    if len(s) <= 8:
        return "***"
    return f"{s[:4]}...{s[-2:]}"
