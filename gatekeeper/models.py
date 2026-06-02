"""Core data model shared across every adapter, the normalizer, dedup,
triage, baseline, policy and report layers.

The single most important design decision in GATEKEEPER is the *normalized
rule-class axis*. Every scanner has its own rule-id vocabulary (Semgrep's
``python.lang.security.audit.formatted-sql-query``, Bandit's ``B608``,
Checkov's ``CKV_AWS_*``...). To dedupe *across* tools and to baseline-diff
*across* commits we collapse all of those onto a stable axis: the **CWE**
(Common Weakness Enumeration) id. Two different tools reporting CWE-89 at the
same ``(file, line)`` are the same finding and get merged.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #
class Severity(IntEnum):
    """Ordered severity. Higher == worse. Ordering lets policy compare with
    ``>=`` and lets dedup keep the most severe duplicate."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, raw: Optional[str]) -> "Severity":
        """Normalize the many severity spellings the scanners emit."""
        if raw is None:
            return cls.MEDIUM
        key = str(raw).strip().upper()
        table = {
            "CRITICAL": cls.CRITICAL,
            "ERROR": cls.HIGH,          # Semgrep uses ERROR for its worst
            "HIGH": cls.HIGH,
            "WARNING": cls.MEDIUM,      # Semgrep WARNING
            "MEDIUM": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "LOW": cls.LOW,
            "INFO": cls.INFO,
            "INFORMATION": cls.INFO,
            "INFORMATIONAL": cls.INFO,
            "NOTE": cls.INFO,
            "UNKNOWN": cls.MEDIUM,
            "NONE": cls.INFO,
        }
        return table.get(key, cls.MEDIUM)

    @property
    def label(self) -> str:
        return self.name.capitalize()

    def to_sarif_level(self) -> str:
        """SARIF only has note/warning/error. Map onto those + keep the real
        severity in properties so nothing is lost."""
        if self >= Severity.HIGH:
            return "error"
        if self >= Severity.MEDIUM:
            return "warning"
        return "note"


# --------------------------------------------------------------------------- #
# CWE normalization
# --------------------------------------------------------------------------- #
# Maps a tool rule-id (or a substring of it) to a canonical CWE id. This is
# what makes cross-tool dedup *real*: Semgrep's sql-injection rule and a
# Bandit B608 both collapse to CWE-89.
#
# Each entry: (matcher, cwe). ``matcher`` is matched case-insensitively as a
# substring against the rule-id, so we stay robust to the long dotted Semgrep
# ids without hard-coding every variant.
_RULEID_CWE_PATTERNS: list[tuple[str, str]] = [
    # SQL injection
    ("sql-injection", "CWE-89"),
    ("sqli", "CWE-89"),
    ("formatted-sql", "CWE-89"),
    ("b608", "CWE-89"),
    # OS command injection
    ("command-injection", "CWE-78"),
    ("os-command", "CWE-78"),
    ("subprocess-shell", "CWE-78"),
    ("b602", "CWE-78"),
    ("b605", "CWE-78"),
    # Code injection / eval
    ("eval", "CWE-95"),
    ("b307", "CWE-95"),
    # Deserialization
    ("insecure-deserialization", "CWE-502"),
    ("pickle", "CWE-502"),
    ("yaml-load", "CWE-502"),
    ("b506", "CWE-502"),
    # Path traversal
    ("path-traversal", "CWE-22"),
    ("tainted-path", "CWE-22"),
    # XSS
    ("xss", "CWE-79"),
    ("cross-site-scripting", "CWE-79"),
    # Hardcoded secret / credential
    ("hardcoded", "CWE-798"),
    ("api-key", "CWE-798"),
    ("aws-access", "CWE-798"),
    ("generic-api-key", "CWE-798"),
    ("private-key", "CWE-798"),
    ("password", "CWE-798"),
    ("b105", "CWE-798"),
    # Weak crypto
    ("weak-crypto", "CWE-327"),
    ("md5", "CWE-327"),
    ("insecure-hash", "CWE-327"),
    ("b303", "CWE-327"),
    # Disabled TLS verification
    ("verify-false", "CWE-295"),
    ("ssl-verify", "CWE-295"),
    ("insecure-request", "CWE-295"),
    # IaC: public exposure / open ingress
    ("ckv_aws_24", "CWE-284"),   # security group ingress 22 open
    ("ckv_aws_260", "CWE-284"),
    ("0.0.0.0/0", "CWE-284"),
    ("public-access", "CWE-284"),
    ("ckv_aws_20", "CWE-732"),   # S3 public read
    ("ckv_aws_57", "CWE-732"),
    ("ckv_aws_18", "CWE-778"),   # access logging disabled
    ("encryption", "CWE-311"),   # missing encryption
    ("ckv_aws_19", "CWE-311"),
    ("ckv_aws_145", "CWE-311"),
]

# Container CVEs don't carry a CWE we can rely on; we bucket them under a
# synthetic class so the same CVE on the same package merges across runs.
CWE_VULNERABLE_DEPENDENCY = "CWE-1395"   # "Dependency on Vulnerable Component"


def normalize_cwe(rule_id: str, explicit_cwe: Optional[str] = None) -> str:
    """Resolve a stable CWE id for a finding.

    Order of preference:
      1. an explicit CWE the tool already gave us (Semgrep metadata, Trivy
         ``CweIDs``),
      2. a pattern match on the rule id,
      3. a deterministic fallback derived from the rule id so unknown rules
         still get a *stable* class (never collapses two unrelated rules).
    """
    if explicit_cwe:
        m = re.search(r"CWE[-_ ]?(\d+)", str(explicit_cwe), re.IGNORECASE)
        if m:
            return f"CWE-{m.group(1)}"

    rid = (rule_id or "").lower()
    for needle, cwe in _RULEID_CWE_PATTERNS:
        if needle in rid:
            return cwe

    # Stable fallback: bucket by the rule id itself so dedup still works for
    # exact-same-rule duplicates, without falsely merging different rules.
    return f"RULE:{rule_id}" if rule_id else "CWE-UNKNOWN"


def _normalize_path(path: str) -> str:
    """SARIF artifact URIs and our identity keys use forward slashes and a
    relative, lower-noise form. Critical on Windows where tools may emit
    backslashes."""
    if not path:
        return ""
    p = str(path).replace("\\", "/").strip()
    # collapse a leading "./"
    while p.startswith("./"):
        p = p[2:]
    return p


@dataclass
class Finding:
    """One normalized finding. Every adapter produces these regardless of the
    underlying tool, so the entire downstream pipeline is tool-agnostic."""

    tool: str                       # "semgrep", "pip-audit", ...
    rule_id: str                    # raw tool rule id
    message: str
    severity: Severity
    file: str                       # relative, forward-slash path
    line: int                       # 1-based; 0 == no line (e.g. a dep)
    cwe: str = ""                   # normalized rule-class axis
    category: str = ""              # sast|sca|secret|container|iac
    end_line: Optional[int] = None
    snippet: str = ""               # short code/context excerpt if available
    help_uri: str = ""
    # triage results (filled in by triage.py)
    triage_explanation: str = ""
    triage_fix: str = ""
    triage_exploitability: str = ""     # high|medium|low
    triage_false_positive: bool = False
    triage_confidence: float = 0.0
    # bookkeeping
    merged_from: list[str] = field(default_factory=list)   # tools merged in
    baseline_status: str = "new"        # new|existing|fixed

    def __post_init__(self) -> None:
        self.file = _normalize_path(self.file)
        if not self.cwe:
            self.cwe = normalize_cwe(self.rule_id)
        try:
            self.line = int(self.line)
        except (TypeError, ValueError):
            self.line = 0

    # ---- identity keys -------------------------------------------------- #
    @property
    def dedup_key(self) -> tuple[str, int, str, str]:
        """Within a single scan, two findings at the same place with the same
        CWE class are the same issue. Line *is* part of the key here because
        we're comparing one snapshot of the code against itself.

        Critical subtlety: ``line == 0`` is a *sentinel* meaning "no position"
        (dependencies, container CVEs), not a real line. Keying purely on
        ``(file, 0, cwe)`` would wrongly collapse every line-less finding of
        the same class in a file into one (e.g. five distinct vulnerable
        packages in requirements.txt). So:

          * line-anchored finding -> discriminator is empty, letting two tools
            that flag the same weakness at the same spot MERGE (the load-bearing
            cross-tool case: gitleaks + semgrep on a hardcoded key);
          * line-less finding -> discriminator is the raw rule id (the CVE /
            advisory id), keeping distinct vulnerabilities SEPARATE.
        """
        disc = "" if (self.line and self.line > 0) else self.rule_id
        return (self.file, self.line, self.cwe, disc)

    @property
    def fingerprint(self) -> str:
        """Stable identity used for *baseline diffing across commits*.

        Crucially this **excludes the raw line number** -- line numbers drift
        when unrelated code is inserted above a finding. Keying baseline on raw
        line would flood "new" findings after any edit and defeat the whole
        feature. We instead hash file + CWE class + a normalized context
        (snippet if present, else the message). This goes into the SARIF
        ``partialFingerprints`` so any SARIF-aware tool can diff too.
        """
        context = (self.snippet or self.message or "").strip().lower()
        # collapse whitespace so reformatting doesn't change identity
        context = re.sub(r"\s+", " ", context)
        basis = f"{self.file}|{self.cwe}|{self.rule_id}|{context}"
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "rule_id": self.rule_id,
            "message": self.message,
            "severity": self.severity.label,
            "file": self.file,
            "line": self.line,
            "end_line": self.end_line,
            "cwe": self.cwe,
            "category": self.category,
            "snippet": self.snippet,
            "help_uri": self.help_uri,
            "fingerprint": self.fingerprint,
            "baseline_status": self.baseline_status,
            "merged_from": self.merged_from,
            "triage": {
                "explanation": self.triage_explanation,
                "fix": self.triage_fix,
                "exploitability": self.triage_exploitability,
                "false_positive": self.triage_false_positive,
                "confidence": self.triage_confidence,
            },
        }
