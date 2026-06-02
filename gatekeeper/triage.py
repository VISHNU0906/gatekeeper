"""LLM-assisted triage.

For each finding we want to: explain it in plain English, suggest a fix, rate
exploitability, and flag likely false positives. This is where aggregated
scanner output becomes *actionable* and where we shift the precision/recall
tradeoff -- a good triage layer lets you keep recall high (run many scanners,
catch everything) while suppressing the false positives that would otherwise
tank precision.

Two backends, same interface:

  * ``MockTriager`` (default, offline, deterministic) -- a transparent
    rule/severity heuristic. No network, no API key, reproducible -> tests run
    against it. This is genuinely useful on its own (it encodes real triage
    knowledge) and it guarantees the pipeline is fully exercisable offline.

  * ``LLMTriager`` (opt-in) -- calls an OpenAI-compatible chat endpoint via
    ``requests``. Activated only when an API key is present AND ``--llm`` is
    passed, so it can never accidentally fire in CI/tests.
"""

from __future__ import annotations

import json
import os
from typing import Optional

from .models import Finding, Severity


class Triager:
    backend = "base"

    def triage(self, findings: list[Finding]) -> list[Finding]:
        for f in findings:
            self._triage_one(f)
        return findings

    def _triage_one(self, f: Finding) -> None:  # pragma: no cover - abstract
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# Deterministic heuristic triage (default / offline)
# --------------------------------------------------------------------------- #

# CWE -> (plain explanation, fix guidance, base exploitability)
_CWE_KNOWLEDGE: dict[str, tuple[str, str, str]] = {
    "CWE-89": (
        "User-controllable input is concatenated into a SQL query, allowing an "
        "attacker to alter the query and read or modify arbitrary data.",
        "Use parameterized queries / prepared statements; never build SQL with "
        "string formatting.",
        "high",
    ),
    "CWE-78": (
        "Untrusted input flows into an OS shell command, enabling command "
        "injection.",
        "Avoid the shell; pass arguments as a list to subprocess and validate "
        "against an allow-list.",
        "high",
    ),
    "CWE-79": (
        "Untrusted data is rendered without encoding, enabling cross-site "
        "scripting.",
        "Context-aware output encoding; use the framework's auto-escaping and a "
        "strict CSP.",
        "medium",
    ),
    "CWE-22": (
        "A file path is built from user input without normalization, enabling "
        "path traversal.",
        "Resolve the canonical path and confirm it stays within an allowed base "
        "directory.",
        "high",
    ),
    "CWE-502": (
        "Untrusted data is deserialized, which can lead to remote code "
        "execution.",
        "Avoid native deserialization of untrusted input; use a safe format "
        "(e.g. JSON) and schema-validate.",
        "high",
    ),
    "CWE-95": (
        "Untrusted input is evaluated as code (eval/exec).",
        "Remove dynamic evaluation; parse explicitly or use a safe sandbox.",
        "high",
    ),
    "CWE-798": (
        "A credential is hardcoded / committed in source and is recoverable by "
        "anyone with repo access.",
        "Rotate the exposed secret immediately and load secrets from a vault or "
        "environment, never source control.",
        "high",
    ),
    "CWE-327": (
        "A broken or risky cryptographic algorithm is in use.",
        "Use a vetted modern algorithm (e.g. SHA-256+, AES-GCM) via a maintained "
        "library.",
        "medium",
    ),
    "CWE-295": (
        "TLS certificate validation is disabled, exposing traffic to "
        "machine-in-the-middle attacks.",
        "Enable certificate verification; pin or use the system trust store.",
        "medium",
    ),
    "CWE-284": (
        "A resource is exposed to overly broad network access (e.g. 0.0.0.0/0).",
        "Restrict ingress to the minimum required CIDRs / principals.",
        "high",
    ),
    "CWE-732": (
        "An object is granted overly permissive access (e.g. public S3).",
        "Apply least-privilege ACLs/policies; block public access by default.",
        "high",
    ),
    "CWE-311": (
        "Sensitive data is stored or transmitted without encryption.",
        "Enable encryption at rest and in transit (KMS / TLS).",
        "medium",
    ),
    "CWE-1395": (
        "A dependency with a known published vulnerability is in use.",
        "Upgrade to the fixed version; if none exists, evaluate a replacement or "
        "compensating control.",
        "medium",
    ),
}

# Rule-id substrings that commonly produce low-value / noisy findings in the
# scanners. Used (with a corroboration check) to flag likely false positives.
_NOISY_RULE_HINTS = (
    "assert-used",          # bandit B101 in tests
    "B101",
    "subprocess-without-shell-equals-true",
    "blacklist",
    "try-except-pass",
    "hardcoded-tmp",
    "request-without-timeout",
)


class MockTriager(Triager):
    """Deterministic, offline triage. Encodes real triage heuristics so it is
    useful on its own and gives reproducible test output."""

    backend = "mock"

    def _triage_one(self, f: Finding) -> None:
        explanation, fix, exploitability = _CWE_KNOWLEDGE.get(
            f.cwe,
            (
                f"{f.rule_id}: review this finding manually; no canned guidance "
                f"for {f.cwe}.",
                "Consult the linked rule documentation and apply the standard "
                "remediation for this weakness class.",
                "low",
            ),
        )

        # Exploitability is the base rating nudged by severity: a HIGH/CRITICAL
        # severity finding bumps exploitability up; INFO/LOW nudges down.
        exploitability = _adjust_exploitability(exploitability, f.severity)

        # False-positive heuristic: flag a finding as a likely FP when BOTH
        #   (a) its rule is in the known-noisy set, AND
        #   (b) it is low/medium severity and was reported by a single tool.
        # Requiring corroboration (multiple tools merged) to *clear* a noisy
        # rule mirrors the multi-model/multi-tool voting idea: agreement raises
        # confidence, a lone noisy rule lowers it.
        rid = (f.rule_id or "").lower()
        is_noisy = any(h.lower() in rid for h in _NOISY_RULE_HINTS)
        corroborated = len(f.merged_from) > 1
        likely_fp = (
            is_noisy
            and not corroborated
            and f.severity <= Severity.MEDIUM
        )

        # Confidence that the finding is REAL (not an FP).
        confidence = 0.5
        if corroborated:
            confidence += 0.3
        if f.severity >= Severity.HIGH:
            confidence += 0.2
        if is_noisy:
            confidence -= 0.3
        confidence = round(max(0.0, min(1.0, confidence)), 2)

        f.triage_explanation = explanation
        f.triage_fix = fix
        f.triage_exploitability = exploitability
        f.triage_false_positive = bool(likely_fp)
        f.triage_confidence = confidence


def _adjust_exploitability(base: str, severity: Severity) -> str:
    order = ["low", "medium", "high"]
    idx = order.index(base) if base in order else 1
    if severity >= Severity.CRITICAL:
        idx = min(2, idx + 1)
    elif severity <= Severity.LOW:
        idx = max(0, idx - 1)
    return order[idx]


# --------------------------------------------------------------------------- #
# Real LLM triage (opt-in)
# --------------------------------------------------------------------------- #
class LLMTriager(Triager):
    """Calls an OpenAI-compatible chat-completions endpoint. Falls back to the
    mock result for any finding the LLM call fails on, so a flaky network never
    breaks the gate."""

    backend = "llm"

    def __init__(self, api_key: Optional[str] = None,
                 base_url: Optional[str] = None,
                 model: Optional[str] = None) -> None:
        self.api_key = api_key or os.environ.get("GATEKEEPER_LLM_API_KEY") \
            or os.environ.get("OPENAI_API_KEY")
        self.base_url = (base_url
                         or os.environ.get("GATEKEEPER_LLM_BASE_URL")
                         or "https://api.openai.com/v1").rstrip("/")
        self.model = model or os.environ.get("GATEKEEPER_LLM_MODEL", "gpt-4o-mini")
        self._fallback = MockTriager()

    def _triage_one(self, f: Finding) -> None:
        if not self.api_key:
            self._fallback._triage_one(f)
            return
        try:
            self._call_llm(f)
        except Exception:
            # Never let triage failure break the pipeline.
            self._fallback._triage_one(f)

    def _call_llm(self, f: Finding) -> None:
        import requests  # local import: only needed on the real path

        prompt = (
            "You are a security triage assistant. Given one static-analysis "
            "finding, respond with JSON only: "
            '{"explanation","fix","exploitability"(high|medium|low),'
            '"false_positive"(bool),"confidence"(0-1)}.\n\n'
            f"Tool: {f.tool}\nRule: {f.rule_id}\nCWE: {f.cwe}\n"
            f"Severity: {f.severity.label}\nFile: {f.file}:{f.line}\n"
            f"Message: {f.message}\nSnippet: {f.snippet}"
        )
        resp = requests.post(
            f"{self.base_url}/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}",
                     "Content-Type": "application/json"},
            json={
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0,
                "response_format": {"type": "json_object"},
            },
            timeout=30,
        )
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"]
        data = json.loads(content)
        f.triage_explanation = str(data.get("explanation", ""))[:1000]
        f.triage_fix = str(data.get("fix", ""))[:1000]
        f.triage_exploitability = str(data.get("exploitability", "low")).lower()
        f.triage_false_positive = bool(data.get("false_positive", False))
        try:
            f.triage_confidence = round(float(data.get("confidence", 0.5)), 2)
        except (TypeError, ValueError):
            f.triage_confidence = 0.5


def get_triager(use_llm: bool = False, **kwargs) -> Triager:
    """Factory. Mock by default; LLM only when explicitly requested *and* a key
    is available -- otherwise we transparently use the mock so nothing breaks
    offline."""
    if use_llm:
        triager = LLMTriager(**kwargs)
        if triager.api_key:
            return triager
        # asked for LLM but no key -> degrade gracefully to mock
    return MockTriager()
