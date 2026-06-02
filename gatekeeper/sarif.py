"""SARIF v2.1.0 emission and validation.

SARIF (Static Analysis Results Interchange Format, OASIS) is the lingua franca
that lets heterogeneous scanners, GitHub's Security tab, and our own
baseline-diff all speak one schema. GATEKEEPER normalizes every tool into a
single SARIF log:

  * one ``run`` per contributing tool (a faithful, GitHub-renderable shape), or
    a single merged run (``merged=True``) for the deduped/triaged view,
  * each result carries ``partialFingerprints["gatekeeper/v1"]`` =
    ``Finding.fingerprint`` -> this is the line-independent identity used for
    baseline diffing,
  * the real CWE, severity, triage verdict and merge provenance ride along in
    ``properties`` so nothing is lost in the note/warning/error squeeze.

We then *validate* the emitted JSON against the vendored official SARIF 2.1.0
JSON schema (``schema/sarif-schema-2.1.0.json``) using ``jsonschema``. If the
schema can't be loaded for any reason we fall back to a structural check of the
required SARIF shape, so validation always runs offline.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Optional

from . import __version__
from .models import Finding, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = (
    "https://json.schemastore.org/sarif-2.1.0.json"
)
_SCHEMA_PATH = Path(__file__).resolve().parent / "schema" / "sarif-schema-2.1.0.json"

TOOL_INFO_URI = "https://github.com/VISHNU0906/gatekeeper"


def _rule_id_for(f: Finding) -> str:
    """SARIF ruleId. We expose the normalized CWE class as the primary ruleId
    so the Security tab groups by weakness class, and keep the raw rule in
    properties."""
    return f.cwe or f.rule_id


def _build_rules(findings: list[Finding]) -> list[dict]:
    """De-duplicated rule metadata (``tool.driver.rules``)."""
    seen: dict[str, dict] = {}
    for f in findings:
        rid = _rule_id_for(f)
        if rid in seen:
            continue
        rule: dict = {
            "id": rid,
            "name": f.cwe.replace("-", "") if f.cwe else f.rule_id,
            "shortDescription": {"text": f.rule_id},
            "fullDescription": {
                "text": (f.triage_explanation or f.message)[:1000]
            },
            "defaultConfiguration": {"level": f.severity.to_sarif_level()},
            "properties": {
                "category": f.category,
                "cwe": f.cwe,
                "security-severity": _security_severity(f.severity),
            },
        }
        if f.help_uri:
            rule["helpUri"] = f.help_uri
        seen[rid] = rule
    return list(seen.values())


def _security_severity(sev: Severity) -> str:
    """GitHub reads ``security-severity`` (a CVSS-like 0-10 string) to colour
    the Security tab."""
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "8.0",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }[sev]


def _result_for(f: Finding) -> dict:
    """One SARIF ``result``."""
    location = {
        "physicalLocation": {
            "artifactLocation": {
                # forward-slash relative URI -- never a Windows backslash path
                "uri": f.file or "unknown",
            }
        }
    }
    # A SARIF region MUST anchor to a position (startLine/byteOffset...). A
    # snippet alone is invalid, so we only emit a region when we have a line.
    # Line-less findings (dependencies, container CVEs) carry their context in
    # the message + properties instead.
    if f.line and f.line > 0:
        region: dict = {"startLine": f.line}
        if f.end_line and f.end_line >= f.line:
            region["endLine"] = f.end_line
        if f.snippet:
            region["snippet"] = {"text": f.snippet[:400]}
        location["physicalLocation"]["region"] = region

    result = {
        "ruleId": _rule_id_for(f),
        "level": f.severity.to_sarif_level(),
        "message": {"text": f.message},
        "locations": [location],
        "partialFingerprints": {
            # line-independent identity -> stable baseline diffing
            "gatekeeper/v1": f.fingerprint,
        },
        "properties": {
            "tool": f.tool,
            "rawRuleId": f.rule_id,
            "cwe": f.cwe,
            "severity": f.severity.label,
            "category": f.category,
            "baselineStatus": f.baseline_status,
            "mergedFrom": f.merged_from,
            "security-severity": _security_severity(f.severity),
            "triage": {
                "explanation": f.triage_explanation,
                "fix": f.triage_fix,
                "exploitability": f.triage_exploitability,
                "falsePositive": f.triage_false_positive,
                "confidence": f.triage_confidence,
            },
        },
    }
    return result


def _driver(tool_name: str, rules: list[dict]) -> dict:
    return {
        "name": tool_name,
        "informationUri": TOOL_INFO_URI,
        "version": __version__,
        "rules": rules,
    }


def build_sarif(findings: list[Finding], merged: bool = True,
                tool_name: str = "GATEKEEPER") -> dict:
    """Build a SARIF 2.1.0 log.

    ``merged=True``  -> a single run named ``tool_name`` containing every
                        deduped/triaged finding (our canonical view).
    ``merged=False`` -> one run per contributing tool (GitHub-friendly, mirrors
                        how each scanner would have uploaded on its own).
    """
    log = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [],
    }

    if merged:
        rules = _build_rules(findings)
        run = {
            "tool": {"driver": _driver(tool_name, rules)},
            "results": [_result_for(f) for f in findings],
            "properties": {
                "gatekeeperVersion": __version__,
                "findingCount": len(findings),
            },
        }
        log["runs"].append(run)
    else:
        by_tool: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            by_tool[f.tool].append(f)
        for tname, group in by_tool.items():
            rules = _build_rules(group)
            log["runs"].append({
                "tool": {"driver": _driver(tname, rules)},
                "results": [_result_for(f) for f in group],
            })

    return log


def write_sarif(findings: list[Finding], path: Path,
                merged: bool = True) -> dict:
    log = build_sarif(findings, merged=merged)
    Path(path).write_text(
        json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return log


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def _load_schema() -> Optional[dict]:
    if not _SCHEMA_PATH.exists():
        return None
    try:
        return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    except Exception:
        return None


def validate_sarif(log: dict) -> tuple[bool, list[str]]:
    """Validate a SARIF log. Tries full JSON-schema validation against the
    vendored official schema; falls back to a structural required-field check.
    Returns ``(ok, errors)``."""
    schema = _load_schema()
    if schema is not None:
        try:
            import jsonschema
            from jsonschema import Draft4Validator

            validator = Draft4Validator(schema)
            errors = sorted(validator.iter_errors(log), key=lambda e: e.path)
            if errors:
                msgs = [f"{'/'.join(str(p) for p in e.path)}: {e.message}"
                        for e in errors[:20]]
                return False, msgs
            return True, []
        except ImportError:
            pass  # jsonschema not installed -> structural fallback
        except Exception as exc:
            # schema engine blew up -> don't fail the whole gate on it
            ok, errs = _structural_validate(log)
            if not ok:
                return False, errs
            return True, [f"note: schema validation degraded to structural: {exc}"]
    return _structural_validate(log)


def _structural_validate(log: dict) -> tuple[bool, list[str]]:
    """Minimal but real SARIF 2.1.0 shape check (used when the JSON schema is
    unavailable). Asserts the load-bearing fields a SARIF consumer requires."""
    errors: list[str] = []

    if not isinstance(log, dict):
        return False, ["root is not an object"]
    if log.get("version") != "2.1.0":
        errors.append(f"version must be '2.1.0', got {log.get('version')!r}")
    runs = log.get("runs")
    if not isinstance(runs, list):
        errors.append("'runs' must be a list")
        return False, errors

    for i, run in enumerate(runs):
        driver = (((run or {}).get("tool") or {}).get("driver") or {})
        if not driver.get("name"):
            errors.append(f"runs[{i}].tool.driver.name missing")
        results = run.get("results", [])
        if not isinstance(results, list):
            errors.append(f"runs[{i}].results must be a list")
            continue
        for j, res in enumerate(results):
            if not res.get("ruleId"):
                errors.append(f"runs[{i}].results[{j}].ruleId missing")
            if not (res.get("message") or {}).get("text"):
                errors.append(f"runs[{i}].results[{j}].message.text missing")
            locs = res.get("locations")
            if not isinstance(locs, list) or not locs:
                errors.append(f"runs[{i}].results[{j}].locations missing")

    return (len(errors) == 0), errors
