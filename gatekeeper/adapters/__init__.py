"""Scanner adapters.

Each adapter wraps one real OSS scanner. The contract:

  * If the real tool is on ``PATH``, run it against the target and parse its
    native JSON/SARIF output.
  * Otherwise, transparently fall back to a representative ``fixtures/<tool>.json``
    so the *whole* pipeline (normalize -> dedup -> triage -> baseline -> policy
    -> report) runs and is testable fully offline, with no scanners installed,
    no API keys, and no network.

Both paths funnel through the *same* parser, so a fixture is a faithful stand-in
for real output -- not a separate code path that could rot.
"""

from .base import Adapter, AdapterResult
from .semgrep import SemgrepAdapter
from .pip_audit import PipAuditAdapter
from .gitleaks import GitleaksAdapter
from .trivy import TrivyAdapter
from .checkov import CheckovAdapter

ALL_ADAPTERS: list[type[Adapter]] = [
    SemgrepAdapter,
    PipAuditAdapter,
    GitleaksAdapter,
    TrivyAdapter,
    CheckovAdapter,
]

__all__ = [
    "Adapter",
    "AdapterResult",
    "SemgrepAdapter",
    "PipAuditAdapter",
    "GitleaksAdapter",
    "TrivyAdapter",
    "CheckovAdapter",
    "ALL_ADAPTERS",
]
