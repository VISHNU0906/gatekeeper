"""Adapter base class implementing the detect-or-fallback contract."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..models import Finding

# Repo-root/fixtures. Resolved relative to this file so it works regardless of
# the process CWD.
FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"


@dataclass
class AdapterResult:
    """What an adapter returns: the findings plus provenance so the report can
    honestly show whether real tools ran or fixtures were used."""

    tool: str
    findings: list[Finding] = field(default_factory=list)
    source: str = "fixture"          # "tool" | "fixture"
    tool_available: bool = False
    error: Optional[str] = None


class Adapter:
    """Subclass contract:

      * ``name``      -- short tool id, also the fixture file stem.
      * ``binary``    -- executable to look for on PATH.
      * ``category``  -- sast|sca|secret|container|iac.
      * ``build_command(target)`` -- argv for the real tool (or None to skip).
      * ``parse(raw_json, target)`` -- native output -> list[Finding].
    """

    name: str = "adapter"
    binary: str = ""
    category: str = ""

    def __init__(self, fixtures_dir: Optional[Path] = None,
                 force_fixture: bool = False) -> None:
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir else FIXTURES_DIR
        # GATEKEEPER_FORCE_FIXTURES lets tests/CI pin deterministic behaviour
        # even on a machine that happens to have a scanner installed.
        self.force_fixture = force_fixture or _env_flag("GATEKEEPER_FORCE_FIXTURES")

    # -- detection -------------------------------------------------------- #
    def is_available(self) -> bool:
        if self.force_fixture:
            return False
        return shutil.which(self.binary) is not None

    # -- subclass hooks --------------------------------------------------- #
    def build_command(self, target: Path) -> Optional[list[str]]:
        raise NotImplementedError

    def parse(self, raw: object, target: Path) -> list[Finding]:
        raise NotImplementedError

    # -- orchestration ---------------------------------------------------- #
    def run(self, target: Path) -> AdapterResult:
        target = Path(target)
        if self.is_available():
            try:
                return self._run_real(target)
            except Exception as exc:   # never let one scanner kill the run
                # Fall back to fixture so the pipeline still completes, but
                # record the error for the report.
                res = self._run_fixture(target)
                res.error = f"real tool failed, used fixture: {exc}"
                res.tool_available = True
                return res
        return self._run_fixture(target)

    def _run_real(self, target: Path) -> AdapterResult:
        cmd = self.build_command(target)
        if not cmd:
            return self._run_fixture(target)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
        # Scanners use non-zero exit codes to mean "findings present", so we
        # don't treat that as failure; we parse stdout regardless.
        raw_text = proc.stdout.strip()
        if not raw_text:
            # Some tools (checkov) can write nothing on a clean target.
            raw = self._empty_raw()
        else:
            raw = json.loads(raw_text)
        findings = self.parse(raw, target)
        return AdapterResult(
            tool=self.name,
            findings=findings,
            source="tool",
            tool_available=True,
        )

    def _run_fixture(self, target: Path) -> AdapterResult:
        path = self.fixtures_dir / f"{self.name}.json"
        if not path.exists():
            return AdapterResult(
                tool=self.name,
                findings=[],
                source="fixture",
                tool_available=False,
                error=f"fixture not found: {path}",
            )
        raw = json.loads(path.read_text(encoding="utf-8"))
        findings = self.parse(raw, target)
        return AdapterResult(
            tool=self.name,
            findings=findings,
            source="fixture",
            tool_available=False,
        )

    # Subclasses override if their "no findings" shape isn't an empty list.
    def _empty_raw(self) -> object:
        return []


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}
