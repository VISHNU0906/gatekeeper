"""Policy config loading. Accepts YAML or JSON; tolerates a missing file by
returning sane defaults so ``gatekeeper scan`` always runs.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

DEFAULT_CONFIG = {
    "fail_on": "high",
    "new_only": True,
    "ignore_false_positives": True,
    "max_findings": None,
}


def load_policy_config(path: Optional[Path]) -> dict:
    if not path:
        return dict(DEFAULT_CONFIG)
    p = Path(path)
    if not p.exists():
        return dict(DEFAULT_CONFIG)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        import yaml
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text)
    # a config may nest policy under a "policy" key
    if "policy" in data and isinstance(data["policy"], dict):
        data = data["policy"]
    merged = dict(DEFAULT_CONFIG)
    merged.update({k: v for k, v in data.items() if k in DEFAULT_CONFIG})
    return merged
