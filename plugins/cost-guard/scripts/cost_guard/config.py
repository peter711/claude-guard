"""Settings: built-in defaults < global config.json < per-session overrides."""

from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULTS = {
    "enabled": False,
    "maxCostUsd": None,
    "maxBurnRateUsdPerMinute": None,
    "burnRateWindowMinutes": 5,
    "maxDurationMinutes": None,
    "includeSubagents": True,
    "onMonitoringFailure": "interrupt",  # "interrupt" | "allow"
    "pricing": {},  # model-id prefix -> {"input","output","cache_write","cache_read"} USD per 1M tokens
}


def data_dir() -> Path:
    base = os.environ.get("CLAUDE_PLUGIN_DATA")
    return Path(base) if base else Path.home() / ".claude" / "cost-guard-data"


def load_global(data: Path) -> dict:
    """Global defaults from `<data>/config.json` (flat or under a `costGuard` key)."""
    path = data / "config.json"
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("config.json must be a JSON object")
    section = raw.get("costGuard", raw)
    if not isinstance(section, dict):
        raise ValueError("costGuard must be a JSON object")
    return {k: v for k, v in section.items() if k in DEFAULTS}


def effective(global_cfg: dict, state: dict | None) -> dict:
    merged = {**DEFAULTS, **global_cfg, **((state or {}).get("settings") or {})}
    if merged["onMonitoringFailure"] not in ("interrupt", "allow"):
        merged["onMonitoringFailure"] = "interrupt"  # fail closed on bad values
    return merged
