"""Append-only audit log. Only whitelisted scalar fields; never prompts or tool inputs."""

from __future__ import annotations

import json
import time
from pathlib import Path

_FIELDS = ("session_id", "event", "hook", "kind", "reason", "cost", "threshold", "policy")


def record(data: Path, now: float | None = None, **fields) -> None:
    entry = {"ts": now if now is not None else time.time()}
    entry.update({k: v for k, v in fields.items() if k in _FIELDS and isinstance(v, (str, int, float, type(None)))})
    data.mkdir(parents=True, exist_ok=True)
    with open(data / "audit.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
