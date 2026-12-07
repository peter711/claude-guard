"""Per-session JSON state: flock for mutual exclusion, atomic rename for writes."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows: no advisory lock available, writes stay atomic
    fcntl = None

_SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class StateError(Exception):
    pass


def _session_path(data: Path, session_id: str, suffix: str) -> Path:
    if not isinstance(session_id, str) or not _SAFE_ID.match(session_id) or session_id.startswith("."):
        raise StateError("invalid session id")
    return data / "sessions" / f"{session_id}{suffix}"


def new_state(session_id: str, now: float, transcript_path: str | None = None) -> dict:
    return {
        "session_id": session_id,
        "started_at": now,
        "transcript_path": transcript_path,
        "settings": {},  # per-session overrides, see config.effective
        "baseline_cost": 0.0,
        "messages": {},  # message.id -> [timestamp, cost]
        "files": {},  # transcript path -> byte offset already consumed
        "bad_lines": 0,
        "tripped": None,
    }


@contextlib.contextmanager
def locked(data: Path, session_id: str):
    lock_path = _session_path(data, session_id, ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a") as handle:
        if fcntl:
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl:
                fcntl.flock(handle, fcntl.LOCK_UN)


def load(data: Path, session_id: str) -> dict | None:
    """Return state, None if absent, raise StateError if corrupt."""
    path = _session_path(data, session_id, ".json")
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    try:
        state = json.loads(text)
    except ValueError as exc:
        raise StateError("corrupt state file") from exc
    required = ("started_at", "settings", "baseline_cost", "messages", "files", "bad_lines")
    if not isinstance(state, dict) or any(k not in state for k in required):
        raise StateError("corrupt state file")
    return state


def save(data: Path, session_id: str, state: dict) -> None:
    path = _session_path(data, session_id, ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, path)


def total_cost(state: dict) -> float:
    return sum(cost for _ts, cost in state["messages"].values())


def _pointer_path(data: Path, cwd: str) -> Path:
    return data / "current" / (hashlib.sha256(cwd.encode("utf-8")).hexdigest()[:32] + ".json")


def write_pointer(data: Path, cwd: str, session_id: str, transcript_path: str | None) -> None:
    """Fallback for the CLI when ${CLAUDE_SESSION_ID} is not substituted """
    path = _pointer_path(data, cwd)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps({"session_id": session_id, "transcript_path": transcript_path}), encoding="utf-8")
    os.replace(tmp, path)


def read_pointer(data: Path, cwd: str) -> dict | None:
    try:
        pointer = json.loads(_pointer_path(data, cwd).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return pointer if isinstance(pointer, dict) else None
