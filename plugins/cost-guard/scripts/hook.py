#!/usr/bin/env python3
"""Claude Code hook entry for the cost watchdog (Python standard library only).

Reads one hook event as JSON on stdin and enforces the per-session limits.
Never prints or logs prompts or tool inputs. Any internal error follows the
`onMonitoringFailure` policy (default: interrupt, i.e. fail closed).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cost_guard import audit, config, evaluate, state as state_mod, usage  # noqa: E402

STOP_EVENTS = ("PostToolBatch", "Stop", "SubagentStop")
LENIENT_EVENTS = ("SessionStart", "UserPromptSubmit")  # transcript may not exist yet
ALLOWED_PROMPT_PREFIX = "/cost-guard:"
DENY_EXIT_CODE = 2

NOOP = (0, None, None)


def _interrupt(name: str, message: str, prompt: str):
    """Map an interruption to the output each hook type honors."""
    if name == "PreToolUse":
        return (DENY_EXIT_CODE, None, message)
    if name == "UserPromptSubmit":
        if prompt.lstrip().startswith(ALLOWED_PROMPT_PREFIX):
            return NOOP
        return (0, {"decision": "block", "reason": message}, None)
    if name in STOP_EVENTS:
        return (0, {"continue": False, "stopReason": message}, None)
    return (0, None, message)  # SessionStart cannot block; surface on stderr only


def _failure(event: dict, data: Path, policy: str, exc: Exception, now: float):
    name = event.get("hook_event_name")
    reason = f"cost monitoring unavailable ({type(exc).__name__})"
    try:
        audit.record(data, now, session_id=event.get("session_id"), event="monitoring_failure",
                     hook=name, reason=type(exc).__name__, policy=policy)
    except Exception:
        pass  # the audit log must not mask the failure policy
    if policy == "allow":
        return NOOP
    message = f"[COST GUARD] Session interrupted. Reason: {reason}. Policy: onMonitoringFailure=interrupt."
    prompt = event.get("prompt") if isinstance(event.get("prompt"), str) else ""
    return _interrupt(name, message, prompt)


def handle(event: dict, data: Path, now: float):
    """Return (exit_code, stdout_json_or_None, stderr_or_None)."""
    name = event.get("hook_event_name")
    session_id = event.get("session_id")
    prompt = event.get("prompt") if isinstance(event.get("prompt"), str) else ""
    policy = "interrupt"
    try:
        if name not in ("PreToolUse", "SessionStart", "UserPromptSubmit", *STOP_EVENTS):
            return NOOP
        cwd, transcript = event.get("cwd"), event.get("transcript_path")
        with state_mod.locked(data, session_id):
            if name in LENIENT_EVENTS and isinstance(cwd, str):
                state_mod.write_pointer(data, cwd, session_id, transcript if isinstance(transcript, str) else None)
            global_cfg = config.load_global(data)
            policy = config.effective(global_cfg, None)["onMonitoringFailure"]
            state = state_mod.load(data, session_id)
            settings = config.effective(global_cfg, state)
            policy = settings["onMonitoringFailure"]
            if not settings["enabled"]:
                return NOOP
            if state is None:
                state = state_mod.new_state(session_id, now)

            trip = state.get("tripped")
            if name == "PreToolUse":  # backstop only: reads stored trip, no transcript parsing
                return _interrupt(name, evaluate.format_trip(trip), prompt) if trip else NOOP

            if not trip:
                usage.refresh(state, transcript, settings, name in LENIENT_EVENTS)
                trip = evaluate.evaluate(state, now, settings)
                if trip:
                    state["tripped"] = {**trip, "at": now}
                    audit.record(data, now, session_id=session_id, event="trip", hook=name, kind=trip["kind"],
                                 reason=trip["reason"], cost=trip["cost"], threshold=trip["threshold"])
                elif name in ("Stop", "SubagentStop"):
                    audit.record(data, now, session_id=session_id, event="check", hook=name,
                                 cost=evaluate.session_cost(state))
                state_mod.save(data, session_id, state)
            return _interrupt(name, evaluate.format_trip(trip), prompt) if trip else NOOP
    except Exception as exc:  # fail by policy, never print event content
        return _failure(event, data, policy, exc, now)


def main() -> int:
    now = time.time()
    try:
        event = json.load(sys.stdin)
        if not isinstance(event, dict):
            raise ValueError("expected JSON object")
        data = config.data_dir()
    except Exception as exc:
        print(f"[COST GUARD] invalid hook input ({type(exc).__name__})", file=sys.stderr)
        return DENY_EXIT_CODE
    code, out, err = handle(event, data, now)
    if out is not None:
        print(json.dumps(out))
    if err:
        print(err, file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
