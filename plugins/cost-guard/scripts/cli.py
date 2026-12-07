#!/usr/bin/env python3
"""Cost watchdog CLI used by the /cost-guard:* skills (Python standard library only)."""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cost_guard import config, evaluate, state as state_mod, usage  # noqa: E402


def _positive(text: str) -> float:
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cost-guard", exit_on_error=False)
    parser.add_argument("--session", default="")
    sub = parser.add_subparsers(dest="command", required=True)
    enable = sub.add_parser("enable")
    enable.add_argument("--budget", type=_positive, required=True)
    enable.add_argument("--burn-rate", type=_positive)
    enable.add_argument("--window", type=_positive)
    enable.add_argument("--max-minutes", type=_positive)
    sub.add_parser("status")
    set_budget = sub.add_parser("set-budget")
    set_budget.add_argument("budget", type=_positive)
    sub.add_parser("reset")
    sub.add_parser("disable")
    return parser


def _resolve_session(arg: str, data: Path, cwd: str) -> tuple[str, str | None]:
    """Session id from the skill substitution, else the per-cwd pointer written by hooks."""
    pointer = state_mod.read_pointer(data, cwd)
    if arg and "$" not in arg and "{" not in arg:
        known = pointer if pointer and pointer.get("session_id") == arg else {}
        return arg, known.get("transcript_path")
    if not pointer or not isinstance(pointer.get("session_id"), str):
        raise RuntimeError("cannot determine the current session id (no ${CLAUDE_SESSION_ID} and no session pointer)")
    return pointer["session_id"], pointer.get("transcript_path")


def _minutes(value: float) -> str:
    hours, mins = divmod(int(value), 60)
    return f"{hours}h {mins:02d}m" if hours and mins else (f"{hours}h" if hours else f"{mins}m")


def _refresh(state: dict, settings: dict, transcript: str | None) -> str | None:
    """Update usage; return an error description instead of raising."""
    try:
        usage.refresh(state, state.get("transcript_path") or transcript, settings, lenient_missing=True)
    except Exception as exc:
        return type(exc).__name__
    return None


def _status(state: dict | None, settings: dict, now: float, error: str | None) -> str:
    if state is None or not settings["enabled"]:
        return "Cost Watchdog: DISABLED"
    cost = evaluate.session_cost(state)
    tripped = state.get("tripped")
    lines = [f"Cost Watchdog: {'TRIPPED' if tripped else 'ACTIVE'}", ""]
    if settings["maxCostUsd"] is not None:
        lines.append(f"Session budget:    ${settings['maxCostUsd']:.2f}")
    lines.append(f"Estimated cost:    ${cost:.2f} (lower bound: transcript output tokens under-count)")
    if settings["maxCostUsd"] is not None:
        lines.append(f"Remaining budget:  ${max(settings['maxCostUsd'] - cost, 0):.2f}")
    rate = evaluate.burn_rate(state, now, settings["burnRateWindowMinutes"])
    lines.append(f"Current burn rate: ${rate:.2f}/min (over {settings['burnRateWindowMinutes']:g} min)")
    if settings["maxBurnRateUsdPerMinute"] is not None:
        lines.append(f"Maximum burn rate: ${settings['maxBurnRateUsdPerMinute']:.2f}/min")
    lines.append(f"Elapsed time:      {_minutes((now - state['started_at']) / 60)}")
    if settings["maxDurationMinutes"] is not None:
        lines.append(f"Maximum duration:  {_minutes(settings['maxDurationMinutes'])}")
    if tripped:
        lines += ["", evaluate.format_trip(tripped)]
    if error:
        lines += ["", f"Monitoring problem: {error} (onMonitoringFailure={settings['onMonitoringFailure']})"]
    return "\n".join(lines)


def run(argv: list[str], data: Path, now: float, cwd: str) -> str:
    args = _parser().parse_args(argv)
    session_id, pointer_transcript = _resolve_session(args.session, data, cwd)
    with state_mod.locked(data, session_id):
        try:
            state = state_mod.load(data, session_id)
        except state_mod.StateError:
            if args.command == "status":
                raise
            state = None  # corrupt state: enable/reset/disable/set-budget start fresh
        settings = config.effective(config.load_global(data), state)
        if state is None and args.command != "status":
            state = state_mod.new_state(session_id, now, pointer_transcript)
        settings_override = state["settings"] if state else {}

        if args.command == "enable":
            settings_override.update(enabled=True, maxCostUsd=args.budget)
            for key, value in (("maxBurnRateUsdPerMinute", args.burn_rate),
                               ("burnRateWindowMinutes", args.window),
                               ("maxDurationMinutes", args.max_minutes)):
                if value is not None:
                    settings_override[key] = value
            state["tripped"] = None
        elif args.command == "set-budget":
            settings_override["maxCostUsd"] = args.budget
            state["tripped"] = None
        elif args.command == "disable":
            settings_override["enabled"] = False
            state["tripped"] = None
        elif args.command == "reset":
            settings = config.effective(config.load_global(data), state)
            error = _refresh(state, settings, pointer_transcript)
            if error:
                raise RuntimeError(f"cannot reset: usage unavailable ({error})")
            state["baseline_cost"] = state_mod.total_cost(state)
            state["started_at"] = now
            state["tripped"] = None

        settings = config.effective(config.load_global(data), state)
        error = None
        if state is not None and settings["enabled"] and args.command != "disable":
            error = _refresh(state, settings, pointer_transcript)
        if state is not None and (args.command != "status" or error is None):
            state_mod.save(data, session_id, state)
        return _status(state, settings, now, error)


def main() -> int:
    try:
        argv = sys.argv[1:]
        data = config.data_dir()
        # Skill shell injection does not export CLAUDE_PLUGIN_DATA, so skills pass it explicitly.
        if len(argv) >= 2 and argv[0] == "--data-dir":
            data, argv = Path(argv[1]) if argv[1] else data, argv[2:]
        print(run(argv, data, time.time(), os.getcwd()))
    except (argparse.ArgumentError, SystemExit):
        print("usage: cli.py [--session ID] enable --budget USD [--burn-rate USD] [--window MIN] [--max-minutes N] | status | set-budget USD | reset | disable", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"cost-guard: {exc}" if isinstance(exc, RuntimeError) else f"cost-guard: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
