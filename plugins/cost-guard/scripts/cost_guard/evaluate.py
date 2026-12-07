"""Pure limit evaluation."""

from __future__ import annotations

from .state import total_cost


def session_cost(state: dict) -> float:
    return total_cost(state) - state["baseline_cost"]


def burn_rate(state: dict, now: float, window_minutes: float) -> float:
    """USD per minute over the rolling window (message timestamps)."""
    since = now - window_minutes * 60
    spent = sum(cost for ts, cost in state["messages"].values() if ts >= since)
    return spent / window_minutes


def evaluate(state: dict, now: float, settings: dict) -> dict | None:
    """Return None if within limits, else {kind, reason, cost, threshold}."""
    cost = session_cost(state)
    limit = settings["maxCostUsd"]
    if limit is not None and cost >= limit:
        return {"kind": "budget", "reason": "Session budget exceeded", "cost": cost, "threshold": f"${limit:.2f}" if limit >= 0.01 else f"${limit:g}"}
    max_rate = settings["maxBurnRateUsdPerMinute"]
    window = settings["burnRateWindowMinutes"]
    if max_rate is not None and window and window > 0:
        rate = burn_rate(state, now, window)
        if rate >= max_rate:
            return {
                "kind": "burn_rate",
                "reason": f"Burn rate exceeded (${rate:.2f}/min over {window:g} min)",
                "cost": cost,
                "threshold": (f"${max_rate:.2f}/min" if max_rate >= 0.01 else f"${max_rate:g}/min"),
            }
    max_minutes = settings["maxDurationMinutes"]
    if max_minutes is not None and now - state["started_at"] >= max_minutes * 60:
        return {
            "kind": "duration",
            "reason": "Session time limit reached",
            "cost": cost,
            "threshold": f"{max_minutes:g} min",
        }
    return None


def format_trip(trip: dict) -> str:
    return (
        "[COST GUARD] Session interrupted. "
        f"Reason: {trip['reason']}. "
        f"Threshold: {trip['threshold']}. "
        f"Estimated cost: ${trip['cost']:.2f}. "
        "Further autonomous execution is blocked; session history and workspace changes are preserved. "
        "Run /cost-guard:status, then /cost-guard:set-budget or /cost-guard:reset to continue."
    )
