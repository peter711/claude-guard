"""Per-million-token rates keyed by model-id prefix, plus config overrides."""

from __future__ import annotations

RATE_KEYS = ("input", "output", "cache_write", "cache_read")

# Source: https://platform.claude.com/docs/en/about-claude/pricing (fetched 2026-12-07), USD per
# million tokens. cache_write is the 5-minute rate; 1-hour cache writes cost 2x the input rate
# (matches the page for every listed model) and are priced that way when the usage object reports
# cache_creation.ephemeral_1h_input_tokens (Claude Code mostly uses 1-hour caching).
# The pricing page lists no API model IDs: IDs below follow Claude Code's naming and the four IDs
# known from the environment; verify against real transcript `message.model` values (e2e check).
# Unknown models still raise PricingError (onMonitoringFailure policy); add `pricing` overrides.
# Longest prefix wins, so "claude-opus-4" must not shadow the more specific entries.
BUILTIN_RATES: dict[str, dict] = {
    "claude-fable-5-2": {"input": 8, "output": 40, "cache_write": 10, "cache_read": 0.2},
    "claude-mythos-5-2": {"input": 8, "output": 40, "cache_write": 10, "cache_read": 0.2},
    "claude-fable-5-1": {"input": 10, "output": 50, "cache_write": 12.5, "cache_read": 0.25},
    "claude-mythos-5-1": {"input": 10, "output": 50, "cache_write": 12.5, "cache_read": 0.25},
    "claude-fable-5": {"input": 10, "output": 50, "cache_write": 12.5, "cache_read": 1},
    "claude-mythos-5": {"input": 10, "output": 50, "cache_write": 12.5, "cache_read": 1},
    "claude-opus-5-5": {"input": 4, "output": 20, "cache_write": 5, "cache_read": 0.2},
    "claude-opus-5": {"input": 5, "output": 25, "cache_write": 6.25, "cache_read": 0.5},
    "claude-opus-4-8": {"input": 5, "output": 25, "cache_write": 6.25, "cache_read": 0.5},
    "claude-opus-4-7": {"input": 5, "output": 25, "cache_write": 6.25, "cache_read": 0.5},
    "claude-opus-4-6": {"input": 5, "output": 25, "cache_write": 6.25, "cache_read": 0.5},
    "claude-opus-4-5": {"input": 5, "output": 25, "cache_write": 6.25, "cache_read": 0.5},
    "claude-opus-4-1": {"input": 15, "output": 75, "cache_write": 18.75, "cache_read": 1.5},
    "claude-opus-4": {"input": 15, "output": 75, "cache_write": 18.75, "cache_read": 1.5},
    "claude-sonnet-5-5": {"input": 2, "output": 10, "cache_write": 2.5, "cache_read": 0.1},
    "claude-sonnet-5": {"input": 2, "output": 10, "cache_write": 2.5, "cache_read": 0.2},
    "claude-sonnet-4-6": {"input": 3, "output": 15, "cache_write": 3.75, "cache_read": 0.3},
    "claude-sonnet-4-5": {"input": 3, "output": 15, "cache_write": 3.75, "cache_read": 0.3},
    "claude-sonnet-4": {"input": 3, "output": 15, "cache_write": 3.75, "cache_read": 0.3},
    "claude-haiku-4-5": {"input": 1, "output": 5, "cache_write": 1.25, "cache_read": 0.1},
    # Haiku 5.5: requests whose prompt (input + cache read + cache write) exceeds 100k tokens use "long".
    "claude-haiku-5-5": {
        "input": 0.10, "output": 0.50, "cache_write": 0.125, "cache_read": 0.01,
        "long": {"input": 0.50, "output": 2.50, "cache_write": 0.625, "cache_read": 0.05},
    },
}
LONG_PROMPT_TOKENS = 100_000

SYNTHETIC_MODEL = "<synthetic>"  # Claude Code placeholder messages, no API cost


class PricingError(Exception):
    pass


def rates_for(model: str, overrides: dict | None = None) -> dict[str, float]:
    """Longest matching prefix wins; overrides beat the built-in table."""
    for table in (overrides or {}, BUILTIN_RATES):
        matches = [p for p in table if isinstance(model, str) and model.startswith(p)]
        if matches:
            rates = table[max(matches, key=len)]
            if not isinstance(rates, dict) or any(
                not isinstance(rates.get(k), (int, float)) or isinstance(rates.get(k), bool)
                for k in RATE_KEYS
            ):
                raise PricingError(f"invalid pricing entry for model prefix {max(matches, key=len)!r}")
            return rates
    raise PricingError(f"no pricing for model {model!r}")


def message_cost(model: str, usage: dict, overrides: dict | None = None) -> float:
    if model == SYNTHETIC_MODEL:
        return 0.0
    rates = rates_for(model, overrides)
    tokens = {
        "input": usage.get("input_tokens", 0),
        "output": usage.get("output_tokens", 0),
        "cache_write": usage.get("cache_creation_input_tokens", 0),
        "cache_read": usage.get("cache_read_input_tokens", 0),
    }
    if "long" in rates and tokens["input"] + tokens["cache_write"] + tokens["cache_read"] > LONG_PROMPT_TOKENS:
        rates = rates["long"]
    total = 0.0
    one_hour = (usage.get("cache_creation") or {}).get("ephemeral_1h_input_tokens", 0)
    if isinstance(one_hour, int) and not isinstance(one_hour, bool) and 0 < one_hour <= tokens["cache_write"]:
        tokens["cache_write"] -= one_hour
        total += one_hour * 2 * rates["input"] / 1_000_000
    for key, count in tokens.items():
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("invalid token count")
        total += count * rates[key] / 1_000_000
    return total
