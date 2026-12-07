"""Incremental transcript reader (isolated: the transcript format is internal and may change).

Assumed line shape (see README "Not verified"): JSONL objects with
type "assistant", timestamp (ISO 8601), message.id, message.model and
message.usage{input_tokens, output_tokens, cache_creation_input_tokens,
cache_read_input_tokens}. Streamed chunks repeat message.id, so cost is kept
per id (max wins). Output tokens in transcripts can be placeholders, so the
total is a lower-bound estimate.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .pricing import message_cost

MAX_BAD_LINES = 10


class UsageError(Exception):
    pass


def _parse_ts(value) -> float:
    if not isinstance(value, str):
        raise ValueError("missing timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def transcript_files(transcript_path: str, include_subagents: bool) -> list[Path]:
    main = Path(transcript_path)
    files = [main]
    if include_subagents:
        # Assumed layout: <session>.jsonl next to <session>/subagents/agent-*.jsonl 
        files += sorted(main.with_suffix("").joinpath("subagents").glob("agent-*.jsonl"))
    return files


def _ingest_file(state: dict, path: Path, pricing: dict) -> None:
    key = str(path)
    offset = state["files"].get(key, 0)
    with open(path, "rb") as handle:
        handle.seek(offset)
        data = handle.read()
    end = data.rfind(b"\n") + 1  # leave a partially written last line for next time
    for raw in data[:end].splitlines():
        if not raw.strip():
            continue
        try:
            line = json.loads(raw)
        except ValueError:
            state["bad_lines"] += 1
            continue
        if not isinstance(line, dict) or line.get("type") != "assistant":
            continue
        message = line.get("message")
        try:
            msg_id, model, usage = message["id"], message["model"], message["usage"]
            if not isinstance(msg_id, str) or not isinstance(usage, dict):
                raise ValueError("bad message")
            ts = _parse_ts(line.get("timestamp"))
        except (TypeError, KeyError, ValueError):
            state["bad_lines"] += 1
            continue
        try:
            cost = message_cost(model, usage, pricing)
        except ValueError:  # bad token counts; unknown pricing raises PricingError and propagates
            state["bad_lines"] += 1
            continue
        previous = state["messages"].get(msg_id)
        if previous is None:
            state["messages"][msg_id] = [ts, cost]
        elif cost > previous[1]:
            previous[1] = cost
    state["files"][key] = offset + end


def refresh(state: dict, transcript_path: str | None, settings: dict, lenient_missing: bool) -> None:
    """Parse only new transcript bytes into `state`. Raises UsageError/PricingError on failure."""
    if not transcript_path:
        if lenient_missing:
            return
        raise UsageError("no transcript_path in hook input")
    state["transcript_path"] = transcript_path
    for path in transcript_files(transcript_path, bool(settings["includeSubagents"])):
        try:
            _ingest_file(state, path, settings["pricing"])
        except FileNotFoundError:
            if path == Path(transcript_path) and not lenient_missing:
                raise UsageError("transcript not readable") from None
        except OSError as exc:
            raise UsageError("transcript not readable") from exc
    if state["bad_lines"] > MAX_BAD_LINES:
        raise UsageError("too many malformed transcript lines")
