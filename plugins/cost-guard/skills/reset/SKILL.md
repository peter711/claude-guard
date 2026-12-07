---
name: reset
description: Zero the cost baseline, restart the clock and clear a trip
disable-model-invocation: true
allowed-tools: Bash(python3 *cli.py*)
---

Cost guard output (deterministic, produced before this turn):

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --data-dir "${CLAUDE_PLUGIN_DATA}" --session "${CLAUDE_SESSION_ID}" reset $ARGUMENTS`

Print the output above verbatim. Do not run any tools and add no commentary.
