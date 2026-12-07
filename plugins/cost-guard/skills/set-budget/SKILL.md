---
name: set-budget
description: Change the maximum cost for this session and clear a trip
disable-model-invocation: true
allowed-tools: Bash(python3 *cli.py*)
argument-hint: "USD"
---

Cost guard output (deterministic, produced before this turn):

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --data-dir "${CLAUDE_PLUGIN_DATA}" --session "${CLAUDE_SESSION_ID}" set-budget $ARGUMENTS`

Print the output above verbatim. Do not run any tools and add no commentary.
