---
name: disable
description: Disable the cost watchdog for this session
disable-model-invocation: true
allowed-tools: Bash(python3 *cli.py*)
---

Cost guard output (deterministic, produced before this turn):

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --data-dir "${CLAUDE_PLUGIN_DATA}" --session "${CLAUDE_SESSION_ID}" disable $ARGUMENTS`

Print the output above verbatim. Do not run any tools and add no commentary.
