---
name: status
description: Show cost, burn rate and elapsed time for this session
disable-model-invocation: true
allowed-tools: Bash(python3 *cli.py*)
---

Cost guard output (deterministic, produced before this turn):

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --data-dir "${CLAUDE_PLUGIN_DATA}" --session "${CLAUDE_SESSION_ID}" status $ARGUMENTS`

Print the output above verbatim. Do not run any tools and add no commentary.
