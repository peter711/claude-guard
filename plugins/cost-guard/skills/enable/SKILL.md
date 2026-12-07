---
name: enable
description: Enable the cost watchdog for this session with a budget
disable-model-invocation: true
allowed-tools: Bash(python3 *cli.py*)
argument-hint: "--budget USD [--burn-rate USD_PER_MIN] [--window MINUTES] [--max-minutes N]"
---

Cost guard output (deterministic, produced before this turn):

!`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --data-dir "${CLAUDE_PLUGIN_DATA}" --session "${CLAUDE_SESSION_ID}" enable $ARGUMENTS`

Print the output above verbatim. Do not run any tools and add no commentary.
