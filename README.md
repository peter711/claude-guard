# Claude Guard

[Claude Code](https://code.claude.com/docs/en/plugins) `PreToolUse` hook that blocks direct access to secrets and a few risky shell commands before they run.

> **Scope:** best-effort protection against accidental secret reads and high-risk commands. Not a security boundary.

## Requirements

- Claude Code **v2.1.295+**
- `python3` 3.10+ on your `PATH`

## Install

In Claude Code:

```text
/plugin marketplace add peter711/claude-guard
/plugin install agent-guard@claude-guard-marketplace
```

Reload plugins, then run `/hooks` to confirm the `PreToolUse` hook is listed.

To update or remove:

```bash
claude plugin marketplace update claude-guard-marketplace
claude plugin uninstall agent-guard@claude-guard-marketplace
```

> **Upgrading from 0.3.x:** the plugin was renamed from `claude-guard` to `agent-guard` (names starting with `claude-` are reserved). Run `claude plugin uninstall claude-guard@claude-guard-marketplace`, then install `agent-guard` as above.

## What gets blocked

| Example | Result |
|---|---|
| `cat .env`, `Read: .env.local`, `Grep` on `.env` | Deny |
| `cat ~/.ssh/id_ed25519`, `cat ~/.aws/credentials` | Deny |
| `rm -rf build`, `sudo ...`, `git push --force` | Deny |
| `aws s3 rm ...`, `aws ec2 terminate-instances ...`, `aws iam create-access-key` | Deny |
| `aws secretsmanager get-secret-value`, `printenv AWS_SECRET_ACCESS_KEY`, `vault read aws/creds/...` | Deny |
| `az group delete ...`, `az keyvault purge ...`, `Remove-AzResourceGroup ...`, `az role assignment create ...` | Deny |
| `az keyvault secret show ...`, `az storage account keys list ...`, `Get-AzAccessToken`, `printenv AZURE_CLIENT_SECRET` | Deny |
| `env`, `printenv`, `set`, `export -p`, `cat /proc/self/environ` | Deny (environment dump) |
| `cat .env.example`, `git status`, `aws ec2 describe-instances`, `aws s3 ls`, `az group list`, `az vm show ...` | Allow (normal permissions apply) |
| `env VAR=x cmd`, `printenv HOME`, `set -euo pipefail`, `export FOO=bar` | Allow |

Also blocked: `.npmrc`, `.pypirc`, `.netrc`, `.kube/config`, `.aws/config`, AWS CLI/SSO caches, Azure CLI and Az PowerShell token caches and `.azure/config` (`azureProfile.json`, `clouds.config` and `.azure/config.json` stay allowed), `~/.vault-token`, GitHub CLI tokens, and `.pem`/`.p12`/`.pfx` files. Allowed templates: `.env.example`, `.env.sample`, `.env.template`, `.env.dist`.

The hook covers `Bash`, `PowerShell`, `Read`, `Write`, `Edit`, `NotebookEdit`, `Grep`, and `Glob`. It never logs tool inputs, and fails closed on malformed input or runtime errors.

## Limitations

- A shell can build paths dynamically, run other programs, or read secrets from environment variables, which bypasses this hook.
- AWS and Vault rules match CLI verbs and are best-effort; boto3, `bash -c`, aliases, or other tools bypass them.
- Azure rules match `az` and Az PowerShell verbs and are best-effort; `az rest` with other endpoints, Azure SDKs, `bash -c`, options placed before the command group, or other tools bypass them.
- Environment rules match common whole-environment dumps only (including one level of `bash -c`). Aliases, `eval`/base64, interpreter one-liners (Python, Node, Ruby, Perl, `jq`, `awk`), `docker exec`, `docker inspect`, `docker compose config`, and reading a single variable under an unrecognised name bypass them. Set `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`, use the sandbox `credentials.envVars` deny mode, and prefer short-lived credentials as the primary defence; this hook is a last safety net.
- MCP and custom tools are not inspected.
- Pattern matching may block harmless commands that mention `.env`.
- For stronger guarantees, use [sandboxing](https://code.claude.com/docs/en/sandboxing), deny permissions, and keep secrets out of the agent's environment.

## Cost guard (`cost-guard`)

Opt-in per-session cost watchdog. It tracks estimated cost from the session and subagent transcripts, and interrupts the session when a limit is hit. No LLM is involved and nothing leaves your machine.

```text
/plugin install cost-guard@claude-guard-marketplace
/cost-guard:enable --budget 15 --burn-rate 0.5 --window 5 --max-minutes 480
/cost-guard:status
/cost-guard:set-budget 25
/cost-guard:reset
/cost-guard:disable
```

- `set-budget` and `reset` clear a trip; `reset` also zeroes the cost baseline and restarts the clock. `disable` switches the watchdog off for the session.
- Limits: total cost, burn rate over a rolling window (USD per minute), and wall-clock duration. The first trip is stored and persists until `set-budget`, `reset` or `disable`.
- On a trip, `PostToolBatch`, `Stop` and `SubagentStop` return `continue: false` with the reason, cost and threshold, `UserPromptSubmit` blocks prompts (except `/cost-guard:*`), and `PreToolUse` denies tool calls (including subagents) as a backstop. Other sessions are unaffected; each session has its own state file.
- Resuming a session keeps its accumulated cost. `--fork-session` and `/clear` create a new session id and a new budget.
- The audit log (`audit.jsonl`) and state live in `${CLAUDE_PLUGIN_DATA}`. They never contain prompts or tool inputs.

**Pricing.** `pricing.py` has built-in per-million-token rates from the Anthropic pricing page (5-minute cache-write rate, so 1-hour cache writes are slightly under-counted; Haiku 5.5 uses its long-prompt tier above 100k prompt tokens). Model-ID prefixes are not listed on that page and need confirming against real transcripts. Unknown models count as a monitoring failure, which interrupts by default. To add or override a model, put rates per million tokens, keyed by model-id prefix, in `${CLAUDE_PLUGIN_DATA}/config.json`:

```json
{
  "costGuard": {
    "enabled": false,
    "maxCostUsd": 15,
    "maxBurnRateUsdPerMinute": 0.5,
    "burnRateWindowMinutes": 5,
    "maxDurationMinutes": 480,
    "includeSubagents": true,
    "onMonitoringFailure": "interrupt",
    "pricing": {
      "<model-id-prefix>": { "input": 0, "output": 0, "cache_write": 0, "cache_read": 0 }
    }
  }
}
```

Precedence: built-in defaults, then this file, then per-session overrides from the skills. `onMonitoringFailure` is `interrupt` (fail closed, default) or `allow`. Monitoring failures include a missing or unreadable transcript, an unknown model price, a corrupt state file and too many malformed transcript lines.

**Limits of this approach**

- Enforcement runs at hook points only. A single very long generation with no tool activity is not checked, in-flight requests can overshoot, and the time limit is not checked by an independent timer.
- Transcript output tokens can be placeholders, so the estimate is a lower bound. For `claude -p` runs, also use the native `--max-budget-usd`.
- The transcript format is internal and may change; parsing is isolated in `usage.py`.

**Verified with Claude Code 2.1.337 in `-p` mode (2026-12-07):**

1. `${CLAUDE_SESSION_ID}` is substituted in skill shell injection. `${CLAUDE_PLUGIN_DATA}` is not exported to the injected command, so the skills pass it as `--data-dir`. Skills also need `allowed-tools` for the injected command, or it fails with "requires approval".
2. `continue: false` from `PostToolBatch` halts a `-p` run (`terminal_reason: hook_stopped`). A tripped session resumed with `--resume` blocks normal prompts without calling the API.
3. Transcript shape and `<session>/subagents/agent-*.jsonl` match the parser. Estimated cost equalled the reported `total_cost_usd` exactly in two runs, one with a subagent. Model id `claude-haiku-5-5` matched the table. Claude Code uses 1-hour cache writes, which are priced at 2x input.
4. `/cost-guard:*` prompts pass through the `UserPromptSubmit` block, and `set-budget` clears a trip so the session continues.

**Still not verified:** interactive (non-`-p`) runs, other model-id prefixes in the pricing table, and how `stopReason` is displayed to the user.

## Development

```bash
python3 -m unittest discover -s tests -v
claude plugin validate .
```

Rules live in `plugins/claude-guard/scripts/claude_guard/` (`sensitive_paths.py`, `policy.py`, and `commands/` split into `core.py`, `aws.py`, `azure.py`, `vault.py`, `environment.py`). New tools also need adding to the `matcher` in `hooks.json`.

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

MIT
