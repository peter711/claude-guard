"""Run with: python3 -m unittest discover -s tests -v

Fixtures under tests/fixtures/cost_guard follow the transcript shape assumed in
the plan (not captured from a real session). Tests use override rates only.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins" / "cost-guard"
SCRIPTS = PLUGIN / "scripts"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cost_guard"
sys.path.insert(0, str(SCRIPTS))

import cli  # noqa: E402
import hook  # noqa: E402
from cost_guard import audit, config, evaluate, pricing, state as state_mod, usage  # noqa: E402

# USD per 1M tokens, test-only (not real prices).
RATES = {"input": 10, "output": 20, "cache_write": 30, "cache_read": 5}
PRICING = {"test-model": RATES}
# Fixture costs: msg_1 = 1 + 1.6 + 0.3 + 1 = 3.9 (max of the repeated id), msg_2 = 1.0, subagent msg_3 = 2.0.
MAIN_COST, SUB_COST = 4.9, 2.0
BASE = usage._parse_ts("2026-01-01T00:00:00Z")
NOW = BASE + 300
SECRET = "SECRET-MARKER-123"


class Env:
    """Temp data dir plus per-session transcript copies of the fixtures."""

    def __init__(self, test):
        self.tmp = Path(tempfile.mkdtemp())
        test.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = self.tmp / "data"
        self.data.mkdir()
        self.set_global({"pricing": PRICING})

    def set_global(self, cfg):
        (self.data / "config.json").write_text(json.dumps({"costGuard": cfg}))

    def transcript(self, name="s1", subagent=True):
        main = self.tmp / f"{name}.jsonl"
        shutil.copy(FIXTURES / "main.jsonl", main)
        if subagent:
            sub = self.tmp / name / "subagents"
            sub.mkdir(parents=True)
            shutil.copy(FIXTURES / "subagent.jsonl", sub / "agent-a1.jsonl")
        return str(main)

    def cli(self, *argv, session="s1", now=NOW):
        return cli.run(["--session", session, *argv], self.data, now, str(self.tmp))

    def hook(self, name, session="s1", transcript=None, now=NOW, **extra):
        event = {"hook_event_name": name, "session_id": session, "cwd": str(self.tmp)}
        if transcript is not None:
            event["transcript_path"] = transcript
        event.update(extra)
        return hook.handle(event, self.data, now)

    def state(self, session="s1"):
        return state_mod.load(self.data, session)


class PricingTest(unittest.TestCase):
    def test_cost_per_token_class(self):
        for key, field in (("input", "input_tokens"), ("output", "output_tokens"),
                           ("cache_write", "cache_creation_input_tokens"),
                           ("cache_read", "cache_read_input_tokens")):
            with self.subTest(key=key):
                self.assertAlmostEqual(pricing.message_cost("test-model-x", {field: 1_000_000}, PRICING), RATES[key])

    def test_longest_prefix_wins_and_overrides_beat_builtin(self):
        table = {"m": RATES, "m-big": {**RATES, "input": 99}}
        self.assertEqual(pricing.rates_for("m-big-1", table)["input"], 99)
        self.assertEqual(pricing.rates_for("m-small", table)["input"], 10)

    def test_unknown_model_and_bad_entries_raise(self):
        with self.assertRaises(pricing.PricingError):
            pricing.message_cost("other-model", {"input_tokens": 1}, PRICING)
        with self.assertRaises(pricing.PricingError):
            pricing.message_cost("m", {}, {"m": {"input": 1}})

    def test_builtin_rates_complete_and_long_prompt_tier(self):
        for prefix in pricing.BUILTIN_RATES:
            with self.subTest(prefix=prefix):
                pricing.rates_for(prefix)  # raises on incomplete entries
        # Haiku 5.5: prompt over 100k tokens (input + cache) uses the long tier.
        self.assertAlmostEqual(pricing.message_cost("claude-haiku-5-5", {"input_tokens": 100_000}), 0.01)
        self.assertAlmostEqual(pricing.message_cost("claude-haiku-5-5", {"input_tokens": 100_001}), 0.0500005)
        # Longest prefix wins: 5-5 must not fall back to the cheaper 5 entry.
        self.assertAlmostEqual(pricing.message_cost("claude-sonnet-5-5-20260101", {"input_tokens": 1_000_000}), 2.0)
        self.assertAlmostEqual(pricing.message_cost("claude-sonnet-5", {"cache_read_input_tokens": 1_000_000}), 0.20)

    def test_one_hour_cache_writes_cost_double_input(self):
        usage = {"cache_creation_input_tokens": 1_000_000, "cache_creation": {"ephemeral_1h_input_tokens": 400_000}}
        # sonnet 5.5: 5m write $2.50/M, 1h write $4/M -> 0.6*2.5 + 0.4*4
        self.assertAlmostEqual(pricing.message_cost("claude-sonnet-5-5", usage), 3.1)

    def test_synthetic_messages_are_free(self):
        self.assertEqual(pricing.message_cost("<synthetic>", {"input_tokens": 5}, {}), 0.0)


class UsageTest(unittest.TestCase):
    def setUp(self):
        self.env = Env(self)
        self.settings = config.effective({"pricing": PRICING}, None)

    def refresh(self, state, path):
        usage.refresh(state, path, self.settings, lenient_missing=False)

    def test_dedupe_and_subagent_aggregation(self):
        state = state_mod.new_state("s1", NOW)
        self.refresh(state, self.env.transcript())
        self.assertEqual(sorted(state["messages"]), ["msg_1", "msg_2", "msg_3"])
        self.assertAlmostEqual(state_mod.total_cost(state), MAIN_COST + SUB_COST)

    def test_subagents_can_be_excluded(self):
        state = state_mod.new_state("s1", NOW)
        self.settings["includeSubagents"] = False
        self.refresh(state, self.env.transcript())
        self.assertAlmostEqual(state_mod.total_cost(state), MAIN_COST)

    def test_incremental_offsets_and_partial_line(self):
        path = self.env.transcript(subagent=False)
        state = state_mod.new_state("s1", NOW)
        self.refresh(state, path)
        self.refresh(state, path)  # nothing new: no double counting
        self.assertAlmostEqual(state_mod.total_cost(state), MAIN_COST)
        line = json.dumps({"type": "assistant", "timestamp": "2026-01-01T00:03:00Z",
                           "message": {"id": "msg_4", "model": "test-model-1", "usage": {"input_tokens": 100000}}})
        with open(path, "a") as handle:
            handle.write(line[:20])  # partially written line is left for later
        self.refresh(state, path)
        self.assertNotIn("msg_4", state["messages"])
        with open(path, "a") as handle:
            handle.write(line[20:] + "\n")
        self.refresh(state, path)
        self.assertAlmostEqual(state_mod.total_cost(state), MAIN_COST + 1.0)

    def test_malformed_lines_counted_then_fail_past_threshold(self):
        path = self.env.tmp / "bad.jsonl"
        path.write_text("not json\n" * (usage.MAX_BAD_LINES))
        state = state_mod.new_state("s1", NOW)
        self.refresh(state, str(path))
        self.assertEqual(state["bad_lines"], usage.MAX_BAD_LINES)
        path.write_text(path.read_text() + '{"type":"assistant","message":{"id":"x"}}\n')
        with self.assertRaises(usage.UsageError):
            self.refresh(state, str(path))

    def test_missing_transcript_policy(self):
        state = state_mod.new_state("s1", NOW)
        usage.refresh(state, str(self.env.tmp / "none.jsonl"), self.settings, lenient_missing=True)
        with self.assertRaises(usage.UsageError):
            usage.refresh(state, str(self.env.tmp / "none.jsonl"), self.settings, lenient_missing=False)
        with self.assertRaises(usage.UsageError):
            usage.refresh(state, None, self.settings, lenient_missing=False)


class EvaluateTest(unittest.TestCase):
    def base(self, **settings):
        state = state_mod.new_state("s", 0.0)
        state["messages"] = {"a": [100.0, 3.0], "b": [250.0, 3.0]}
        return state, config.effective(settings, None)

    def test_budget_burn_rate_and_duration(self):
        state, cfg = self.base(maxCostUsd=6)
        self.assertEqual(evaluate.evaluate(state, 300, cfg)["kind"], "budget")  # >= is a trip
        state, cfg = self.base(maxCostUsd=7)
        self.assertIsNone(evaluate.evaluate(state, 300, cfg))
        state, cfg = self.base(maxBurnRateUsdPerMinute=1, burnRateWindowMinutes=2)  # only b in window: 3/2
        self.assertEqual(evaluate.evaluate(state, 300, cfg)["kind"], "burn_rate")
        state, cfg = self.base(maxDurationMinutes=5)
        self.assertEqual(evaluate.evaluate(state, 300, cfg)["kind"], "duration")
        self.assertIsNone(evaluate.evaluate(state, 299, cfg))


class HookTest(unittest.TestCase):
    def setUp(self):
        self.env = Env(self)
        self.tp = self.env.transcript()

    def enable(self, *argv, session="s1"):
        self.env.cli("enable", *argv, session=session)

    def test_disabled_by_default_writes_no_state(self):
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp), hook.NOOP)
        self.assertIsNone(self.env.state())

    def test_under_budget_allows(self):
        self.enable("--budget", "100")
        for name in ("PostToolBatch", "Stop", "SubagentStop", "PreToolUse"):
            self.assertEqual(self.env.hook(name, transcript=self.tp), hook.NOOP, name)
        self.assertAlmostEqual(evaluate.session_cost(self.env.state()), MAIN_COST + SUB_COST)

    def test_trip_interrupts_each_hook_type(self):
        self.enable("--budget", "5")
        code, out, err = self.env.hook("PostToolBatch", transcript=self.tp)
        self.assertEqual((code, out["continue"], err), (0, False, None))
        for needle in ("Session budget exceeded", "$5.00", "$6.90"):
            self.assertIn(needle, out["stopReason"])
        code, out, err = self.env.hook("PreToolUse", transcript=self.tp, tool_name="Bash", agent_id="a1")
        self.assertEqual(code, 2)
        self.assertIn("$5.00", err)
        self.assertEqual(self.env.hook("Stop", transcript=self.tp)[1]["continue"], False)
        self.assertEqual(self.env.hook("UserPromptSubmit", transcript=self.tp, prompt="go on")[1]["decision"], "block")

    def test_cost_guard_prompts_allowed_while_tripped(self):
        self.enable("--budget", "5")
        self.env.hook("PostToolBatch", transcript=self.tp)
        for prompt in ("/cost-guard:status", "  /cost-guard:set-budget 20"):
            self.assertEqual(self.env.hook("UserPromptSubmit", transcript=self.tp, prompt=prompt), hook.NOOP)

    def test_set_budget_and_reset_clear_trip(self):
        self.enable("--budget", "5")
        self.env.hook("PostToolBatch", transcript=self.tp)
        self.env.cli("set-budget", "50")
        self.assertIsNone(self.env.state()["tripped"])
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp), hook.NOOP)
        self.env.cli("set-budget", "5")
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp)[1]["continue"], False)
        out = self.env.cli("reset")
        self.assertIn("$0.00", out)
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp), hook.NOOP)

    def test_burn_rate_trips_before_budget(self):
        self.enable("--budget", "100", "--burn-rate", "1", "--window", "5")
        out = self.env.hook("PostToolBatch", transcript=self.tp)[1]
        self.assertIn("Burn rate exceeded", out["stopReason"])
        self.assertEqual(self.env.state()["tripped"]["kind"], "burn_rate")

    def test_time_limit_uses_injected_clock(self):
        self.enable("--budget", "100", "--max-minutes", "10")
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp, now=NOW + 599), hook.NOOP)
        out = self.env.hook("PostToolBatch", transcript=self.tp, now=NOW + 600)[1]
        self.assertIn("time limit", out["stopReason"])

    def test_resume_keeps_cost(self):
        self.enable("--budget", "100")
        self.env.hook("PostToolBatch", transcript=self.tp)
        before = evaluate.session_cost(self.env.state())
        self.env.hook("SessionStart", transcript=self.tp, source="resume")
        self.assertAlmostEqual(evaluate.session_cost(self.env.state()), before)

    def test_concurrent_sessions_are_independent(self):
        other = self.env.transcript("s2", subagent=False)
        self.enable("--budget", "5", session="s1")
        self.enable("--budget", "5", session="s2")
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp)[1]["continue"], False)
        self.assertEqual(self.env.hook("PostToolBatch", session="s2", transcript=other), hook.NOOP)
        self.assertEqual(self.env.hook("PreToolUse", session="s2", transcript=other), hook.NOOP)
        self.assertIsNone(self.env.state("s2")["tripped"])

    def test_global_enable_applies_without_cli(self):
        self.env.set_global({"enabled": True, "maxCostUsd": 5, "pricing": PRICING})
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp)[1]["continue"], False)

    def test_failure_policy_interrupt_vs_allow(self):
        self.enable("--budget", "100")
        bad = self.env.tmp / "bad-model.jsonl"
        bad.write_text(json.dumps({"type": "assistant", "timestamp": "2026-01-01T00:00:00Z",
                                   "message": {"id": "m", "model": "unknown-x", "usage": {"input_tokens": 1}}}) + "\n")
        cases = {
            "unknown model": dict(transcript=str(bad)),
            "missing transcript_path": dict(),
            "unreadable transcript": dict(transcript=str(self.env.tmp / "gone.jsonl")),
        }
        for label, kwargs in cases.items():
            with self.subTest(label, policy="interrupt"):
                out = self.env.hook("PostToolBatch", **kwargs)[1]
                self.assertFalse(out["continue"])
                self.assertIn("monitoring unavailable", out["stopReason"])
        self.env.cli("status")  # keep CLI usable meanwhile
        self.env.set_global({"onMonitoringFailure": "allow", "pricing": PRICING})
        for label, kwargs in cases.items():
            with self.subTest(label, policy="allow"):
                self.assertEqual(self.env.hook("PostToolBatch", **kwargs), hook.NOOP)
        entries = [json.loads(line) for line in (self.env.data / "audit.jsonl").read_text().splitlines()]
        self.assertTrue(any(e["event"] == "monitoring_failure" and e["policy"] == "allow" for e in entries))

    def test_session_start_tolerates_missing_transcript(self):
        self.enable("--budget", "100")
        self.assertEqual(self.env.hook("SessionStart", transcript=str(self.env.tmp / "later.jsonl")), hook.NOOP)

    def test_corrupt_state_fails_closed_and_cli_recovers(self):
        self.enable("--budget", "100")
        (self.env.data / "sessions" / "s1.json").write_text("{broken")
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp)[1]["continue"], False)
        self.assertEqual(self.env.hook("PreToolUse", transcript=self.tp)[0], 2)
        self.assertEqual(self.env.hook("UserPromptSubmit", prompt="/cost-guard:enable --budget 9"), hook.NOOP)
        self.env.cli("enable", "--budget", "100")
        self.assertEqual(self.env.hook("PostToolBatch", transcript=self.tp), hook.NOOP)

    def test_audit_records_trip_and_checks_without_content(self):
        self.enable("--budget", "100")
        self.env.hook("Stop", transcript=self.tp)
        self.env.cli("set-budget", "5")
        self.env.hook("PostToolBatch", transcript=self.tp)
        entries = [json.loads(line) for line in (self.env.data / "audit.jsonl").read_text().splitlines()]
        self.assertEqual([e["event"] for e in entries], ["check", "trip"])
        self.assertEqual(entries[1]["kind"], "budget")

    def test_no_prompt_or_tool_content_is_emitted_or_stored(self):
        self.enable("--budget", "5")
        results = [
            self.env.hook("UserPromptSubmit", transcript=self.tp, prompt=f"{SECRET} do it"),
            self.env.hook("PreToolUse", transcript=self.tp, tool_name="Bash", tool_input={"command": SECRET}),
            self.env.hook("PostToolBatch", transcript=self.tp, tool_input={"command": SECRET}),
        ]
        self.assertNotIn(SECRET, json.dumps(results))
        for path in self.env.data.rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET, path.read_text(), str(path))

    def test_cli_end_to_end_via_subprocess(self):
        self.enable("--budget", "5")
        env = {**os.environ, "CLAUDE_PLUGIN_DATA": str(self.env.data)}
        event = {"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.env.tmp),
                 "transcript_path": self.tp, "tool_name": "Bash", "tool_input": {"command": SECRET}}
        post = {**event, "hook_event_name": "PostToolBatch"}
        run = lambda ev: subprocess.run([sys.executable, str(SCRIPTS / "hook.py")], input=json.dumps(ev),
                                        capture_output=True, text=True, env=env)
        first = run(post)
        self.assertEqual(first.returncode, 0)
        self.assertFalse(json.loads(first.stdout)["continue"])
        second = run(event)
        self.assertEqual(second.returncode, 2)
        self.assertNotIn(SECRET, second.stdout + second.stderr)
        bad = subprocess.run([sys.executable, str(SCRIPTS / "hook.py")], input="[]", capture_output=True, text=True, env=env)
        self.assertEqual(bad.returncode, 2)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.env = Env(self)
        self.tp = self.env.transcript()

    def test_status_output_and_remaining_budget(self):
        self.env.hook("SessionStart", transcript=self.tp)
        self.env.cli("enable", "--budget", "15", "--burn-rate", "0.5", "--max-minutes", "480")
        out = self.env.cli("status")
        for needle in ("Cost Watchdog: ACTIVE", "$15.00", "$6.90", "$8.10", "Maximum burn rate: $0.50/min", "8h"):
            self.assertIn(needle, out)

    def test_disable_and_disabled_status(self):
        self.assertIn("DISABLED", self.env.cli("status"))
        self.env.cli("enable", "--budget", "5")
        self.assertIn("DISABLED", self.env.cli("disable"))

    def test_session_resolved_from_pointer_when_unsubstituted(self):
        self.env.hook("SessionStart", session="abc", transcript=self.tp)
        out = cli.run(["--session", "${CLAUDE_SESSION_ID}", "enable", "--budget", "50"], self.env.data, NOW, str(self.env.tmp))
        self.assertIn("ACTIVE", out)
        self.assertIsNotNone(self.env.state("abc"))
        self.assertIn("$6.90", out)  # transcript path came from the pointer
        with self.assertRaises(RuntimeError):
            cli.run(["--session", "", "status"], self.env.data, NOW, str(self.env.tmp / "elsewhere"))

    def test_rejects_bad_arguments(self):
        for argv in (["enable"], ["enable", "--budget", "0"], ["set-budget", "-3"]):
            with self.subTest(argv=argv), self.assertRaises((SystemExit, cli.argparse.ArgumentError)):
                self.env.cli(*argv)

    def test_invalid_session_id_rejected(self):
        with self.assertRaises(state_mod.StateError):
            self.env.cli("enable", "--budget", "5", session="../evil")


class StateTest(unittest.TestCase):
    def test_audit_drops_unlisted_and_non_scalar_fields(self):
        env = Env(self)
        audit.record(env.data, 1.0, event="x", prompt=SECRET, reason={"nested": SECRET})
        text = (env.data / "audit.jsonl").read_text()
        self.assertNotIn(SECRET, text)


class ManifestTest(unittest.TestCase):
    def test_manifest_marketplace_hooks_and_skills_are_consistent(self):
        manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text())
        marketplace = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
        entry = next(p for p in marketplace["plugins"] if p["name"] == "cost-guard")
        self.assertEqual(ROOT / entry["source"], PLUGIN)
        self.assertEqual(manifest["name"], "cost-guard")
        self.assertEqual(marketplace["plugins"][0]["name"], "agent-guard")
        hooks = json.loads((PLUGIN / "hooks" / "hooks.json").read_text())["hooks"]
        self.assertEqual(set(hooks), {"SessionStart", "UserPromptSubmit", "PostToolBatch", "PreToolUse", "Stop", "SubagentStop"})
        for groups in hooks.values():
            for spec in (h for g in groups for h in g["hooks"]):
                self.assertEqual(spec["onFailure"], "block")
                self.assertTrue((PLUGIN / spec["args"][0].replace("${CLAUDE_PLUGIN_ROOT}/", "")).is_file())
        for name in ("enable", "status", "set-budget", "reset", "disable"):
            text = (PLUGIN / "skills" / name / "SKILL.md").read_text()
            self.assertIn("disable-model-invocation: true", text)
            self.assertIn(f"cli.py\" --data-dir \"${{CLAUDE_PLUGIN_DATA}}\" --session \"${{CLAUDE_SESSION_ID}}\" {name}", text)


if __name__ == "__main__":
    unittest.main()
