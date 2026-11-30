"""Batch 5 segment two — env config layer (#7), CLI flags (#11/#12) and MCP
resources (#10).

Windows note: the why/shrink comparisons run in process (a subprocess with
text=True would translate the LF fixtures to CRLF, as segment one learned).
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import string
import subprocess
import sys
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from ctxtrim.cli import _make_progress, main as cli_main  # noqa: E402
from ctxtrim.config import load_config  # noqa: E402
from ctxtrim.strategies import compress  # noqa: E402

ENV_BASE = {k: v for k, v in os.environ.items()
            if k not in ("CTXTRIM_PROFILE", "CTXTRIM_BUDGET_TOKENS",
                         "CTXTRIM_JOURNAL")}
ENV_BASE["PYTHONPATH"] = SRC

TELEMETRY = "\n".join(
    "2026-01-01 00:00:%02d INFO worker-%d request ok path=/api/v1/items/%d "
    "dur=%dms" % (i % 60, i % 16, i, i % 997) for i in range(12))
EMPTY_DOC = '{"a": 1, "b": null, "c": "", "d": []}'


def run_cli(argv, stdin_text=None, env_extra=None, cwd=None):
    env = dict(ENV_BASE)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "ctxtrim"] + argv,
        input=stdin_text, capture_output=True, text=True, env=env,
        encoding="utf-8", errors="replace", timeout=60, cwd=cwd)


def run_main(argv, stdin_text=None, env_extra=None):
    code, out, err = 0, "", ""
    real_stdin, real_env = sys.stdin, dict(os.environ)
    try:
        if stdin_text is not None:
            sys.stdin = io.TextIOWrapper(io.BytesIO(stdin_text.encode("utf-8")),
                                         encoding="utf-8")
        os.environ.clear()
        os.environ.update(ENV_BASE)
        if env_extra:
            os.environ.update(env_extra)
        buf, ebuf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(ebuf):
            code = cli_main(argv)
        out, err = buf.getvalue(), ebuf.getvalue()
    finally:
        sys.stdin = real_stdin
        os.environ.clear()
        os.environ.update(real_env)
    return code, out, err


# ------------------------------------------------------------------- 7: env


class TestEnvProfile(unittest.TestCase):
    def test_load_config_env_layer(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with os.environ_ if False else contextlib.nullcontext():
                pass
        # pure function of os.environ: exercise through the helper
        with _patched_env({"CTXTRIM_PROFILE": "safe",
                           "CTXTRIM_BUDGET_TOKENS": "500"}):
            cfg = load_config(start_dir=tempfile.gettempdir(),
                              home=tempfile.gettempdir())
        self.assertEqual(cfg["profile"], "safe")
        self.assertEqual(cfg["budget_tokens"], 500)

    def test_empty_and_invalid_env_ignored_with_warning(self):
        buf = io.StringIO()
        with _patched_env({"CTXTRIM_PROFILE": "   ",
                           "CTXTRIM_BUDGET_TOKENS": "nope"}), \
                contextlib.redirect_stderr(buf):
            cfg = load_config(start_dir=tempfile.gettempdir(),
                              home=tempfile.gettempdir())
        self.assertIsNone(cfg["profile"])
        self.assertIsNone(cfg["budget_tokens"])
        self.assertIn("CTXTRIM_BUDGET_TOKENS", buf.getvalue())
        self.assertNotIn("CTXTRIM_PROFILE", buf.getvalue())  # empty = unset

    def test_file_wins_over_env(self):
        with tempfile.TemporaryDirectory() as home, \
                _patched_env({"CTXTRIM_PROFILE": "safe"}):
            with open(os.path.join(home, ".ctxtrim.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"profile": "tight"}, fh)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                cfg = load_config(start_dir=home, home=home)
        self.assertEqual(cfg["profile"], "tight")

    def test_cli_beats_env(self):
        p = run_cli(["shrink", "--stdin", "--json", "--profile", "balanced"],
                    TELEMETRY,
                    env_extra={"CTXTRIM_PROFILE": "safe",
                               "CTXTRIM_BUDGET_TOKENS": "99999"})
        self.assertEqual(p.returncode, 0, p.stderr)
        steps = [s["strategy"] for s in json.loads(p.stdout)["steps"]]
        self.assertIn("shape_dedupe", steps)      # the CLI flag beat env=safe

    def test_env_profile_honored_by_shrink(self):
        p = run_cli(["shrink", "--stdin", "--json"], TELEMETRY,
                    env_extra={"CTXTRIM_PROFILE": "safe"})
        self.assertEqual(p.returncode, 0, p.stderr)
        report = json.loads(p.stdout)
        self.assertEqual(report["profile"], "safe")
        self.assertNotIn("shape_dedupe", [s["strategy"] for s in report["steps"]])

    def test_invalid_env_warns_and_defaults(self):
        p = run_cli(["shrink", "--stdin", "--json"], TELEMETRY,
                    env_extra={"CTXTRIM_PROFILE": "nope"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("CTXTRIM_PROFILE", p.stderr)
        # back to the CLI default (auto resolves by sniffing)
        self.assertEqual(json.loads(p.stdout)["profile"], "auto")

    def test_env_budget_tokens_bounds_output(self):
        big = json.dumps({"items": list(range(20000))})
        p = run_cli(["shrink", "--stdin", "--json"],
                    big, env_extra={"CTXTRIM_BUDGET_TOKENS": "120"})
        self.assertEqual(p.returncode, 0, p.stderr)
        report = json.loads(p.stdout)
        self.assertLess(report["est_tokens_out"], 300)
        self.assertIn("ctxtrim_elided", report["text"])

    def test_env_budget_tokens_invalid_warns(self):
        p = run_cli(["shrink", "--stdin", "--json", "--quiet"],
                    EMPTY_DOC, env_extra={"CTXTRIM_BUDGET_TOKENS": "abc"})
        self.assertEqual(p.returncode, 0)
        self.assertIn("CTXTRIM_BUDGET_TOKENS", p.stderr)

    def test_budget_tokens_conflict_with_budget_exits_3(self):
        p = run_cli(["shrink", "--stdin", "--budget", "50"], EMPTY_DOC,
                    env_extra={"CTXTRIM_BUDGET_TOKENS": "50"})
        self.assertEqual(p.returncode, 3)
        self.assertIn("mutually exclusive", p.stderr)


# ------------------------------------------- why/shrink parity under env (#7)


def _fired(report):
    """(strategy, before, after, note) of every fired step/entry. shrink
    steps exist only when fired; why entries carry a triggered flag."""
    items = report["steps"] if "steps" in report else report["strategies"]
    return [(s["strategy"], s["before"], s["after"], s["note"])
            for s in items if s.get("triggered", True)]


BIG_JSON = json.dumps({"items": list(range(20000))})
LONG_JSON = json.dumps({"log": "x" * 100000})
WORDS = [a + b for a in string.ascii_lowercase for b in string.ascii_lowercase]


class TestWhyEnvParity(unittest.TestCase):
    """The Batch 4 promise — why's numbers match shrink step for step —
    must also hold when the env/config layer configures the pipeline."""

    def test_env_profile_why_matches_shrink(self):
        env = {"CTXTRIM_PROFILE": "tight"}
        shrink = json.loads(run_main(
            ["shrink", "--stdin", "--json"], TELEMETRY, env_extra=env)[1])
        why = json.loads(run_main(
            ["why", "--stdin", "--json"], TELEMETRY, env_extra=env)[1])
        self.assertEqual(why["profile"], "tight")   # env reached the replay
        self.assertTrue(_fired(shrink))
        self.assertEqual(_fired(shrink), _fired(why))

    def test_env_budget_tokens_why_matches_shrink(self):
        # 160 distinct letter-pair words: shapes never repeat, so no fold
        # shrinks it — the plain pass (~225 tokens) cannot fit 120 and
        # shrink escalates to a tight pass; why must replay exactly that
        env = {"CTXTRIM_BUDGET_TOKENS": "120"}
        doc = "\n".join(
            "INFO " + " ".join(WORDS[i * 4:i * 4 + 4]) for i in range(40))
        shrink = json.loads(run_main(
            ["shrink", "--stdin", "--json"], doc, env_extra=env)[1])
        why = json.loads(run_main(
            ["why", "--stdin", "--json"], doc, env_extra=env)[1])
        self.assertEqual(why["budget_tokens"], 120)
        self.assertEqual(why["profile"], "tight")   # the escalation's pass
        self.assertTrue(_fired(shrink))
        self.assertEqual(_fired(shrink), _fired(why))

    def test_env_budget_tokens_plain_pass_fits(self):
        # a document the plain pass already fits (the blob digest is tiny):
        # no escalation, but the explanation still tells shrink's story
        env = {"CTXTRIM_BUDGET_TOKENS": "120"}
        shrink = json.loads(run_main(
            ["shrink", "--stdin", "--json"], LONG_JSON, env_extra=env)[1])
        why = json.loads(run_main(
            ["why", "--stdin", "--json"], LONG_JSON, env_extra=env)[1])
        self.assertEqual(why["profile"], "safe")
        self.assertEqual(_fired(shrink), _fired(why))

    def test_config_budget_why_matches_shrink(self):
        doc = '{"a": null, "list": [%s]}' % ", ".join(map(str, range(200)))
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".ctxtrim.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"budget": 250}, fh)
            shrink = json.loads(run_cli(
                ["shrink", "--stdin", "--json"], doc, cwd=d).stdout)
            why = json.loads(run_cli(
                ["why", "--stdin", "--json"], doc, cwd=d).stdout)
        self.assertTrue(_fired(shrink))
        self.assertEqual(_fired(shrink), _fired(why))

    def test_cli_profile_beats_env_for_why(self):
        why = json.loads(run_main(
            ["why", "--stdin", "--json", "--profile", "balanced"], TELEMETRY,
            env_extra={"CTXTRIM_PROFILE": "safe"})[1])
        self.assertEqual(why["profile"], "balanced")
        self.assertIn(("shape_dedupe", ), [f[:1] for f in _fired(why)])

    def test_why_budget_tokens_flag_matches_shrink_flag(self):
        shrink = json.loads(run_main(
            ["shrink", "--stdin", "--json", "--budget-tokens", "120"],
            BIG_JSON)[1])
        why = json.loads(run_main(
            ["why", "--stdin", "--json", "--budget-tokens", "120"],
            BIG_JSON)[1])
        self.assertEqual(_fired(shrink), _fired(why))

    def test_budget_and_budget_tokens_conflict_exits_3(self):
        code, _, err = run_main(
            ["why", "--stdin", "--budget", "50", "--budget-tokens", "50"],
            TELEMETRY)
        self.assertEqual(code, 3)
        self.assertIn("mutually exclusive", err)

    def test_env_reaches_why_without_json_too(self):
        # the text mode reports the replayed profile, not the flag
        _, out, _ = run_main(["why", "--stdin"], TELEMETRY,
                             env_extra={"CTXTRIM_PROFILE": "tight"})
        self.assertIn("pipeline replay of profile tight", out)


class _patched_env:
    """Temporarily set environment variables (restores everything)."""

    def __init__(self, values):
        self.values = values
        self.old = None

    def __enter__(self):
        self.old = dict(os.environ)
        os.environ.update(self.values)
        return self

    def __exit__(self, *exc):
        os.environ.clear()
        os.environ.update(self.old)
        return False


# ----------------------------------------------------------------- 12: flag


class TestKeepEmptyCLI(unittest.TestCase):
    def test_shrink_flag_keeps_empty_fields(self):
        # nothing else to trim: keeping the empty fields leaves the text as is
        p = run_cli(["shrink", "--stdin", "--json", "--keep-empty"], EMPTY_DOC)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["text"], EMPTY_DOC)

    def test_default_still_drops(self):
        p = run_cli(["shrink", "--stdin", "--json"], EMPTY_DOC)
        self.assertEqual(json.loads(p.stdout)["text"], '{"a":1}')

    def test_flag_keeps_fields_while_still_trimming(self):
        doc = '{"a": null, "list": [%s]}' % ", ".join(map(str, range(40)))
        p = run_cli(["shrink", "--stdin", "--json", "--keep-empty"], doc)
        self.assertEqual(p.returncode, 0, p.stderr)
        text = json.loads(p.stdout)["text"]
        self.assertIn('"a":null', text)
        self.assertIn("ctxtrim_elided", text)

    def test_why_replays_the_flag(self):
        doc = '{"a": null, "list": [%s]}' % ", ".join(map(str, range(40)))
        code, out, _ = run_main(["why", "--stdin", "--json", "--keep-empty"],
                                doc)
        self.assertEqual(code, 0)
        entry = [e for e in json.loads(out)["strategies"]
                 if e["strategy"] == "json_compact"][0]
        self.assertTrue(entry["triggered"])
        self.assertIn("kept", entry["note"])

    def test_stream_rejects_the_flag(self):
        p = run_cli(["shrink", "--stdin", "--stream", "--keep-empty"], "a\nb\n")
        self.assertEqual(p.returncode, 3)
        self.assertIn("--keep-empty", p.stderr)

    def test_token_budget_path_honors_the_flag(self):
        big = '{"a": null, "b": null, "list": [%s]}' % ", ".join(
            map(str, range(400)))
        kept = compress(big, budget=90, profile="tight", keep_empty=True)
        self.assertIn('"a":null', kept.text)


# ------------------------------------------------------------- 11: progress


class _FakeTTY(io.StringIO):
    def isatty(self):
        return True


class _Args:
    def __init__(self, progress=True, quiet=False, json=False):
        self.progress = progress
        self.quiet = quiet
        self.json = json


class TestProgress(unittest.TestCase):
    def test_piped_stderr_gets_nothing(self):
        p = run_cli(["shrink", "--stdin", "--progress"], TELEMETRY)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("[1/", p.stderr)      # no per-strategy progress

    def test_quiet_and_json_disable_even_on_a_tty(self):
        real = sys.stderr
        for args in (_Args(quiet=True), _Args(json=True), _Args(progress=False)):
            sys.stderr = _FakeTTY()
            try:
                pair = _make_progress(args)
            finally:
                sys.stderr = real
            self.assertIsNone(pair, args)

    def test_non_tty_stderr_disables_progress(self):
        real = sys.stderr
        sys.stderr = io.StringIO()             # StringIO.isatty() is False
        try:
            pair = _make_progress(_Args())
        finally:
            sys.stderr = real
        self.assertIsNone(pair)

    def test_tty_gets_one_deterministic_line(self):
        fake = _FakeTTY()
        real = sys.stderr
        sys.stderr = fake
        try:
            pair = _make_progress(_Args())
            self.assertIsNotNone(pair)
            report, finish = pair
            report("ansi_strip", 0, 16)
            report("json_compact", 1, 16)
            finish()
        finally:
            sys.stderr = real
        self.assertEqual(fake.getvalue(),
                         "\rctxtrim: [1/16] ansi_strip"
                         "\rctxtrim: [2/16] json_compact\n")

    def test_result_identical_with_and_without_progress(self):
        a = compress(TELEMETRY, profile="balanced")
        seen = []
        b = compress(TELEMETRY, profile="balanced",
                     progress=lambda n, i, t: seen.append(n))
        self.assertEqual(a.text, b.text)
        self.assertEqual(a.trail(), b.trail())
        self.assertEqual(len(seen), 16)


# ------------------------------------------------------------- 10: resources


class TestMCPResources(unittest.TestCase):
    def _session(self, messages, env_extra=None):
        env = dict(ENV_BASE)
        if env_extra:
            env.update(env_extra)
        payload = "\n".join(json.dumps(m) for m in messages) + "\n"
        p = subprocess.run(
            [sys.executable, "-m", "ctxtrim.mcp_server"],
            input=payload, capture_output=True, text=True, env=env,
            encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return [json.loads(x) for x in p.stdout.strip().splitlines()
                if x.strip()]

    def test_list_offers_rules_without_journal(self):
        resp = self._session([{"jsonrpc": "2.0", "id": 1,
                               "method": "resources/list"}])[0]
        uris = [r["uri"] for r in resp["result"]["resources"]]
        self.assertEqual(uris, ["ctxtrim://rules"])

    def test_list_includes_journal_when_configured(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "j.jsonl")
            from ctxtrim.journal import Journal
            Journal(path).append(kind="shrink", input_sha256="a" * 64,
                                 output_sha256="b" * 64)
            resp = self._session(
                [{"jsonrpc": "2.0", "id": 1, "method": "resources/list"}],
                env_extra={"CTXTRIM_JOURNAL": path})[0]
            uris = [r["uri"] for r in resp["result"]["resources"]]
            self.assertEqual(uris, ["ctxtrim://rules", "ctxtrim://journal"])

    def test_read_rules_matches_rules_command(self):
        from ctxtrim.audit import load_rules, rules_table
        expected = rules_table(load_rules().rules)
        resp = self._session([{"jsonrpc": "2.0", "id": 1,
                               "method": "resources/read",
                               "params": {"uri": "ctxtrim://rules"}}])[0]
        content = resp["result"]["contents"][0]
        self.assertEqual(content["uri"], "ctxtrim://rules")
        report = json.loads(content["text"])
        self.assertEqual(report["rules"], expected)

    def test_read_journal_returns_summary_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "j.jsonl")
            from ctxtrim.journal import Journal
            Journal(path).append(kind="shrink", input_sha256="a" * 64,
                                 output_sha256="b" * 64)
            resp = self._session(
                [{"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                  "params": {"uri": "ctxtrim://journal"}}],
                env_extra={"CTXTRIM_JOURNAL": path})[0]
            summary = json.loads(resp["result"]["contents"][0]["text"])
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["records"], 1)
        self.assertEqual(summary["head"]["seq"], 1)
        self.assertNotIn("kind", summary)          # the record itself is absent

    def test_unknown_uri_and_missing_file_are_protocol_errors(self):
        resp = self._session([{"jsonrpc": "2.0", "id": 1,
                               "method": "resources/read",
                               "params": {"uri": "ctxtrim://nope"}}])[0]
        self.assertEqual(resp["error"]["code"], -32602)
        missing = os.path.join(tempfile.gettempdir(), "no-such-journal-%d" % os.getpid())
        resp = self._session([{"jsonrpc": "2.0", "id": 1,
                               "method": "resources/read",
                               "params": {"uri": "ctxtrim://journal"}}],
                             env_extra={"CTXTRIM_JOURNAL": missing})[0]
        self.assertEqual(resp["error"]["code"], -32602)
        self.assertIn("not readable", resp["error"]["message"])

    def test_journal_path_read_once_at_startup(self):
        from ctxtrim import mcp_server
        state = dict(mcp_server._journal_state)
        env = dict(os.environ)
        try:
            mcp_server._journal_state.update({"loaded": False, "path": None})
            os.environ["CTXTRIM_JOURNAL"] = "/tmp/one.jsonl"
            self.assertEqual(mcp_server._configured_journal(), "/tmp/one.jsonl")
            os.environ["CTXTRIM_JOURNAL"] = "/tmp/two.jsonl"
            self.assertEqual(mcp_server._configured_journal(), "/tmp/one.jsonl")
        finally:
            mcp_server._journal_state.clear()
            mcp_server._journal_state.update(state)
            os.environ.clear()
            os.environ.update(env)

    def test_shrink_tool_honors_keep_empty(self):
        call = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "ctxtrim_shrink",
                           "arguments": {"text": EMPTY_DOC,
                                         "profile": "safe"}}}
        plain = self._session([call])[0]
        self.assertEqual(json.loads(
            plain["result"]["content"][0]["text"])["text"], '{"a":1}')
        # nothing else to trim: keeping the empty fields leaves the text as is
        kept = self._session([{**call, "id": 8, "params": {**call["params"],
                                                           "arguments": {
                                                               "text": EMPTY_DOC,
                                                               "profile": "safe",
                                                               "keep_empty": True}}}])[0]
        self.assertEqual(json.loads(
            kept["result"]["content"][0]["text"])["text"], EMPTY_DOC)

    def test_initialize_advertises_resources(self):
        from ctxtrim import mcp_server
        resp = mcp_server._dispatch({"jsonrpc": "2.0", "id": 1,
                                     "method": "initialize",
                                     "params": {"capabilities": {}}})
        self.assertIn("resources", resp["result"]["capabilities"])


if __name__ == "__main__":
    unittest.main()
