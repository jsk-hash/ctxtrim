"""Batch 5 round one — security engineering: the H-group defects.

Upgrade-program pool points:
  61  journal tail truncation -> verify --expect-head SEQ/HASH, head in reports
  62  byte-exact stdout       -> LF in LF out, CRLF in CRLF out, no extra blank line
  63  CRLF saving ratio       -> original_chars / final_chars / tokens / trail on one basis
  64  split --names arity     -> more names than --need exits 3 and names the extras

Also here: the crash samples found while reviewing those paths (a journal
line that is JSON but not an object, a torn UTF-8 tail, a torn last line
before an append) and the MCP stdio fix that belongs to 62 (UTF-8 both ways
whatever the console code page is).

Byte-level tests run the CLI as a real process and capture raw bytes: a
text-mode subprocess pipe would translate the newlines under test.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from ctxtrim.cli import main as cli_main  # noqa: E402
from ctxtrim.journal import GENESIS, Journal, verify, verify_text  # noqa: E402
from ctxtrim.strategies import compress, explain_strategies  # noqa: E402

ENV = dict(os.environ, PYTHONPATH=SRC)
# a stock non-UTF-8 console: stdio runs in GBK even where the locale is UTF-8
GBK_ENV = {k: v for k, v in ENV.items() if k != "PYTHONUTF8"}
GBK_ENV["PYTHONIOENCODING"] = "gbk"


def run_cli_raw(argv, stdin_bytes=None, env=None, cwd=None):
    """CLI as a real process; stdout/stderr come back as bytes."""
    return subprocess.run(
        [sys.executable, "-m", "ctxtrim"] + argv, input=stdin_bytes,
        capture_output=True, env=ENV if env is None else env, timeout=60,
        cwd=cwd)


def run_main(argv, stdin_bytes=None):
    """In-process CLI run with byte-exact stdin; returns (code, stdout, stderr)."""
    code, out, err = 0, "", ""
    real_stdin = sys.stdin
    try:
        if stdin_bytes is not None:
            sys.stdin = io.TextIOWrapper(io.BytesIO(stdin_bytes), encoding="utf-8")
        buf, ebuf = io.StringIO(), io.StringIO()
        with redirect_stdout(buf), redirect_stderr(ebuf):
            code = cli_main(argv)
        out, err = buf.getvalue(), ebuf.getvalue()
    finally:
        sys.stdin = real_stdin
    return code, out, err


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


class _TempDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def file(self, name, data):
        path = os.path.join(self.dir, name)
        _write(path, data)
        return path


# ----------------------------------------------------------------- 62: stdout

LF_TEXT = b"2026-01-01 INFO worker 1 done\n2026-01-01 INFO worker 2 done\n"
CRLF_TEXT = b"2026-01-01 INFO worker 1 done\r\n2026-01-01 INFO worker 2 done\r\n"
REPEAT_LF = b"step ok\n" * 8 + b"last line\n"
REPEAT_CRLF = b"step ok\r\n" * 8 + b"last line\r\n"


def _only_pairs(data):
    """True when every LF in *data* is the second byte of a CRLF pair."""
    return data.replace(b"\r\n", b"").count(b"\n") == 0


class TestStdoutByteExact(_TempDir):
    """62: stdout carries exactly the bytes of the result — nothing
    translated (Windows text mode used to write \\r\\n for every \\n, so
    CRLF input became \\r\\r\\n), nothing appended (print() used to add a
    blank line after every output)."""

    def _shrink(self, data, *extra, env=None):
        r = run_cli_raw(["shrink", self.file("in.log", data), "--quiet"] + list(extra),
                        env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_untouched_lf_in_lf_out(self):
        self.assertEqual(self._shrink(LF_TEXT), LF_TEXT)

    def test_untouched_crlf_in_crlf_out(self):
        out = self._shrink(CRLF_TEXT)
        self.assertEqual(out, CRLF_TEXT)
        self.assertNotIn(b"\r\r\n", out)      # the Windows text-mode artifact
        self.assertNotIn(b"\n\n", out)        # no extra blank line
        self.assertTrue(_only_pairs(out))

    def test_nothing_appended_or_added(self):
        # with or without a trailing newline, empty, blank runs, non-ASCII:
        # the bytes on the pipe are the bytes of the file
        for data in (b"one line\n", b"no trailing newline", b"",
                     b"blank\n\nrun\n\n", "错误：连接超时\n".encode("utf-8")):
            with self.subTest(data=data):
                self.assertEqual(self._shrink(data), data)

    def test_repeats_lf_in_lf_out(self):
        out = self._shrink(REPEAT_LF)
        self.assertIn(b"[ctxtrim repeat x8 (lines 1-8)]\n", out)
        self.assertNotIn(b"\r", out)
        self.assertNotIn(b"\n\n", out)
        self.assertTrue(out.endswith(b"last line\n"))

    def test_repeats_crlf_in_crlf_out(self):
        out = self._shrink(REPEAT_CRLF)
        self.assertIn(b"[ctxtrim repeat x8 (lines 1-8)]\r\n", out)
        self.assertNotIn(b"\r\r\n", out)
        self.assertNotIn(b"\n\n", out)
        self.assertTrue(_only_pairs(out))
        self.assertTrue(out.endswith(b"last line\r\n"))

    def test_redact_is_byte_exact(self):
        for nl in (b"\n", b"\r\n"):
            data = b'api_key = "ABCDEFGHIJKLMNOP"' + nl + b"plain" + nl
            r = run_cli_raw(["redact", "-", "--quiet"], data)
            self.assertEqual(r.returncode, 0, r.stderr)
            marker = re.search(rb"\[ctxtrim redacted sha256=[0-9a-f]{12}\]", r.stdout)
            self.assertIsNotNone(marker)
            self.assertEqual(
                r.stdout, b"api_key = " + marker.group(0) + nl + b"plain" + nl)

    def test_wrap_digest_verifiable_on_the_pipe(self):
        path = self.file("in.log", CRLF_TEXT)
        journal = os.path.join(self.dir, "j.jsonl")
        r = run_cli_raw(["shrink", path, "--quiet", "--wrap", "--journal", journal])
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        nl = b"\r\n"                       # the frame follows the body's endings
        begin_line = out[:out.index(nl) + len(nl)]
        m = re.search(rb" sha256:([0-9a-f]{16}) lines:(\d+)\]", begin_line)
        self.assertIsNotNone(m, begin_line)
        end_line = "[ctxtrim untrusted end {}]".format(path).encode("utf-8") + nl
        self.assertTrue(out.endswith(end_line), out)
        body = out[len(begin_line):len(out) - len(end_line)]
        self.assertEqual(body, CRLF_TEXT)  # the body is the untouched file
        self.assertEqual(m.group(1).decode("ascii"),
                         hashlib.sha256(body).hexdigest()[:16])
        self.assertEqual(m.group(2), b"2")
        with open(journal, encoding="utf-8") as fh:
            rec = json.loads(fh.readline())
        # what the journal hashed is exactly what went down the pipe
        self.assertEqual(rec["output_sha256"], hashlib.sha256(out).hexdigest())

    def test_out_file_and_in_place_equal_stdout_bytes(self):
        for data in (LF_TEXT, CRLF_TEXT, REPEAT_CRLF):
            with self.subTest(data=data[:14]):
                expected = self._shrink(data, "-o", os.path.join(self.dir, "out.log"))
                self.assertEqual(_read(os.path.join(self.dir, "out.log")), expected)
                in_place = self.file("ip.log", data)
                r = run_cli_raw(["shrink", in_place, "--quiet", "--in-place"])
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(_read(in_place), expected)

    def test_json_report_ends_with_exactly_one_lf(self):
        path = self.file("in.log", CRLF_TEXT)
        for extra in ([], ["--compact"]):
            with self.subTest(extra=extra):
                r = run_cli_raw(["shrink", path, "--quiet", "--json"] + extra)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(r.stdout.endswith(b"\n"))
                self.assertFalse(r.stdout.endswith(b"\n\n"))
                self.assertNotIn(b"\r", r.stdout)
                json.loads(r.stdout)
        self.assertEqual(r.stdout.count(b"\n"), 1)   # --compact: one line

    def test_preview_keeps_crlf(self):
        # the preview shows the shrunk text (3 lines here), endings included
        shrunk = compress(REPEAT_CRLF.decode("utf-8"), profile="auto").text
        self.assertEqual(shrunk.count("\n"), 3)
        out = self._shrink(REPEAT_CRLF, "--preview", "1")
        self.assertTrue(out.startswith(b"step ok\r\n"), out)
        self.assertIn(b"[ctxtrim preview: all 3 lines shown", out)
        self.assertNotIn(b"\r\r\n", out)
        self.assertTrue(_only_pairs(out))
        digest = hashlib.sha256(shrunk.encode("utf-8")).hexdigest().encode("ascii")
        self.assertTrue(out.endswith(b"output sha256: " + digest + b"\r\n"), out)

    def test_preview_long_form_keeps_crlf(self):
        data = b"".join(b"line %d\r\n" % i for i in range(20))
        out = self._shrink(data, "--preview", "2")
        self.assertIn(b"[ctxtrim preview: 4 of 20 lines (first 2 + last 2)", out)
        self.assertTrue(out.startswith(b"line 0\r\nline 1\r\n"), out)
        self.assertTrue(_only_pairs(out))
        self.assertIn(b"line 18\r\nline 19\r\n", out)

    def test_non_ascii_bytes_survive_a_legacy_codepage(self):
        data = "错误：连接超时 ✓\n".encode("utf-8")
        self.assertEqual(self._shrink(data, env=GBK_ENV), data)

    def test_completions_are_not_padded(self):
        from ctxtrim.completions import generate
        for shell in ("bash", "zsh", "fish"):
            with self.subTest(shell=shell):
                r = run_cli_raw(["completions", shell])
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout, generate(shell, prog="ctxtrim").encode("utf-8"))

    def test_write_stdout_survives_a_broken_pipe_in_process(self):
        from ctxtrim import cli

        class Gone(io.StringIO):
            def write(self, s):
                raise BrokenPipeError(32, "Broken pipe")

        real = sys.stdout
        cli._stdout_gone = False
        try:
            sys.stdout = Gone()
            self.assertFalse(cli._write_stdout("x"))
            self.assertFalse(cli._write_stdout("y"))   # quiet from then on
        finally:
            sys.stdout = real
            cli._stdout_gone = False


class TestStreamLineEndings(_TempDir):
    """62 (stream mode): the first line decides the ending — CRLF in, CRLF out."""

    def _stream(self, data, via_stdin):
        if via_stdin:
            r = run_cli_raw(["shrink", "--stream", "-", "--quiet"], data)
        else:
            r = run_cli_raw(["shrink", self.file("in.log", data),
                             "--stream", "--quiet"])
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_lf_in_lf_out(self):
        for via_stdin in (False, True):
            out = self._stream(b"a\nb\na\na\na\nz\n", via_stdin)
            self.assertIn(b"[ctxtrim repeat x3 (streamed)]\n", out)
            self.assertNotIn(b"\r", out)
            self.assertTrue(out.endswith(b"z\n"))

    def test_crlf_in_crlf_out(self):
        for via_stdin in (False, True):
            with self.subTest(via_stdin=via_stdin):
                out = self._stream(b"a\r\nb\r\na\r\na\r\na\r\nz\r\n", via_stdin)
                self.assertIn(b"[ctxtrim repeat x3 (streamed)]\r\n", out)
                self.assertNotIn(b"\r\r\n", out)
                self.assertTrue(_only_pairs(out))
                self.assertTrue(out.endswith(b"z\r\n"))


class TestMcpStdioUtf8(unittest.TestCase):
    """62 (the stdio protocol): MCP speaks UTF-8 both ways, LF-terminated,
    whatever the console code page is. A text-mode stdio on a cp936 Windows
    used to decode the client's UTF-8 as GBK (the text came back as
    mojibake) and `python -m ctxtrim.mcp_server` answered in GBK."""

    TEXT = "错误：连接超时\n" * 10

    def _shrink_via(self, entry):
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "ctxtrim_shrink",
                       "arguments": {"text": self.TEXT, "profile": "balanced"}}},
            ensure_ascii=False) + "\n"
        p = subprocess.run([sys.executable] + entry, input=payload.encode("utf-8"),
                           capture_output=True, env=GBK_ENV, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        return p.stdout

    def test_both_entry_points_answer_in_utf8(self):
        for entry in (["-m", "ctxtrim", "serve"], ["-m", "ctxtrim.mcp_server"]):
            with self.subTest(entry=entry):
                out = self._shrink_via(entry)
                self.assertTrue(out.endswith(b"\n"))
                self.assertNotIn(b"\r", out)               # LF-terminated frame
                msg = json.loads(out.decode("utf-8"))      # strict UTF-8
                report = json.loads(msg["result"]["content"][0]["text"])
                self.assertTrue(report["text"].startswith("错误：连接超时\n"))

    def test_explicit_streams_are_used_as_given(self):
        from ctxtrim.mcp_server import serve
        payload = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n"
        out = io.StringIO()
        self.assertEqual(serve(stdin=io.StringIO(payload), stdout=out), 0)
        self.assertEqual(out.getvalue().count("\n"), 1)
        self.assertEqual(json.loads(out.getvalue())["id"], 2)


class TestBrokenPipe(_TempDir):
    """62: when the reader goes away (`ctxtrim shrink big | head`), the
    command used to die with exit 3 and skip its -o write / journal record.
    It now finishes the rest of its work quietly."""

    def test_out_file_still_written_and_exit_zero(self):
        src = os.path.join(self.dir, "big.log")
        with open(src, "wb") as fh:
            for i in range(40000):
                fh.write(b"2026-01-01 00:00:00 INFO worker %d finished step %d "
                         b"with plenty of unique text\n" % (i, i * 7919))
        plain = run_cli_raw(["shrink", src, "--quiet"])
        self.assertEqual(plain.returncode, 0, plain.stderr)
        out_path = os.path.join(self.dir, "out.log")
        proc = subprocess.Popen(
            [sys.executable, "-m", "ctxtrim", "shrink", src, "--quiet", "-o", out_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
        try:
            proc.stdout.readline()      # `| head -1`
            proc.stdout.close()         # ... and the reader is gone
            err = proc.stderr.read()
            rc = proc.wait(timeout=60)
        finally:
            for stream in (proc.stdout, proc.stderr):
                try:
                    stream.close()
                except OSError:
                    pass
        self.assertEqual(rc, 0, err)
        self.assertNotIn(b"Broken pipe", err)
        self.assertNotIn(b"Traceback", err)
        self.assertEqual(_read(out_path), plain.stdout)


# ------------------------------------------------------------ 63: CRLF basis

class TestCrlfAccounting(unittest.TestCase):
    """63: original_chars used to count the LF-normalized text while
    final_chars counted the CRLF-restored one, so an untouched CRLF file
    reported a negative saving. Every size now counts the returned bytes."""

    LF = "".join("2026-01-01 INFO line %d\n" % i for i in range(12)) + "tail   \n"
    CRLF = LF.replace("\n", "\r\n")
    LINE = "2026-01-01 INFO worker finished step\r\n"
    REPEAT_CRLF = LINE * 6 + "tail\r\n"

    def test_untouched_crlf_ratio_is_exactly_zero(self):
        raw = "one\r\ntwo\r\nthree\r\n"
        for profile in ("safe", "balanced", "tight", "auto"):
            with self.subTest(profile=profile):
                r = compress(raw, profile=profile)
                self.assertEqual(r.text, raw)
                self.assertEqual((r.original_chars, r.final_chars), (len(raw), len(raw)))
                self.assertEqual(r.ratio, 0.0)
                self.assertEqual(r.est_tokens_in, r.est_tokens_out)
                self.assertEqual(r.steps, [])

    def test_all_sizes_count_the_returned_bytes(self):
        for text in (self.CRLF, self.REPEAT_CRLF):
            with self.subTest(text=text[:20]):
                r = compress(text, profile="balanced")
                self.assertEqual(r.original_chars, len(text))    # the caller's bytes
                self.assertEqual(r.final_chars, len(r.text))
                self.assertTrue(r.steps)
                self.assertEqual(r.trail()[0]["before"], r.original_chars)
                self.assertEqual(r.trail()[-1]["after"], r.final_chars)
                sizes = [r.original_chars] + [s.after for s in r.steps]
                self.assertEqual(sizes, sorted(sizes, reverse=True))   # never grows
                self.assertTrue(0.0 < r.ratio < 1.0)
                self.assertLess(r.est_tokens_out, r.est_tokens_in)

    def test_lf_numbers_are_plain_character_counts(self):
        r = compress(self.LF, profile="balanced")
        self.assertEqual(r.original_chars, len(self.LF))
        self.assertEqual(r.trail()[0]["before"], len(self.LF))
        self.assertEqual(r.trail()[-1]["after"], len(r.text))
        self.assertNotIn("\r", r.text)

    def test_why_matches_shrink_for_crlf(self):
        r = compress(self.CRLF, profile="balanced")
        entries = explain_strategies(self.CRLF, profile="balanced", mode="pipeline")
        got = [(e["strategy"], e["before"], e["after"])
               for e in entries if e["triggered"]]
        self.assertEqual(got, [(s.strategy, s.before, s.after) for s in r.steps])

    def test_why_all_judges_crlf_in_lf_space(self):
        # a CR that is only half of a line ending is not "trailing whitespace"
        entries = explain_strategies("a\r\nb\r\nc\r\nd\r\n", profile="all",
                                     mode="independent")
        self.assertFalse(any(e["triggered"] for e in entries), entries)

    def test_mixed_endings_untouched_text_comes_back_as_is(self):
        raw = "one\r\ntwo\nthree\r\n"
        r = compress(raw, profile="balanced")
        self.assertEqual(r.text, raw)
        self.assertEqual(r.ratio, 0.0)

    def test_cli_json_report_is_on_one_basis(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "crlf.log")
            _write(path, self.REPEAT_CRLF.encode("utf-8"))
            r = run_cli_raw(["shrink", path, "--quiet", "--json"])
            self.assertEqual(r.returncode, 0, r.stderr)
            report = json.loads(r.stdout)
            self.assertEqual(report["original_chars"], len(self.REPEAT_CRLF))
            self.assertEqual(report["final_chars"], len(report["text"]))
            self.assertEqual(report["ratio"], round(1 - len(report["text"]) /
                                                    len(self.REPEAT_CRLF), 4))

    def test_dir_report_counts_file_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            _write(os.path.join(d, "a.log"), self.REPEAT_CRLF.encode("utf-8"))
            raw_untouched = "x\r\ny\r\n"
            _write(os.path.join(d, "b.log"), raw_untouched.encode("utf-8"))
            r = run_cli_raw(["shrink", d, "--quiet", "--json"], cwd=d)
            self.assertEqual(r.returncode, 0, r.stderr)
            report = json.loads(r.stdout)
            rows = {row["path"]: row for row in report["files"]}
            self.assertEqual(rows["b.log"]["original_chars"], len(raw_untouched))
            self.assertEqual(rows["b.log"]["ratio"], 0.0)
            self.assertEqual(rows["a.log"]["original_chars"], len(self.REPEAT_CRLF))
            self.assertEqual(report["original_chars"],
                             len(self.REPEAT_CRLF) + len(raw_untouched))
            self.assertEqual(report["final_chars"],
                             rows["a.log"]["final_chars"] + len(raw_untouched))


# --------------------------------------------------------------- 61: journal

class TestJournalHead(_TempDir):
    """61: the chain cannot see records deleted from its tail — a shorter
    chain is a valid chain. verify reports the head (seq + hash of the last
    record) so it can be pinned elsewhere and checked with --expect-head."""

    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.dir, "j.jsonl")

    def _fill(self, n=5):
        journal = Journal(self.path)
        return [journal.append(kind="shrink", input_sha256="a" * 64,
                               output_sha256="b" * 64) for _ in range(n)]

    @staticmethod
    def _pin(rec):
        return "{}/{}".format(rec["seq"], rec["hash"])

    def _truncate_tail(self, keep):
        lines = _read(self.path).splitlines(keepends=True)
        _write(self.path, b"".join(lines[:keep]))

    def test_head_is_the_last_record(self):
        recs = self._fill(3)
        res = verify(self.path)
        self.assertTrue(res["ok"])
        self.assertEqual(res["head"], {"seq": 3, "hash": recs[-1]["hash"]})
        self.assertEqual(recs[-1]["prev_hash"], recs[-2]["hash"])

    def test_empty_journal_head_is_the_genesis(self):
        _write(self.path, b"")
        self.assertEqual(verify(self.path),
                         {"ok": True, "records": 0, "broken_at": None, "reason": "",
                          "head": {"seq": 0, "hash": GENESIS}})

    def test_tail_deletion_is_invisible_without_a_pin(self):
        self._fill(5)
        self._truncate_tail(3)
        p = run_cli_raw(["verify", self.path])
        self.assertEqual(p.returncode, 0)       # the documented limit
        self.assertIn(b"journal OK: 3 record(s) | head 3/", p.stdout)

    def test_tail_deletion_is_caught_by_the_pinned_head(self):
        recs = self._fill(5)
        self._truncate_tail(3)
        p = run_cli_raw(["verify", self.path, "--expect-head", self._pin(recs[-1])])
        self.assertEqual(p.returncode, 2)
        self.assertNotIn(b"Traceback", p.stderr)
        out = p.stdout.decode("utf-8")
        self.assertIn("journal TAMPERED: 3 record(s)", out)
        self.assertIn("head mismatch (链头不符)", out)
        self.assertIn("expected 5/{}".format(recs[-1]["hash"]), out)
        self.assertIn("got 3/{}".format(recs[2]["hash"]), out)   # what was found

    def test_matching_head_exits_zero(self):
        recs = self._fill(5)
        heads = (self._pin(recs[-1]),                          # as printed
                 "5/{}".format(recs[-1]["hash"].upper()))      # pasted in caps
        for head in heads:
            with self.subTest(head=head[:6]):
                p = run_cli_raw(["verify", self.path, "--expect-head", head])
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn(b"matches --expect-head", p.stdout)

    def test_json_report_carries_the_head(self):
        recs = self._fill(5)
        self._truncate_tail(3)
        plain = json.loads(run_cli_raw(["verify", self.path, "--json"]).stdout)
        # without the flag nothing changes but the added head field
        self.assertEqual(plain, {"ok": True, "records": 3, "broken_at": None,
                                 "reason": "", "head": {"seq": 3,
                                                        "hash": recs[2]["hash"]}})
        pinned = json.loads(run_cli_raw(
            ["verify", self.path, "--json", "--expect-head", self._pin(recs[-1])]
        ).stdout)
        self.assertEqual(pinned["chain_ok"], True)
        self.assertEqual(pinned["ok"], False)              # the verdict flips
        self.assertEqual(pinned["head"], {"seq": 3, "hash": recs[2]["hash"]})
        self.assertEqual(pinned["expected_head"],
                         {"seq": 5, "hash": recs[-1]["hash"]})
        self.assertIn("head mismatch", pinned["reason"])
        self.assertEqual(run_cli_raw(["verify", self.path, "--json",
                                      "--expect-head", self._pin(recs[-1])]).returncode, 2)

    def test_malformed_pin_is_a_usage_error(self):
        self._fill(2)
        bad_pins = ("", "5", "abc", "5/abc", "x/" + "a" * 64, "5/" + "g" * 64,
                    "1/" + "a" * 63, "5/" + "a" * 64 + "x", "5, " + "a" * 64)
        for bad in bad_pins:
            with self.subTest(bad=bad):
                p = run_cli_raw(["verify", self.path, "--expect-head", bad])
                self.assertEqual(p.returncode, 3)
                self.assertIn(b"--expect-head must be SEQ/HASH", p.stderr)
                self.assertEqual(p.stdout, b"")
                self.assertNotIn(b"Traceback", p.stderr)
        # a value that starts with "-" is argparse's business (its own usage
        # error, exit 2) unless it is passed with "=" — then it is ours
        negative = "-1/" + "a" * 64
        # space form: which layer rejects a leading-dash value is argparse
        # version-dependent (<=3.13 argparse errors with exit 2; >=3.14 may
        # pass it through, then our own validation answers 3). Either way it
        # must be rejected loudly: non-empty stderr, empty stdout, no traceback.
        p = run_cli_raw(["verify", self.path, "--expect-head", negative])
        self.assertIn(p.returncode, (2, 3))
        self.assertNotEqual(p.stderr, b"")
        self.assertEqual(p.stdout, b"")
        self.assertNotIn(b"Traceback", p.stderr)
        # "=" form pins the value in every argparse version: ours (exit 3)
        p = run_cli_raw(["verify", self.path, "--expect-head=" + negative])
        self.assertEqual(p.returncode, 3)
        self.assertIn(b"--expect-head must be SEQ/HASH", p.stderr)
        self.assertEqual(p.stdout, b"")

    def test_pin_on_an_empty_journal(self):
        _write(self.path, b"")
        p = run_cli_raw(["verify", self.path, "--expect-head", "0/" + GENESIS])
        self.assertEqual(p.returncode, 0, p.stderr)
        self._fill(1)
        p = run_cli_raw(["verify", self.path, "--expect-head", "0/" + GENESIS])
        self.assertEqual(p.returncode, 2)        # a record appeared: not the pinned head

    def test_pin_on_a_broken_chain_reports_both(self):
        recs = self._fill(3)
        lines = _read(self.path).splitlines(keepends=True)
        first = json.loads(lines[0])
        first["kind"] = "TAMPERED"
        ending = lines[0][len(lines[0].rstrip(b"\r\n")):]
        _write(self.path, json.dumps(first, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8") + ending
               + b"".join(lines[1:]))
        argv = ["verify", self.path, "--expect-head", self._pin(recs[-1])]
        p = run_cli_raw(argv)
        self.assertEqual(p.returncode, 2)
        out = p.stdout.decode("utf-8")
        self.assertIn("broken at seq 1 (hash mismatch (record edited))", out)
        self.assertIn("head mismatch (链头不符)", out)
        self.assertIn("got none (chain broken)", out)
        report = json.loads(run_cli_raw(argv + ["--json"]).stdout)
        self.assertEqual((report["ok"], report["chain_ok"]), (False, False))
        self.assertIsNone(report["head"])
        self.assertEqual(report["expected_head"],
                         {"seq": 3, "hash": recs[-1]["hash"]})

    def test_shrink_prints_the_head_it_appended(self):
        src = self.file("in.log", b"data\n")
        r = run_cli_raw(["shrink", src, "--journal", self.path])
        self.assertEqual(r.returncode, 0, r.stderr)
        m = re.search(rb"journal: appended -> .* \(head 1/([0-9a-f]{64})\)", r.stderr)
        self.assertIsNotNone(m, r.stderr)
        report = json.loads(run_cli_raw(["verify", self.path, "--json"]).stdout)
        self.assertEqual(report["head"], {"seq": 1, "hash": m.group(1).decode("ascii")})
        pinned = "1/" + m.group(1).decode("ascii")
        self.assertEqual(run_cli_raw(["verify", self.path, "--expect-head", pinned]).returncode, 0)

    def test_mcp_and_verify_text_see_the_head(self):
        recs = self._fill(2)
        with open(self.path, encoding="utf-8") as fh:
            content = fh.read()
        self.assertEqual(verify_text(content)["head"],
                         {"seq": 2, "hash": recs[-1]["hash"]})
        self.assertIsNone(verify_text("5\n")["head"])


class TestJournalCrashSamples(_TempDir):
    """Found while reviewing 61: a malformed journal gets a verdict, never
    a traceback, and a torn last line cannot wreck the next append."""

    path_name = "j.jsonl"

    @property
    def path(self):
        return os.path.join(self.dir, self.path_name)

    def test_json_scalar_line_is_a_broken_chain(self):
        # `.pop("hash")` on an int / list / str used to raise straight out of verify
        for line in (b"5\n", b'"text"\n', b"[1,2]\n", b"null\n", b"true\n"):
            with self.subTest(line=line):
                _write(self.path, line)
                p = run_cli_raw(["verify", self.path])
                self.assertEqual(p.returncode, 2)
                self.assertNotIn(b"Traceback", p.stderr)
                self.assertIn(b"not a JSON object", p.stdout)
                r = run_cli_raw(["verify", self.path, "--json", "--stats"])
                self.assertEqual(r.returncode, 2)
                self.assertEqual(json.loads(r.stdout)["reason"],
                                 "record is not a JSON object")
                # ... and nothing gets appended onto it
                a = run_cli_raw(["shrink", "--stdin", "--journal", self.path],
                                b"data\n")
                self.assertEqual(a.returncode, 3)
                self.assertIn(b"refusing to append", a.stderr)
                self.assertNotIn(b"Traceback", a.stderr)
                self.assertEqual(_read(self.path), line)

    def test_torn_utf8_tail_is_a_broken_chain(self):
        # a non-ASCII path, cut in the middle of a multi-byte character
        Journal(self.path).append(kind="shrink", extra={"path": "错误日志.log"})
        raw = _read(self.path)
        _write(self.path, raw[:raw.index("错误".encode("utf-8")) + 1])
        for argv in (["verify", self.path], ["verify", self.path, "--json", "--stats"]):
            with self.subTest(argv=argv):
                p = run_cli_raw(argv)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn(b"Traceback", p.stderr)
                self.assertIn(b"not valid UTF-8", p.stdout)

    def test_torn_last_line_is_closed_before_appending(self):
        rec = Journal(self.path).append(kind="shrink")
        _write(self.path, _read(self.path).rstrip(b"\r\n"))   # crash before the newline
        code, out, err = run_main(["shrink", "--stdin", "--journal", self.path,
                                   "--quiet"], b"data\n")
        self.assertEqual(code, 0, err)
        self.assertIn("did not end with a newline", err)
        res = verify(self.path)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["records"], 2)
        with open(self.path, encoding="utf-8") as fh:
            first = json.loads(fh.readline())
        self.assertEqual(first["hash"], rec["hash"])
        self.assertEqual(res["head"]["seq"], 2)

    def test_intact_journal_gets_no_torn_warning(self):
        Journal(self.path).append(kind="shrink")
        code, out, err = run_main(["shrink", "--stdin", "--journal", self.path,
                                   "--quiet"], b"data\n")
        self.assertEqual(code, 0, err)
        self.assertNotIn("did not end with a newline", err)
        self.assertTrue(verify(self.path)["ok"])


# ------------------------------------------------------------ 64: split arity

class TestSplitNamesArity(_TempDir):
    """64: names and --need files pair up by position; more names than files
    used to drop the extra names without a word."""

    def setUp(self):
        super().setUp()
        self.a = self.file("a.txt", b"x" * 300)
        self.b = self.file("b.txt", b"y" * 500)

    def _split(self, names, *extra):
        return run_cli_raw(["split", "--names", names, "--need", self.a,
                            "--need", self.b, "--total", "1000"] + list(extra))

    def test_extra_names_exit_3_and_are_named(self):
        for extra_flag in ([], ["--json"]):
            with self.subTest(extra_flag=extra_flag):
                p = self._split("log,doc,extra, more", *extra_flag)
                self.assertEqual(p.returncode, 3)
                self.assertEqual(p.stdout, b"")          # no partial allocation
                self.assertIn(b"4 name(s) but only 2 --need file(s)", p.stderr)
                self.assertIn(b"extra name(s): extra, more", p.stderr)
                self.assertNotIn(b"Traceback", p.stderr)

    def test_matching_counts_are_unchanged(self):
        p = self._split("log,doc")
        self.assertEqual(p.returncode, 0, p.stderr)
        rows = dict(line.split(b"\t") for line in p.stdout.splitlines())
        self.assertEqual(sorted(rows), [b"doc", b"log"])
        self.assertLessEqual(sum(int(v) for v in rows.values()), 1000)
        report = json.loads(self._split("log,doc", "--json").stdout)
        self.assertEqual(report, {k.decode(): int(v) for k, v in rows.items()})

    def test_fewer_names_keeps_the_old_behaviour(self):
        p = self._split("log")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual([line.split(b"\t")[0] for line in p.stdout.splitlines()],
                         [b"log"])


if __name__ == "__main__":
    unittest.main()
