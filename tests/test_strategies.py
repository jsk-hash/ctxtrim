"""Unit tests for ctxtrim.strategies — determinism, correctness, honesty."""
from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.strategies import compress  # noqa: E402


class TestCompressBasics(unittest.TestCase):
    def test_deterministic(self):
        text = "line\n" * 50 + json.dumps({"a": 1, "b": None}) + "\nend"
        r1 = compress(text, profile="balanced")
        r2 = compress(text, profile="balanced")
        self.assertEqual(r1.text, r2.text)
        self.assertEqual(r1.trail(), r2.trail())

    def test_noop_text_untouched(self):
        text = "hello world\nsecond line"
        r = compress(text, profile="balanced")
        self.assertEqual(r.text, text)
        self.assertEqual(r.steps, [])
        self.assertEqual(r.ratio, 0.0)

    def test_invalid_profile_and_budget(self):
        with self.assertRaises(ValueError):
            compress("x", profile="nope")
        with self.assertRaises(ValueError):
            compress("x", budget=0)
        with self.assertRaises(ValueError):
            compress("x", budget=-5)

    def test_original_size_reported_honestly(self):
        r = compress("x" * 100, profile="safe")
        self.assertEqual(r.original_chars, 100)


class TestBlobPlaceholder(unittest.TestCase):
    def test_long_base64_replaced_with_digest(self):
        blob = "A" * 1500  # base64-ish run above the 1200-char threshold
        text = "img:" + blob + "\n"
        r = compress(text, profile="safe")
        self.assertIn("[ctxtrim blob", r.text)
        self.assertNotIn(blob, r.text)
        self.assertIn("sha256=", r.text)
        self.assertTrue(any(s.strategy == "blob_placeholder" for s in r.steps))

    def test_normal_text_no_blob(self):
        r = compress("short normal text\n" * 20, profile="safe")
        self.assertNotIn("[ctxtrim blob", r.text)

    def test_long_url_line_not_flagged(self):
        # realistic tool output: long URL with dots must NOT be treated as blob
        url = "https://api.example.com/v2/" + "a" * 300
        r = compress("see " + url, profile="safe")
        self.assertIn(url, r.text)


class TestJsonCompact(unittest.TestCase):
    def test_drops_empty_fields_and_compacts(self):
        doc = {
            "tool": "db.query",
            "note": None,
            "error": "",
            "meta": {},
            "rows": [{"a": 1, "pad": None}, {"a": 2, "pad": None}],
        }
        raw = json.dumps(doc, indent=2)
        r = compress(raw, profile="safe")
        out = json.loads(r.text)
        self.assertNotIn("note", out)
        self.assertNotIn("error", out)
        self.assertNotIn("meta", out)
        self.assertNotIn("pad", out["rows"][0])
        self.assertLess(len(r.text), len(raw))

    def test_long_array_trimmed_with_marker(self):
        doc = {"items": list(range(200))}
        raw = json.dumps(doc)
        r = compress(raw, profile="safe")
        out = json.loads(r.text)
        self.assertEqual(len(out["items"]), 21)  # 10 head + 1 marker + 10 tail
        self.assertEqual(out["items"][10], {"ctxtrim_elided": 180})

    def test_long_string_value_trimmed(self):
        doc = {"body": "word " * 1000}   # spaces keep it out of blob detection
        raw = json.dumps(doc)
        r = compress(raw, profile="safe")
        out = json.loads(r.text)
        # head content kept readable, trim marker appended at the end
        self.assertTrue(out["body"].startswith("word word"))
        self.assertIn("[ctxtrim string", out["body"])
        self.assertTrue(out["body"].rstrip().endswith("]"))
        self.assertLess(len(out["body"]), len(doc["body"]))

    def test_broken_json_untouched(self):
        raw = "{not json, at all"
        r = compress(raw, profile="safe")
        self.assertEqual(r.text, raw)

    def test_unicode_preserved(self):
        doc = {"名称": "中文内容", "flag": None}
        r = compress(json.dumps(doc, ensure_ascii=False), profile="safe")
        out = json.loads(r.text)
        self.assertEqual(out["名称"], "中文内容")


class TestLogDedupe(unittest.TestCase):
    def test_consecutive_runs_collapsed(self):
        text = "\n".join(["start"] + ["bundling"] * 20 + ["done"])
        r = compress(text, profile="safe")
        self.assertIn("[ctxtrim repeat x20", r.text)
        self.assertNotIn("\nbundling\nbundling\nbundling\nbundling\n", r.text)

    def test_two_repeats_kept(self):
        text = "a\nb\nb\nc"
        r = compress(text, profile="safe")
        self.assertEqual(r.text, "a\nb\nb\nc")  # runs < 3 untouched


class TestWhitespace(unittest.TestCase):
    def test_blank_runs_and_trailing(self):
        text = "a   \n\n\n\n\n\nb\t\n"
        r = compress(text, profile="safe")
        self.assertTrue(any(s.strategy == "ws_normalize" for s in r.steps))
        self.assertNotIn("\n\n\n\n", r.text)

    def test_common_indent_dedented(self):
        text = "\n".join("    line%d" % i for i in range(6))
        r = compress(text, profile="safe")
        self.assertTrue(r.text.startswith("line0"))


class TestDiffCollapse(unittest.TestCase):
    def _diff(self, context_lines: int) -> str:
        ctx = "\n".join(" ctx line %d" % i for i in range(context_lines))
        return "--- a/f.py\n+++ b/f.py\n@@ -1 +1 @@\n" + ctx + "\n-changed\n+new\n"

    def test_long_context_collapsed(self):
        r = compress(self._diff(40), profile="balanced")
        self.assertIn("[ctxtrim diff", r.text)
        self.assertTrue(any(s.strategy == "diff_collapse" for s in r.steps))

    def test_not_triggered_on_plain_text(self):
        text = "\n".join(" plain line %d" % i for i in range(40))
        r = compress(text, profile="balanced")
        self.assertNotIn("[ctxtrim diff", r.text)


class TestBudget(unittest.TestCase):
    # ~1.1k chars; unique lines (so log-dedupe stays idle), no blob match
    FILLER = "\n".join(("0123456789" * 8) + "L%02d" % i for i in range(12))

    def test_budget_truncates_with_marker(self):
        r = compress(self.FILLER, budget=1000, profile="tight")
        self.assertLessEqual(len(r.text), 1100)
        self.assertIn("[ctxtrim elided", r.text)
        self.assertTrue(r.text.startswith("0123"))
        self.assertTrue(r.text.endswith("L11"))

    def test_head_tail_keeps_both_ends(self):
        text = "HEAD\n" + self.FILLER + "\nTAIL"
        r = compress(text, budget=500, profile="tight")
        self.assertTrue(r.text.startswith("HEAD"))
        self.assertTrue(r.text.endswith("TAIL"))

    def test_safe_profile_ignores_budget(self):
        r = compress(self.FILLER, budget=1000, profile="safe")
        self.assertEqual(len(r.text), len(self.FILLER))  # safe never loses content


class TestExamples(unittest.TestCase):
    def test_example_files_shrink(self):
        base = os.path.join(os.path.dirname(__file__), "..", "examples")
        with open(os.path.join(base, "build_log.txt"), "r", encoding="utf-8") as f:
            log = f.read()
        with open(os.path.join(base, "tool_output.json"), "r", encoding="utf-8") as f:
            doc = f.read()
        r1 = compress(log, profile="balanced")
        r2 = compress(doc, profile="balanced")
        self.assertGreater(r1.ratio, 0.15)
        self.assertGreater(r2.ratio, 0.15)
        # JSON example must still parse after compression
        json.loads(r2.text)


if __name__ == "__main__":
    unittest.main()
