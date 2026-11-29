"""Long-term invariants — the promises that survive breaking releases.

v0.4.0 removed the byte-level behavior freeze (the golden lock): ctxtrim now
moves fast and may change outputs between versions. These invariants are the
ones we keep forever:

1. Determinism: same input + same arguments -> byte-identical output.
2. JSON stays parseable through safe/balanced profiles, and through
   budget cuts whenever structure-aware shrinking can meet the budget.
3. No crash on hostile inputs (deep nesting, binary-ish text, empty).
4. Nothing is silently dropped: every elision carries a [ctxtrim ...] marker.
"""
from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.audit import redact  # noqa: E402
from ctxtrim.strategies import (compress, compress_to_token_budget,
                                estimate_tokens)  # noqa: E402

CORPUS = {
    "log": "\n".join("2026-01-01 00:00:00 INFO job %d ok" % i for i in range(50)),
    "json": json.dumps({"items": list(range(200)), "note": None,
                        "body": "word " * 500}),
    "ndjson": "\n".join(json.dumps({"i": i, "span": "ab" * 32}) for i in range(30)),
    "diff": "\n".join(["--- a/f", "+++ b/f", "@@ -1 +1 @@"]
                      + [" ctx %d" % i for i in range(60)] + ["-x", "+y"]),
    "tests": "\n".join("tests/t%d.py::x PASSED" % i for i in range(60)),
    "ansi": "\n".join(["\x1b[32mok\x1b[0m build step"] * 40),
    "mixed": "head\n" + "\n\n\n" + "tail\t \n" + "{\"a\": 1}",
}


class TestDeterminism(unittest.TestCase):
    def test_same_input_same_output_all_profiles(self):
        for name, text in CORPUS.items():
            for profile in ("safe", "balanced", "tight", "auto"):
                a = compress(text, budget=800, profile=profile)
                b = compress(text, budget=800, profile=profile)
                self.assertEqual(a.text, b.text, name)
                self.assertEqual(a.trail(), b.trail(), name)

    def test_token_budget_path_deterministic(self):
        a = compress_to_token_budget(CORPUS["log"], 100)
        b = compress_to_token_budget(CORPUS["log"], 100)
        self.assertEqual(a.text, b.text)


class TestJsonValidity(unittest.TestCase):
    def test_safe_and_balanced_keep_json_parseable(self):
        for profile in ("safe", "balanced", "auto"):
            out = json.loads(compress(CORPUS["json"], profile=profile).text)
            self.assertIn("items", out)

    def test_structured_budget_keeps_json_parseable(self):
        for budget in (2000, 800, 300):
            r = compress(CORPUS["json"], budget=budget, profile="tight")
            if "[ctxtrim elided" not in r.text:  # byte cut not needed
                json.loads(r.text)

    def test_token_budget_prefers_parseable(self):
        r = compress_to_token_budget(CORPUS["json"], 400)
        if "[ctxtrim elided" not in r.text:
            json.loads(r.text)


class TestNoCrash(unittest.TestCase):
    def test_hostile_inputs(self):
        cases = [
            "",
            "\x00\x01\x02 binary-ish \xff\xfe",
            "{" * 3000 + "1" + "}" * 3000,
            "x" * 500000,
            "\n" * 10000,
            "\ufeff" + CORPUS["log"],
        ]
        for text in cases:
            for profile in ("auto", "tight"):
                compress(text, budget=200, profile=profile)  # must not raise

    def test_redact_never_rehandles_markers(self):
        once, n1 = redact("api_key=abcd1234abcd1234abcd")
        twice, n2 = redact(once)
        self.assertEqual(n1, 1)
        self.assertEqual(n2, 0)  # markers are not credentials
        self.assertEqual(once, twice)


class TestNothingSilent(unittest.TestCase):
    def test_every_reduction_has_a_marker_or_is_reported(self):
        for name, text in CORPUS.items():
            r = compress(text, profile="balanced")
            if r.text != text:
                self.assertTrue(r.steps, name)  # trail explains the change
            for step in r.steps:
                self.assertTrue(step.note, (name, step.strategy))

    def test_elided_content_carries_marker(self):
        filler = "\n".join(("0123456789" * 8) + "L%02d" % i for i in range(12))
        r = compress(filler, budget=500, profile="tight")
        self.assertIn("[ctxtrim elided", r.text)


class TestTokenEstimator(unittest.TestCase):
    def test_ascii_four_chars_per_token(self):
        self.assertEqual(estimate_tokens("a" * 400), 100)
        self.assertEqual(estimate_tokens(""), 0)

    def test_cjk_one_token_per_char(self):
        self.assertEqual(estimate_tokens("中" * 100), 100)
        self.assertEqual(estimate_tokens("안녕하세요" * 20), 100)

    def test_mixed_text(self):
        est = estimate_tokens("hello " * 20 + "世界" * 10)  # 120 ascii + 20 cjk
        self.assertEqual(est, 20 + (120 + 3) // 4)

    def test_token_budget_actually_bounds_output(self):
        big = "\n".join("word word word word line %d" % i for i in range(400))
        r = compress_to_token_budget(big, 120)
        self.assertLessEqual(r.est_tokens_out, 120)
        # determinism
        r2 = compress_to_token_budget(big, 120)
        self.assertEqual(r.text, r2.text)


if __name__ == "__main__":
    unittest.main()
