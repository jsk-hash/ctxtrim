"""#48 (Batch 5): fuzz corpus — smoke subset + crash-sample replay.

The full mutation loop belongs to `python tools/fuzz.py`, run on demand.
What runs inside `unittest discover` is exactly this file:

  * a fixed 48-case smoke subset (seed-derived, in-process, ~1s),
  * the seed corpus itself (tests/fuzz/seeds) as pinned hostile-input cases,
  * every saved crash sample in tests/fuzz/crashes replayed as a regression.

A smoke failure also saves its sample into tests/fuzz/crashes/ — the crash
loop is closed automatically.  Mutations are fully deterministic: the same
seed produces byte-identical mutants (tools/fuzz.py derives per-case RNG
seeds with SHA-256, never `hash()`).
"""
from __future__ import annotations

import glob
import importlib.util
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "ctxtrim_b5_fuzz", os.path.join(_HERE, "..", "tools", "fuzz.py"))
fuzz_mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fuzz_mod)

sys.path.insert(0, os.path.join(_HERE, "..", "src"))
from ctxtrim.audit import audit, redact  # noqa: E402
from ctxtrim.strategies import compress, compress_to_token_budget  # noqa: E402

CRASH_DIR = os.path.normpath(os.path.join(_HERE, "fuzz", "crashes"))
SEED_DIR = os.path.normpath(os.path.join(_HERE, "fuzz", "seeds"))
SMOKE_CASES = 48          # the whole default-suite fuzz budget


def _entry_points(text: str) -> None:
    """Every shipped entry point on one input; raises on the first bug."""
    for profile in ("safe", "balanced", "tight"):
        once = compress(text, profile=profile)
        if not isinstance(once.text, str):
            raise AssertionError("compress returned non-string under %s"
                                 % profile)
        compress(once.text, profile=profile)
    compress_to_token_budget(text, 200)
    audit(text)
    redact(text)


class TestSeedCorpus(unittest.TestCase):
    """tests/fuzz/seeds — the fixed samples are regression inputs on their own."""

    def test_corpus_exists_and_loads(self):
        corpus = fuzz_mod.load_corpus(SEED_DIR)
        self.assertGreaterEqual(len(corpus), 8, "seed corpus went missing")
        for name, text in corpus:
            self.assertIsInstance(text, str, name)

    def test_every_seed_survives_every_entry_point(self):
        for name, text in fuzz_mod.load_corpus(SEED_DIR):
            _entry_points(text)

    def test_mutants_are_deterministic(self):
        corpus = fuzz_mod.load_corpus(SEED_DIR)
        run_a = list(fuzz_mod.build_mutants(corpus, fuzz_mod.DEFAULT_SEED, 20))
        run_b = list(fuzz_mod.build_mutants(corpus, fuzz_mod.DEFAULT_SEED, 20))
        self.assertEqual(run_a, run_b)
        # a different seed must actually change the mutants
        run_c = list(fuzz_mod.build_mutants(corpus, fuzz_mod.DEFAULT_SEED + 1, 20))
        self.assertNotEqual([m for _i, _d, m in run_a],
                            [m for _i, _d, m in run_c])


class TestFuzzSmoke(unittest.TestCase):
    """The fixed smoke subset — small, deterministic, part of every run."""

    def test_smoke_subset_has_no_crash(self):
        # crashes (if any) are auto-saved into tests/fuzz/crashes/ and this
        # assertion fails — the sample then replays below as a regression
        summary = fuzz_mod.fuzz(cases=SMOKE_CASES, out_dir=CRASH_DIR)
        self.assertEqual(summary["crashes"], [],
                         "fuzz found %d crash(es); samples saved under "
                         "tests/fuzz/crashes" % len(summary["crashes"]))


class TestCrashReplay(unittest.TestCase):
    """Every saved crash sample must pass now — fix, then remove the pair."""

    def test_saved_crash_samples_are_regressions(self):
        samples = sorted(glob.glob(os.path.join(CRASH_DIR, "crash_*.txt")))
        for path in samples:
            with open(path, "r", encoding="utf-8", newline="") as fh:
                text = fh.read()
            _entry_points(text)


class TestDeepNestingRegression(unittest.TestCase):
    """Fuzz seed 20261130 case 33 used to raise RecursionError from
    _sniff_jsonish -> json.loads on a deeply nested array LINE inside an
    ordinary document (invariant 3: no crash on hostile inputs).  The
    strategy-level guards already existed for _json_compact/_json_budget;
    the sniff path missed them until this regression landed."""

    def test_deep_array_line_in_document_does_not_crash(self):
        deep = "[" * 4000 + "1" + "]" * 4000
        doc = "2026-03-01 INFO start\n{}\nplain tail\n".format(deep)
        for profile in ("auto", "safe", "balanced", "tight"):
            once = compress(doc, profile=profile)
            self.assertIsInstance(once.text, str, profile)
        compress_to_token_budget(doc, 1200)
        audit(doc)
        redact(doc)

    def test_deep_nesting_alone_is_left_alone(self):
        for depth in (1000, 4000):
            doc = "[" * depth + "1" + "]" * depth
            once = compress(doc, profile="auto")
            self.assertIsInstance(once.text, str)
            self.assertEqual(compress(once.text, profile="auto").text,
                             once.text)


if __name__ == "__main__":
    unittest.main()
