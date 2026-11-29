"""Loose performance-budget tests — guard against performance cliffs, not jitter.

Each test builds a deterministic corpus, runs one hot path once, and asserts
it finishes within a generous wall-clock budget (30 s). These are ceilings for
regressions ("cliffs"), not benchmarks; day-to-day noise is expected and fine.

Set CTXTRIM_SKIP_PERF=1 to skip the whole module (slow machines, CI fanout).
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.audit import audit, redact  # noqa: E402
from ctxtrim.strategies import compress  # noqa: E402

SKIP_PERF = os.environ.get("CTXTRIM_SKIP_PERF") == "1"
BUDGET_SECONDS = 30.0


def _perf_log(lines: int, width: int) -> str:
    """Deterministic log corpus: lines * width bytes-ish, no RNG."""
    out = []
    for i in range(lines):
        out.append("2026-01-01 00:00:%02d INFO worker-%d request ok "
                   "path=/api/v1/items/%d dur=%dms" % (i % 60, i % 16, i, i % 997))
    text = "\n".join(out)
    # Pad to the target size with deterministic filler lines.
    if len(text) < width:
        filler = "\n".join("FILLER line %d %s" % (i, "x" * 80)
                           for i in range((width - len(text)) // 95 + 1))
        text = text + "\n" + filler
    return text[:width] if len(text) > width else text


@unittest.skipIf(SKIP_PERF, "CTXTRIM_SKIP_PERF=1")
class TestPerfBudget(unittest.TestCase):
    def _run(self, label, fn):
        start = time.perf_counter()
        fn()
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, BUDGET_SECONDS,
            "%s exceeded loose perf budget: %.1fs > %.0fs"
            % (label, elapsed, BUDGET_SECONDS))

    def test_compress_auto_5mb_log(self):
        text = _perf_log(60000, 5 * 1024 * 1024)
        self.assertGreaterEqual(len(text), 4 * 1024 * 1024)
        self._run(
            "compress(auto) on 5 MB log",
            lambda: compress(text, profile="auto"))

    def test_audit_1mb_log(self):
        text = _perf_log(12000, 1024 * 1024)
        self._run("audit() on 1 MB log", lambda: audit(text))

    def test_redact_1mb_log(self):
        text = _perf_log(12000, 1024 * 1024)
        self._run("redact() on 1 MB log", lambda: redact(text))


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class TestSkipSwitch(unittest.TestCase):
    def test_env_flag_skips_perf_tests(self):
        """CTXTRIM_SKIP_PERF=1 must actually skip the perf module (subprocess)."""
        env = dict(os.environ, CTXTRIM_SKIP_PERF="1")
        proc = subprocess.run(
            [sys.executable, "-m", "unittest",
             "tests.test_perf_budget.TestPerfBudget", "-v"],
            capture_output=True, text=True, env=env, cwd=REPO_ROOT)
        self.assertIn("skipped", proc.stderr.lower(),
                      "perf tests did not skip under CTXTRIM_SKIP_PERF=1:\n%s"
                      % proc.stderr)
        self.assertNotIn("test_compress_auto_5mb_log ... ok", proc.stderr)


if __name__ == "__main__":
    unittest.main()
