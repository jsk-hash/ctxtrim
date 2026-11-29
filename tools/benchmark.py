"""Benchmark: ctxtrim vs naive head-truncation on sample workloads.

Run:  python tools/benchmark.py
All data is synthetic or bundled; deterministic; no network.
"""
from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.strategies import compress  # noqa: E402


def naive_head(text: str, budget: int) -> str:
    return text[:budget]


def make_workloads() -> dict:
    base = os.path.join(os.path.dirname(__file__), "..", "examples")
    with open(os.path.join(base, "build_log.txt"), encoding="utf-8") as f:
        build_log = f.read()
    with open(os.path.join(base, "tool_output.json"), encoding="utf-8") as f:
        db_json = f.read()

    # synthetic: verbose test-runner output with repeated stacks
    lines = []
    for i in range(300):
        lines.append("PASS tests/test_case_%03d.py::test_feature_%03d (12ms)" % (i, i))
        lines.append("  deps resolved from site-packages (unchanged)")
        lines.append("  deps resolved from site-packages (unchanged)")
        lines.append("  deps resolved from site-packages (unchanged)")
    test_output = "\n".join(lines)

    # synthetic: diff with long unchanged context
    parts = ["--- a/src/server.py", "+++ b/src/server.py", "@@ -10,7 +10,7 @@"]
    for i in range(400):
        parts.append(" context_line_%03d = compute(%d)" % (i, i))
    parts.append("-old_value = 1")
    parts.append("+new_value = 2")
    diff = "\n".join(parts)

    return {
        "build_log.txt (%d chars)" % len(build_log): build_log,
        "tool_output.json (%d chars)" % len(db_json): db_json,
        "test_runner_output (%d chars)" % len(test_output): test_output,
        "diff_400ctx (%d chars)" % len(diff): diff,
    }


def main() -> None:
    budget = 2000
    print("ctxtrim benchmark  (profile=balanced, budget=%d)" % budget)
    print()
    header = "{:<38}{:>9}{:>10}{:>10}{:>10}{:>9}".format(
        "workload", "orig", "ctxtrim", "saved%", "naive", "keep%*")
    print(header)
    print("-" * len(header))
    for name, text in make_workloads().items():
        t0 = time.perf_counter()
        r = compress(text, budget=budget, profile="balanced")
        dt = (time.perf_counter() - t0) * 1000
        naive = naive_head(text, budget)
        # retention proxy: how much of the (deduped) signal survives
        naive_keep = 100.0 * min(len(naive), len(text)) / max(len(text), 1)
        print("{:<38}{:>9}{:>10}{:>9.1f}%{:>10}{:>8.1f}%".format(
            name[:38], len(text), len(r.text), r.ratio * 100, budget, naive_keep))
        print("{:<38}  ctxtrim kept {:.1f}% of content in {} ms, {} strategy step(s)".format(
            "", (1 - r.ratio) * 100, "%.1f" % dt, len(r.steps)))
    print()
    print("* naive keep%% is what a dumb head-truncation keeps: it always drops")
    print("  the tail (errors usually live there). ctxtrim keeps head AND tail,")
    print("  dedupes repeats, and preserves valid JSON structure.")


if __name__ == "__main__":
    main()
