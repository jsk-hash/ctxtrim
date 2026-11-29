"""Benchmark: ctxtrim on built-in workloads, with an optional CI gate.

Run:  python tools/benchmark.py            # human-readable table
      python tools/benchmark.py --check    # exit 1 if compression floors missed

All data is synthetic or bundled; deterministic; no network. The workloads
and floors live in ctxtrim.bench so the `ctxtrim bench` CLI reports the same
numbers.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.bench import format_report, main, run_benchmark  # noqa: E402,F401


def naive_keep_note() -> str:
    return ("* naive keep% is what a dumb head-truncation keeps: it always drops\n"
            "  the tail (errors usually live there). ctxtrim keeps head AND tail,\n"
            "  dedupes repeats, and preserves valid JSON structure.")


if __name__ == "__main__":
    sys.exit(main())
