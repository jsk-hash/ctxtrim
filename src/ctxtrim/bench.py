"""ctxtrim.bench — built-in benchmark workloads, compression-effectiveness
floors and the `ctxtrim bench` report.

Floors are the CI gate: `run_check()` fails when a bundled workload's
compression ratio drops below its floor (a deterministic regression signal —
never timing-based). Floors sit ~5 points under the values measured when the
release was cut; tightening them over time is encouraged.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from .strategies import compress

# workload key -> minimum acceptable compression ratio (chars saved)
FLOORS: Dict[str, float] = {
    "build_log": 0.55,
    "tool_output_json": 0.40,
    "pytest_stream": 0.80,
    "go_test": 0.55,
    "diff_context": 0.90,
    "ansi_log": 0.60,
    "ndjson_log": 0.15,
}


def _example(name: str) -> str:
    base = os.path.join(os.path.dirname(__file__), "..", "..", "examples")
    path = os.path.normpath(os.path.join(base, name))
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def make_workloads() -> Dict[str, str]:
    """Built-in workloads. Deterministic; synthetic ones mimic real shapes."""
    workloads: Dict[str, str] = {}
    try:
        workloads["build_log"] = _example("build_log.txt")
        workloads["tool_output_json"] = _example("tool_output.json")
    except OSError:
        pass  # installed-package usage: synthetic workloads still run

    # pytest -v style stream: dense pass lines + one failure with a traceback
    lines: List[str] = ["=" * 72, "session starts", "=" * 72]
    for i in range(400):
        lines.append("tests/test_pkg%d.py::test_feature_%03d PASSED [ %3d%% ]" % (
            i // 20, i, i // 4))
    lines.append("tests/test_pay.py::test_charge FAILED [ 99% ]")
    lines.append("tests/test_pay.py:12: in test_charge")
    lines.append("    assert charge.ok")
    lines.append("E   assert ChargeResult(code='card_declined').ok")
    for i in range(40):
        lines.append("tests/test_rest%d.py::test_edge_%03d PASSED [100%%]" % (i, i))
    lines.append("=== 1 failed, 439 passed in 3.42s ===")
    workloads["pytest_stream"] = "\n".join(lines)

    # go test -v style: RUN/PASS pairs, dense and verbose
    glines: List[str] = []
    for i in range(300):
        glines.append("=== RUN   TestWorker_%03d" % i)
        glines.append("    worker_test.go:%d: fixture %d loaded" % (i + 10, i))
        glines.append("--- PASS: TestWorker_%03d (0.00s)" % i)
    glines.append("PASS")
    glines.append("ok  \texample.com/ci/worker\t0.312s")
    workloads["go_test"] = "\n".join(glines)

    # diff with long unchanged context
    parts = ["--- a/src/server.py", "+++ b/src/server.py", "@@ -10,7 +10,7 @@"]
    for i in range(400):
        parts.append(" context_line_%03d = compute(%d)" % (i, i))
    parts.append("-old_value = 1")
    parts.append("+new_value = 2")
    workloads["diff_context"] = "\n".join(parts)

    # ANSI-colored build log: color codes defeat naive dedupe
    ansi_lines: List[str] = []
    for i in range(200):
        ansi_lines.append("\x1b[32m[INFO]\x1b[0m bundling \x1b[1m1024\x1b[0m modules")
    ansi_lines.append("\x1b[31m[ERROR]\x1b[0m build failed: ts2307")
    workloads["ansi_log"] = "\n".join(ansi_lines)

    # NDJSON tool-output stream
    nd = [json.dumps({"ts": 1700000000 + i, "level": "info",
                      "msg": "request %d handled by worker pool" % i,
                      "span": "0123456789abcdef" * 4, "extra": None})
          for i in range(200)]
    workloads["ndjson_log"] = "\n".join(nd)

    return workloads


def run_benchmark(profile: str = "balanced", budget: int = 2000
                  ) -> List[Dict[str, Any]]:
    """Return per-workload measurement rows (no printing)."""
    rows: List[Dict[str, Any]] = []
    for key, text in make_workloads().items():
        t0 = time.perf_counter()
        res = compress(text, budget=budget, profile=profile)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        rows.append({
            "workload": key,
            "original_chars": res.original_chars,
            "final_chars": res.final_chars,
            "ratio": round(res.ratio, 4),
            "steps": len(res.steps),
            "ms": round(dt_ms, 2),
            "floor": FLOORS.get(key),
            "ok": res.ratio >= FLOORS.get(key, 0.0),
        })
    return rows


def run_check(profile: str = "balanced", budget: int = 2000) -> Tuple[bool, str]:
    """CI gate: every floored workload must clear its compression floor."""
    report: List[str] = []
    ok = True
    for row in run_benchmark(profile, budget):
        if row["floor"] is None:
            continue
        line = "{}: saved {:.1%} (floor {:.0%}) {}".format(
            row["workload"], row["ratio"], row["floor"],
            "OK" if row["ok"] else "FAIL")
        report.append(line)
        ok = ok and row["ok"]
    return ok, "\n".join(report)


def format_report(rows: List[Dict[str, Any]], profile: str,
                  budget: int) -> str:
    """Render bench rows as a fixed-width text table with a header."""
    header = "{:<20}{:>10}{:>10}{:>9}{:>7}{:>9}".format(
        "workload", "orig", "ctxtrim", "saved%", "steps", "ms")
    out = ["ctxtrim bench  (profile={}, budget={})".format(profile, budget),
           header, "-" * len(header)]
    for r in rows:
        out.append("{:<20}{:>10}{:>10}{:>8.1f}%{:>7}{:>9.2f}".format(
            r["workload"][:20], r["original_chars"], r["final_chars"],
            r["ratio"] * 100, r["steps"], r["ms"]))
    out.append("")
    out.append("rows with a floor are CI-gated via `ctxtrim bench --check`.")
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:  # pragma: no cover - CLI path
    """CLI entry for `ctxtrim bench`; returns a process exit code."""
    import argparse
    p = argparse.ArgumentParser(prog="ctxtrim bench")
    p.add_argument("--profile", default="balanced")
    p.add_argument("--budget", type=int, default=2000)
    p.add_argument("--check", action="store_true",
                   help="exit 1 if any workload misses its compression floor")
    args = p.parse_args(argv)
    if args.check:
        ok, report = run_check(args.profile, args.budget)
        print(report)
        return 0 if ok else 1
    print(format_report(run_benchmark(args.profile, args.budget),
                        args.profile, args.budget))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
