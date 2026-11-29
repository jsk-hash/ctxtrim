"""Line-coverage report for src/ctxtrim, using only the stdlib `trace` module.

Runs the unittest suite under trace counting, then reports per-file and total
line coverage of src/ctxtrim. "Coverable lines" are statement lines collected
from the AST (a deterministic, stdlib-only approximation of executable lines).

Usage:
    python tools/coverage.py                 # human-readable report
    python tools/coverage.py --json          # machine-readable report
    python tools/coverage.py --fail-under 70 # exit 1 if total < 70%

Deterministic output, stdlib only, no files left in the repository (trace
results are kept in memory; nothing is written to disk).
"""
from __future__ import annotations

import argparse
import ast
import io
import json
import os
import sys
import trace
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(REPO_ROOT, "src")
PKG_DIR = os.path.join(SRC_DIR, "ctxtrim")
TESTS_DIR = os.path.join(REPO_ROOT, "tests")


def coverable_lines(path: str) -> set:
    """Statement start lines of a module, via AST (deterministic)."""
    with open(path, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.stmt, ast.excepthandler)):
            lines.add(getattr(node, "lineno", None))
    lines.discard(None)
    return lines


_PATTERN = "test*.py"


def run_suite(pattern: str = _PATTERN) -> int:
    """Run the unittest suite, returning its exit code. REPO_ROOT goes on
    sys.path so tests that import `tools.*` work when this script is
    started as `python tools/coverage.py` (sys.path[0] is then tools/)."""
    sys.path.insert(0, REPO_ROOT)
    sys.path.insert(0, SRC_DIR)
    loader = unittest.TestLoader()
    suite = loader.discover(TESTS_DIR, top_level_dir=TESTS_DIR,
                            pattern=pattern)
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
    if not result.wasSuccessful():
        stream.seek(0)
        sys.stderr.write(stream.read())
    return 0 if result.wasSuccessful() else 1


def collect_counts(pattern: str = _PATTERN) -> tuple:
    """Run the suite under trace counting.

    Returns ({abs_path: executed_lines}, unittest_exit_code). Trace results
    stay in memory; nothing is written to the repository.
    """
    state = {"rc": 0}

    def run():
        state["rc"] = run_suite(pattern)

    tracer = trace.Trace(count=1, trace=0,
                         ignoredirs=[sys.prefix, sys.exec_prefix])
    tracer.runfunc(run)
    executed = {}
    for key, _n in tracer.results().counts.items():
        filename, lineno = key[0], key[1]
        if os.path.abspath(filename).startswith(PKG_DIR + os.sep):
            executed.setdefault(os.path.abspath(filename), set()).add(lineno)
    return executed, state["rc"]


def build_report(executed: dict) -> dict:
    files = []
    total_covered = total_lines = 0
    for name in sorted(os.listdir(PKG_DIR)):
        if not name.endswith(".py"):
            continue
        path = os.path.join(PKG_DIR, name)
        cov = coverable_lines(path)
        hit = executed.get(path, set()) & cov
        pct = round(100.0 * len(hit) / len(cov), 1) if cov else 100.0
        files.append({"file": "src/ctxtrim/" + name, "lines": len(cov),
                      "covered": len(hit), "coverage": pct})
        total_covered += len(hit)
        total_lines += len(cov)
    total_pct = round(100.0 * total_covered / total_lines, 1) if total_lines else 0.0
    return {"files": files, "total": {"lines": total_lines,
                                      "covered": total_covered,
                                      "coverage": total_pct}}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true",
                        help="emit the report as JSON")
    parser.add_argument("--fail-under", type=float, metavar="N",
                        help="exit 1 if total coverage is below N percent")
    parser.add_argument("--pattern", default=_PATTERN, metavar="PAT",
                        help="unittest discovery pattern; limit the suite "
                             "to a cheap subset, e.g. test_py39_syntax.py "
                             "(default: the full suite)")
    args = parser.parse_args(argv)

    executed, suite_rc = collect_counts(args.pattern)
    report = build_report(executed)
    total = report["total"]["coverage"]

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        width = max((len(f["file"]) for f in report["files"]), default=0)
        for f in report["files"]:
            print("%-*s  %6.1f%%  %d/%d" % (width, f["file"], f["coverage"],
                                            f["covered"], f["lines"]))
        print("%-*s  %6.1f%%  %d/%d" % (width, "TOTAL", total,
                                        report["total"]["covered"],
                                        report["total"]["lines"]))

    if args.fail_under is not None and total < args.fail_under:
        sys.stderr.write("coverage %.1f%% is below --fail-under %.1f%%\n"
                         % (total, args.fail_under))
        return 1
    return suite_rc


if __name__ == "__main__":
    sys.exit(main())
