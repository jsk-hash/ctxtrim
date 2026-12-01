"""#54 (Batch 5): tools/py_compat.py — multi-version Python self-check.

Covers the launcher-output parser (pure, no interpreter spawns), the
declared-floor reader, and one real end-to-end run: discovery includes the
interpreter running this suite, its syntax + smoke checks pass, and the
tool's output is deterministic across runs (same machine state -> identical
stdout).  Missing declared versions are reported but never fail the gate —
that is by design and pinned here.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "ctxtrim_b5_py_compat", os.path.join(_HERE, "..", "tools", "py_compat.py"))
py_compat = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(py_compat)


class TestLauncherParsing(unittest.TestCase):
    def test_launcher_listing(self):
        # the parser keeps only lines whose last token is an existing file
        # (that is how descriptive "-V:3.11 Python 3.11 (64-bit)" rows are
        # rejected), so the synthetic listing uses a real path
        exe = sys.executable
        out = ("Installed Pythons found by py Launcher for Windows\r\n"
               " -V:3.11 *        %s\r\n"
               " -V:3.9-32        %s\r\n"
               " -V:3.12          %s\r\n" % (exe, exe, exe))
        self.assertEqual(py_compat._parse_launcher_output(out),
                         [exe, exe, exe])

    def test_launcher_listing_skips_non_paths(self):
        out = ("some header line\n"
               " -V:3.11 *        Python 3.11 (64-bit)\n"   # -0 form: no path
               "empty:\n")
        self.assertEqual(py_compat._parse_launcher_output(out), [])

    def test_declared_floor_from_pyproject(self):
        self.assertEqual(py_compat.declared_floor(), (3, 9))

    def test_probed_range_covers_floor(self):
        minors = [v[1] for v in py_compat.PROBED]
        self.assertIn(py_compat.FLOOR[1], minors)
        self.assertEqual(minors, sorted(minors))


class TestEndToEnd(unittest.TestCase):
    def test_current_interpreter_passes_and_report_is_deterministic(self):
        # discover() stores realpaths (bin/python3 -> bin/python3.11 on CI),
        # so identity is decided by realpath, never by the raw string
        py = os.path.realpath(sys.executable).replace("\\", "/")
        out = subprocess.run(
            [sys.executable, os.path.join(_HERE, "..", "tools",
                                          "py_compat.py"), "--json"],
            capture_output=True, text=True, timeout=300,
            cwd=os.path.join(_HERE, ".."))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        report = json.loads(out.stdout)
        mine = [e for e in report["installed"]
                if os.path.realpath(e["path"]).replace("\\", "/") == py]
        self.assertEqual(len(mine), 1,
                         "current interpreter not discovered: %r" % report)
        self.assertEqual(mine[0]["status"], "ok")
        self.assertEqual(mine[0]["checks"]["syntax"], "ok")
        self.assertEqual(mine[0]["checks"]["smoke"], "ok")
        # missing versions must never fail the gate (by design, pinned)
        self.assertEqual(report["failed"], 0)
        self.assertIsInstance(report["missing"], list)

    def test_list_output_is_byte_deterministic(self):
        cmd = [sys.executable, os.path.join(_HERE, "..", "tools",
                                            "py_compat.py"), "--list"]
        a = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        b = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        self.assertEqual(a.returncode, 0)
        self.assertEqual(a.stdout, b.stdout)
        self.assertIn("%d.%d" % sys.version_info[:2], a.stdout)


if __name__ == "__main__":
    unittest.main()
