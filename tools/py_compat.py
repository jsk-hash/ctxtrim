"""Multi-version Python self-check (#54, Batch 5).

Run:  python tools/py_compat.py            # full check, human-readable
      python tools/py_compat.py --json     # same result as JSON
      python tools/py_compat.py --list     # discovery only, no checks

Discovers every Python interpreter installed on this machine (on Windows via
the `py` launcher `--list-paths`, plus PATH probing as fallback; on POSIX the
usual python3.X names), then runs, per interpreter:

  syntax  every module under src/ctxtrim parsed with THAT interpreter's
          ast.parse (its grammar decides, not this tool's interpreter);
  smoke   import ctxtrim in that interpreter and run compress() + audit()
          on a fixed sample.

Reports, in a fixed deterministic format, which of the declared support
range (requires-python ">=3.9" from pyproject.toml; the tool probes
3.9-3.13) is installed or missing, and each installed interpreter's check
results.  Exit codes:

  0  every installed interpreter passed syntax + smoke (missing versions
     are reported but do not affect the exit code — a version cannot be
     checked where it is not installed; CI matrices cover that)
  1  at least one installed interpreter failed syntax or smoke
  2  no interpreter could be discovered at all

Deterministic and zero network: same machine state -> byte-identical
stdout.  Sorted by version; no timings, no locale-dependent formatting.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))
SRC_ROOT = os.path.join(ROOT, "src")
SRC_DIR = os.path.join(SRC_ROOT, "ctxtrim")
PYPROJECT = os.path.join(ROOT, "pyproject.toml")

# probed range: the declared floor plus the stable lines current at the
# time of writing; keep the floor in sync with pyproject.toml.
# The probed ceiling must track the current stable CPython line (3.14 since
# Oct 2025): a runner that only has a newer interpreter than the probed
# range would report the *current* interpreter as "extra"/undiscovered.
FLOOR = (3, 9)
PROBED = [(3, minor) for minor in range(9, 15)]

SYNTAX_SNIPPET = (
    "import ast, sys\n"
    "for p in sys.argv[1:]:\n"
    "    with open(p, encoding='utf-8') as fh:\n"
    "        ast.parse(fh.read(), filename=p)\n"
    "print('syntax-ok')\n"
)
SMOKE_SNIPPET = (
    "import sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import ctxtrim.strategies as st\n"
    "r = st.compress('a\\nb\\na\\nb\\nc\\n' * 4, profile='safe')\n"
    "assert isinstance(r.text, str) and r.text\n"
    "from ctxtrim.audit import audit as audit_fn\n"
    "assert isinstance(audit_fn('AWS_SECRET_ACCESS_KEY=EXAMPLEKEY'), list)\n"
    "print('smoke-ok')\n"
)
VERSION_SNIPPET = (
    "import sys; print('%d.%d.%d' % sys.version_info[:3])\n"
)


def declared_floor() -> Tuple[int, int]:
    """The requires-python floor from pyproject.toml (best effort)."""
    try:
        with open(PYPROJECT, encoding="utf-8") as fh:
            m = re.search(r"requires-python\s*=\s*\"[^\"]*3\.(\d+)", fh.read())
        if m:
            return (3, int(m.group(1)))
    except OSError:
        pass
    return FLOOR


def _probe_version(exe: str) -> Optional[Tuple[int, int, int]]:
    """True version tuple of an interpreter, or None if it will not run."""
    try:
        out = subprocess.run(
            [exe, "-I", "-c", VERSION_SNIPPET],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    m = re.fullmatch(r"\s*(\d+)\.(\d+)\.(\d+)\s*", out.stdout)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_launcher_output(output: str) -> List[str]:
    """Executable paths from `py --list-paths` / `py -0p` output."""
    found: List[str] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.search(r"(-V:)?\d+\.\d+(?:-\d+)?\s*\*?\s+(.+)$", line)
        if not m:
            continue
        exe = m.group(2).strip()
        if os.path.isfile(exe):
            found.append(exe)
    return found


def discover() -> List[Tuple[Tuple[int, int, int], str]]:
    """[(version, absolute exe path)] for every interpreter found, deduped
    by real path and version, sorted by version.  Never raises."""
    candidates: List[str] = []

    if os.name == "nt":
        for launcher in ("py", "py.exe"):
            path = shutil.which(launcher)
            if not path:
                continue
            for args in (("--list-paths",), ("-0p",)):
                try:
                    out = subprocess.run([path] + list(args),
                                         capture_output=True, text=True,
                                         timeout=30)
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if out.returncode == 0:
                    candidates.extend(_parse_launcher_output(out.stdout))
                    if candidates:
                        break
    # PATH probing on every platform: well-known names, floor..3.14
    names = ["python3", "python"] + [
        "python3.%d" % minor for minor in range(FLOOR[1], 15)]
    for name in names:
        path = shutil.which(name)
        if path:
            candidates.append(path)
    if os.name != "nt":                      # version-suffixed binaries
        for minor in range(FLOOR[1], 15):
            path = shutil.which("python3.%d" % minor)
            if path:
                candidates.append(path)

    found: Dict[Tuple[int, int, int], str] = {}
    for exe in candidates:
        try:
            real = os.path.realpath(exe)
        except OSError:
            continue
        version = _probe_version(real)
        if version is None:
            continue
        found.setdefault(version, real)
    return sorted(found.items())


def source_files() -> List[str]:
    return sorted(glob.glob(os.path.join(SRC_DIR, "*.py")))


def check_interpreter(exe: str) -> Dict[str, str]:
    """{'syntax': ..., 'smoke': ...} for one interpreter; 'ok' or a reason."""
    results: Dict[str, str] = {}
    files = source_files()
    if not files:
        results["syntax"] = "no source files found under src/ctxtrim"
    else:
        try:
            out = subprocess.run(
                [exe, "-I", "-c", SYNTAX_SNIPPET] + files,
                capture_output=True, text=True, timeout=120, cwd=ROOT)
            results["syntax"] = ("ok" if out.returncode == 0 else
                                 (out.stderr.strip().splitlines()
                                  or ["failed"])[-1][:200])
        except (OSError, subprocess.TimeoutExpired) as exc:
            results["syntax"] = repr(exc)[:200]
    try:
        out = subprocess.run(
            [exe, "-I", "-c", SMOKE_SNIPPET, SRC_ROOT],
            capture_output=True, text=True, timeout=120, cwd=ROOT)
        results["smoke"] = ("ok" if out.returncode == 0 else
                            (out.stderr.strip().splitlines()
                             or ["failed"])[-1][:200])
    except (OSError, subprocess.TimeoutExpired) as exc:
        results["smoke"] = repr(exc)[:200]
    return results


def build_report() -> Dict[str, Any]:
    """The full check result as a plain dict (deterministic ordering)."""
    floor = declared_floor()
    interpreters = discover()
    installed = {}
    for (major, minor, _patch), exe in interpreters:
        installed.setdefault((major, minor), exe)
    entries: List[Dict[str, Any]] = []
    failed = 0
    for version in PROBED:
        if version in installed:
            exe = installed[version]
            checks = check_interpreter(exe)
            bad = any(v != "ok" for v in checks.values())
            failed += 1 if bad else 0
            entries.append({"version": "%d.%d" % version, "path": exe,
                            "status": "failed" if bad else "ok",
                            "checks": checks})
    for (major, minor), exe in sorted(installed.items()):
        if (major, minor) not in PROBED:
            checks = check_interpreter(exe)
            bad = any(v != "ok" for v in checks.values())
            failed += 1 if bad else 0
            entries.append({"version": "%d.%d" % (major, minor),
                            "path": exe,
                            "status": "failed" if bad else "ok",
                            "checks": checks, "note": "outside probed range"})
    probed_versions = ["%d.%d" % v for v in PROBED]   # numeric order, not lex
    missing = [version for version in probed_versions
               if version not in {e["version"] for e in entries}]
    return {
        "declared_floor": "%d.%d" % floor,
        "probed": probed_versions,
        "installed": [e for e in entries if e["version"] in probed_versions],
        "extra": [e for e in entries if e["version"] not in probed_versions],
        "missing": missing,
        "failed": failed,
    }


def _print_report(report: Dict[str, Any]) -> None:
    print("ctxtrim py_compat — declared floor >=%s, probing %s" %
          (report["declared_floor"], ", ".join(report["probed"])))
    for entry in report["installed"] + report["extra"]:
        note = (" (%s)" % entry["note"]) if entry.get("note") else ""
        print("%-5s %s%s" % (entry["version"], entry["path"], note))
        for name in ("syntax", "smoke"):
            print("      %-7s %s" % (name, entry["checks"].get(name, "-")))
    for version in report["missing"]:
        print("%-5s not installed (informational)" % version)
    print("summary: installed=%d missing=%d failed=%d" %
          (len(report["installed"]) + len(report["extra"]),
           len(report["missing"]), report["failed"]))


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--json", action="store_true", help="report as JSON")
    p.add_argument("--list", action="store_true",
                   help="discover interpreters and exit (no checks)")
    args = p.parse_args(argv)

    if args.list:
        for (major, minor, _patch), exe in discover():
            print("%d.%d.%d %s" % (major, minor, _patch, exe))
        return 0

    if not os.path.isdir(SRC_DIR):
        print("error: %s not found (run from the repository)" % SRC_DIR,
              file=sys.stderr)
        return 2
    report = build_report()
    if not report["installed"] and not report["extra"]:
        if args.json:
            print(json.dumps(report, indent=1, sort_keys=True))
        else:
            _print_report(report)
        print("error: no interpreter discovered", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=1, sort_keys=True))
    else:
        _print_report(report)
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
