"""ctxtrim-check — the working part of the composite action in this directory.

action/ctxtrim-check/action.yml hands its inputs over through the environment
(CTXTRIM_CHECK_MODE / _PATH / _FAIL_ON / _VERSION) instead of interpolating
them into a shell command, so an input value can never be executed. This
script validates them, installs the pinned release, and turns the ctxtrim
CLI's exit code into the step result:

  0  every file passed
  2  check tripped — audit: a finding at/above fail-on; redact: a
     credential-shaped literal found
  3  bad input, nothing to check, or the release could not be installed

The CLI is always started as `<this interpreter> -I -m ctxtrim`, so the check
runs the release that was just installed — never a `ctxtrim.py` or `ctxtrim/`
that happens to sit in the checked-out repository. Stdlib only; no file is
ever modified.
"""
from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import sys
from typing import Callable, List, Mapping, Optional, Tuple

MODES = ("audit", "redact")
SEVERITIES = ("low", "medium", "high")
# `audit --fail-on` and the `redact` command both arrived in 0.2.0 (CHANGELOG).
NEEDS_0_2 = (0, 2)
# Prefix of every ctxtrim invocation; -I keeps the checkout off sys.path.
PY = [sys.executable, "-I"]
CLI = ["-m", "ctxtrim"]

_RELEASE = re.compile(r"\A\d+\.\d+\.\d+\Z")
_LEAD = re.compile(r"(\d+)\.(\d+)")

Installer = Callable[[str], int]
Env = Mapping[str, str]


def _error(message: str) -> int:
    print("::error::ctxtrim-check: " + message, file=sys.stderr)
    return 3


def pip_install(version: str) -> int:
    """Install the pinned release into the interpreter running this script."""
    print("ctxtrim-check: installing ctxtrim==" + version, flush=True)
    return subprocess.call([sys.executable, "-m", "pip", "install",
                            "--disable-pip-version-check", "--no-deps",
                            "ctxtrim==" + version])


def installed_version(env: Env) -> Optional[str]:
    """Version of the ctxtrim the CLI invocations below will import."""
    proc = subprocess.run(
        PY + ["-c", "import ctxtrim; print(ctxtrim.__version__)"],
        env=dict(env), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace")
    text = proc.stdout.strip() if proc.returncode == 0 else ""
    return text if _LEAD.match(text) else None


def _at_least(version: str, floor: Tuple[int, int]) -> bool:
    major, minor = (int(part) for part in _LEAD.match(version).groups())
    return (major, minor) >= floor


def _files(pattern: str) -> List[str]:
    """Deterministic (sorted) match list of a path or glob; directories skipped."""
    return sorted(path for path in glob.glob(pattern, recursive=True)
                  if os.path.isfile(path))


def _shown(cmd: List[str], env: Env) -> int:
    """Run one CLI command, its report streamed straight to the job log."""
    return subprocess.call(cmd, env=dict(env))


def _verdict(mode: str, failed: List[Tuple[str, int, str]]) -> int:
    """0 when every file passed, else the first failing exit code."""
    if not failed:
        print("ctxtrim-check: {} passed".format(mode))
        return 0
    print("::error::ctxtrim-check: {} failed for {} file(s): {}".format(
        mode, len(failed), ", ".join("{} ({})".format(path, why)
                                     for path, _, why in failed)),
        file=sys.stderr)
    return failed[0][1]


def _audit(files: List[str], fail_on: str, version: str, env: Env) -> int:
    cmd = PY + CLI + ["audit"]
    if _at_least(version, NEEDS_0_2):
        cmd += ["--fail-on", fail_on]
    elif fail_on != "high":
        return _error("fail-on={} needs ctxtrim >= 0.2.0 but {} is installed "
                      "- raise the `version` input".format(fail_on, version))
    # Before 0.2.0 there is no --fail-on; the CLI already exits 2 on any high
    # finding, which is exactly the contract of `--fail-on high`.
    failed = []
    for path in files:
        print("-- {} --".format(path), flush=True)
        code = _shown(cmd + ["--", path], env)
        if code:
            failed.append((path, code, "exit {}".format(code)))
    return _verdict("audit", failed)


def _redact(files: List[str], version: str, env: Env) -> int:
    if not _at_least(version, NEEDS_0_2):
        return _error("mode=redact needs ctxtrim >= 0.2.0 but {} is installed "
                      "- raise the `version` input".format(version))
    failed = []
    for path in files:
        # Captured, not streamed: the report carries the whole (redacted)
        # text, and only the count belongs in the job log.
        proc = subprocess.run(
            PY + CLI + ["redact", "--json", "--", path], env=dict(env),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace")
        count, code = None, proc.returncode
        if code == 0:
            try:
                count = int(json.loads(proc.stdout)["redacted"])
            except (KeyError, TypeError, ValueError):
                print("::error::ctxtrim-check: unreadable `redact --json` "
                      "output for {}".format(path), file=sys.stderr)
                code = 3
        if code:
            sys.stderr.write(proc.stderr)
            failed.append((path, code, "exit {}".format(code)))
            continue
        print("{}: {} credential-shaped literal(s)".format(path, count))
        if count:
            failed.append((path, 2,
                           "{} credential-shaped literal(s)".format(count)))
    return _verdict("redact", failed)


def check(env: Env, installer: Installer = pip_install) -> int:
    """Run the whole action — validate, install, check — and return the exit code."""
    mode = env.get("CTXTRIM_CHECK_MODE", "").strip() or "audit"
    if mode not in MODES:
        return _error("mode must be one of {} (got {!r})".format(
            ", ".join(MODES), mode))
    fail_on = env.get("CTXTRIM_CHECK_FAIL_ON", "").strip() or "high"
    if fail_on not in SEVERITIES:
        return _error("fail-on must be one of {} (got {!r})".format(
            ", ".join(SEVERITIES), fail_on))
    pattern = env.get("CTXTRIM_CHECK_PATH", "").strip()
    if not pattern:
        return _error("path is required")
    files = _files(pattern)
    if not files:
        return _error("path matched no files: {!r} - fix it, or make the step "
                      "conditional when a run legitimately has nothing to "
                      "check".format(pattern))
    version = env.get("CTXTRIM_CHECK_VERSION", "").strip()
    if not _RELEASE.match(version):
        return _error("version must be an exact release (X.Y.Z), got "
                      "{!r}".format(version))
    if installer(version):
        return _error("could not install ctxtrim=={} - is it a released "
                      "version? https://pypi.org/project/ctxtrim/".format(version))
    installed = installed_version(env)
    if installed is None:
        return _error("ctxtrim is not importable by {} after installing "
                      "ctxtrim=={}".format(sys.executable, version))
    print("ctxtrim-check: ctxtrim {} | mode {} | {} file(s) | fail-on "
          "{}".format(installed, mode, len(files), fail_on))
    if mode == "audit":
        return _audit(files, fail_on, installed, env)
    return _redact(files, installed, env)


def main() -> int:
    return check(os.environ)


if __name__ == "__main__":
    sys.exit(main())
