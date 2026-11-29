"""Golden-output compatibility lock.

These SHA-256 digests pin the exact compressed output for a set of fixed
inputs (bundled examples + synthetic shapes covering every strategy). Any
change that alters ctxtrim's behavior for existing users — a new default, a
reordered strategy, a different marker format — breaks this test in CI.

This is the machine-enforced version of the project promise:
"same input -> same output, and we never quietly change what existing
invocations produce."  Deliberate behavior changes must update these
hashes in the SAME commit as the CHANGELOG entry describing the change.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.audit import audit, redact, risk_score  # noqa: E402
from ctxtrim.strategies import compress  # noqa: E402


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def _load(name: str) -> str:
    path = os.path.join(os.path.dirname(__file__), "..", "examples", name)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


ANSI = "\n".join(["\x1b[32m[INFO]\x1b[0m bundling 1024 modules"] * 30
                 + ["\x1b[31m[ERROR]\x1b[0m e1"])
TIMESTAMPS = "\n".join("2026-11-30 12:00:00 INFO [w] job %d ok" % i
                       for i in range(30))
DIFF = "\n".join(["--- a/f.py", "+++ b/f.py", "@@ -1 +1 @@"]
                 + [" ctx %d" % i for i in range(40)] + ["-a", "+b"])
PYTEST = "\n".join(["tests/test_%d.py::test_thing PASSED [ 50%% ]" % i
                    for i in range(50)] + ["E   boom"])
NDJSON = "\n".join(json.dumps({"ts": i, "span": "abcdef0123456789" * 4,
                               "msg": "m%d" % i}) for i in range(20))
FILLER = "\n".join(("0123456789" * 8) + "L%02d" % i for i in range(12))
CRLF = "\r\n".join("2026-11-30 12:00:00 INFO job %d ok" % i for i in range(10))
DEEP = "{" * 800 + "1" + "}" * 800
CRED = "api_key=abcd1234abcd1234abcd"

GOLDEN = {
    # bundled examples (the 0.1.0-era workloads users may have scripted)
    "build_log_safe": (_h(compress(_load("build_log.txt"), profile="safe").text),
                       "210b92da5392768e"),
    "build_log_balanced": (_h(compress(_load("build_log.txt"),
                                       profile="balanced").text),
                           "210b92da5392768e"),
    "tool_output_safe": (_h(compress(_load("tool_output.json"),
                                     profile="safe").text),
                          "b6df4ae918342f62"),
    "tool_output_balanced": (_h(compress(_load("tool_output.json"),
                                         profile="balanced").text),
                               "b6df4ae918342f62"),
    # every strategy family
    "ansi_balanced": (_h(compress(ANSI, profile="balanced").text),
                      "307e3429ed009916"),
    "ansi_tight_b100": (_h(compress(ANSI, budget=100, profile="tight").text),
                        "307e3429ed009916"),
    "timestamps_balanced": (_h(compress(TIMESTAMPS, profile="balanced").text),
                            "96ce3176572bd8be"),
    "diff_balanced": (_h(compress(DIFF, profile="balanced").text),
                      "1fe27f5ff7284f26"),
    "pytest_balanced": (_h(compress(PYTEST, profile="balanced").text),
                        "fe34794ba3ec4f1e"),
    "pytest_tight_b200": (_h(compress(PYTEST, budget=200, profile="tight").text),
                          "fe34794ba3ec4f1e"),
    "ndjson_balanced": (_h(compress(NDJSON, profile="balanced").text),
                        "56371b7807cdfbec"),
    # the case where head_tail actually cuts (budget is binding)
    "filler_tight_b500": (_h(compress(FILLER, budget=500, profile="tight").text),
                          "8b4202ef41504702"),
    "crlf_balanced": (_h(compress(CRLF, profile="balanced").text),
                      "dac102f0479f9315"),
    "deep_nesting_tight": (_h(compress(DEEP, budget=50, profile="tight").text),
                           "0f132b7b70d9c06d"),
    "redact_cred": (_h(redact(CRED)[0]), "17a4592fedb0ec1f"),
}


class TestGoldenCompat(unittest.TestCase):
    def test_compress_outputs_unchanged(self):
        for name, (actual, expected) in GOLDEN.items():
            self.assertEqual(actual, expected,
                             "output for {} changed — if intentional, update "
                             "the golden hash AND document it in CHANGELOG"
                             .format(name))

    def test_credential_audit_score_unchanged(self):
        self.assertEqual(risk_score(audit(CRED)), 30)


if __name__ == "__main__":
    unittest.main()
