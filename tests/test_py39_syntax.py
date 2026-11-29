"""Python 3.9 syntax gate — the package must stay 3.9-parseable.

CI runs 3.9 even though this machine only has newer interpreters, so syntax
that only parses on 3.10+ (match statements, parenthesized context managers
in some forms, etc.) must never land in src/.  Annotations are exempt: the
codebase uses `from __future__ import annotations`, and ast.parse only checks
syntax, not API availability.

The version floor lives in pyproject.toml (requires-python); keep them in sync.
"""
from __future__ import annotations

import ast
import glob
import os
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src", "ctxtrim")
FEATURE_VERSION = (3, 9)


class TestPy39Syntax(unittest.TestCase):
    def test_all_modules_parse_as_py39(self):
        files = sorted(glob.glob(os.path.join(SRC_DIR, "*.py")))
        self.assertGreater(len(files), 0, "no modules found under src/ctxtrim")
        bad = []
        for path in files:
            with open(path, "r", encoding="utf-8") as fh:
                source = fh.read()
            try:
                ast.parse(source, filename=path,
                          feature_version=FEATURE_VERSION)
            except SyntaxError as exc:
                bad.append("%s: %s" % (os.path.basename(path), exc))
        self.assertEqual(bad, [], "modules failing Python %s syntax: %s"
                         % (".".join(map(str, FEATURE_VERSION)), bad))


if __name__ == "__main__":
    unittest.main()
