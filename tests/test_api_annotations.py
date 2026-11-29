"""Public-API annotation & docstring completeness self-check.

Every public (non-underscore) module-level function, public method,
public class, and public ``__init__`` in src/ctxtrim must have:
- annotations on every parameter (except self/cls) and on the return value;
- a docstring.

The gate only reads the AST — it never imports or executes package code.
Fixes are allowed to be mechanical (add the missing annotation/docstring);
changing behavior to satisfy this gate is forbidden.
"""
from __future__ import annotations

import ast
import glob
import os
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src", "ctxtrim")


def _public_defs(body, prefix=""):
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_") or (
                    node.name == "__init__" and prefix.endswith(".")):
                yield prefix + node.name, node
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            yield prefix + node.name, node
            yield from _public_defs(node.body, prefix + node.name + ".")


class TestApiAnnotations(unittest.TestCase):
    def test_public_api_fully_annotated_and_documented(self):
        files = sorted(glob.glob(os.path.join(SRC_DIR, "*.py")))
        self.assertGreater(len(files), 0, "no modules found under src/ctxtrim")
        problems = []
        for path in files:
            with open(path, "r", encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=path)
            mod = os.path.basename(path)
            for name, node in _public_defs(tree.body):
                where = "%s:%s %s" % (mod, node.lineno, name)
                if isinstance(node, ast.ClassDef):
                    if not ast.get_docstring(node):
                        problems.append(where + ": missing docstring")
                    continue
                if node.returns is None:
                    problems.append(where + ": missing return annotation")
                for arg in node.args.args + node.args.kwonlyargs:
                    if arg.arg in ("self", "cls"):
                        continue
                    if arg.annotation is None:
                        problems.append(
                            where + ": missing annotation for '%s'" % arg.arg)
                if not ast.get_docstring(node):
                    problems.append(where + ": missing docstring")
        self.assertEqual(problems, [], "public API gaps:\n" + "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
