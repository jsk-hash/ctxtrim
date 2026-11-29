"""Tests for tools/gen_api_docs.py, the generator behind docs/api.md.

The tool reads a package with `ast` alone, so most of these tests point it at
a small synthetic package where every shape it has to tell apart is laid out
deliberately; a second group runs it on the real src/ctxtrim, and a third one
drives the command line.
"""
from __future__ import annotations

import ast
import importlib.util
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOOL = os.path.join(ROOT, "tools", "gen_api_docs.py")
SRC = os.path.join(ROOT, "src")
DOC = os.path.join(ROOT, "docs", "api.md")

INIT = '''"""ctxtrim — a synthetic package for the generator tests.

Second paragraph of the package docstring.
"""

from .zeta import Widget, shared, zeta

__version__ = "9.9.9"

__all__ = ["shared", "zeta", "Widget", "__version__", "ghost"]
'''

ZETA = '''"""ctxtrim.zeta — every shape the generator has to tell apart."""

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

LIMIT = 3
RATE: float = 1.5
LONG_VALUE = ("0123456789012345678901234567890123456789"
              "0123456789012345678901234567890123456789")
_private_constant = "hidden"


def zeta(
    a,  # unannotated; the parameter list carries trailing comments
    b: int = 1,
    /,
    c: str = "two words",
    *args: int,
    d: Optional[List[int]] = None,
    **kwargs: "Dict[str, int]",
) -> Dict[str, int]:
    """Zeta does things.

        an indented block after a blank line
        stays verbatim

    Closing prose whose continuation
        is indented like a hanging indent
    and must stay prose.

    Exit codes:
      0  fine
      1  not fine
    """
    return {}


def _hidden() -> None:
    """Private: never documented."""


async def later(x: "os.PathLike[str]") -> None:
    """Async, with a string annotation."""


def spread(
    table: Dict[
        str,  # a comment inside a multi-line annotation
        int,
    ] = {},
) -> None:
    """Multi-line annotation with a comment inside."""


def shared() -> str:
    """The exported `shared`."""


class _Secret:
    """Private class."""


class Widget:
    """A widget.

    Attributes:
        size: how big
    """

    size: int
    label: str = "w"
    _cache: List[str] = field(default_factory=list)

    def __init__(self, size: int = 1, name: Optional[str] = None) -> None:
        """Build a widget."""

    @property
    def doubled(self) -> int:
        """Twice the size."""

    @classmethod
    def make(cls, items: "List[str]") -> "Widget":
        """Class method."""

    @staticmethod
    def check() -> bool:
        """Static method."""

    def _private(self) -> None:
        """Not documented."""

    class Inner:
        """Nested public class."""

        def ping(self) -> str:
            """pong"""


@dataclass
class Pair:
    """A dataclass."""

    first: int
    rest: List[int] = field(default_factory=list)
    note: str = ""
'''

OTHER = '''"""ctxtrim.other — a second module."""

import os


def shared(prefix: str = "x") -> str:
    """A different `shared`: same name, not the exported one."""


def pipes(text: str) -> "str | None":
    """Summaries escape a | b pipes — and keep a ✓ mark."""
'''

MAIN = '''"""python -m ctxtrim entry point."""
'''

FILES = {"__init__.py": INIT, "__main__.py": MAIN, "other.py": OTHER,
         "zeta.py": ZETA}

ZETA_DOC = '''Zeta does things.

```text
    an indented block after a blank line
    stays verbatim
```

Closing prose whose continuation
is indented like a hanging indent
and must stay prose.

Exit codes:
```text
  0  fine
  1  not fine
```'''


def _load():
    spec = importlib.util.spec_from_file_location("gen_api_docs", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_package(base: str) -> str:
    """The synthetic package under *base*/src; returns that src directory."""
    src = os.path.join(base, "src", "ctxtrim")
    os.makedirs(src)
    for name, text in FILES.items():
        with open(os.path.join(src, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    return os.path.join(base, "src")


def _positions(text: str, *needles: str) -> list:
    return [text.index(needle) for needle in needles]


class TestSyntheticPackage(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.gen = _load()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.src = _write_package(cls.tmp.name)
        cls.text = cls.gen.render(cls.src)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_output_is_deterministic_and_tidy(self):
        self.assertEqual(self.gen.render(self.src), self.text)
        self.assertTrue(self.text.endswith("\n") and not self.text.endswith("\n\n"))
        self.assertNotIn("\n\n\n", self.text)
        self.assertNotIn("\r", self.text)

    def test_the_package_comes_first_then_the_modules_by_name(self):
        heads = _positions(self.text, "## `ctxtrim`", "## `ctxtrim.__main__`",
                           "## `ctxtrim.other`", "## `ctxtrim.zeta`")
        self.assertEqual(heads, sorted(heads))

    def test_signature_is_rendered_as_written(self):
        self.assertIn(
            '`def zeta(a, b: int = 1, /, c: str = "two words", *args: int, '
            'd: Optional[List[int]] = None, **kwargs: "Dict[str, int]") '
            '-> Dict[str, int]`', self.text)
        # the annotation spans lines and hides a comment: neither shows
        self.assertIn("`def spread(table: Dict[str, int,] = {}) -> None`", self.text)

    def test_names_are_sorted_and_private_or_imported_ones_left_out(self):
        order = _positions(self.text, "#### `async def later(", "#### `def shared()",
                           "#### `def spread(", "#### `def zeta(", "### Classes",
                           "#### `class Pair`", "#### `class Widget`")
        self.assertEqual(order, sorted(order))
        for private in ("_hidden", "_Secret", "_private", "_cache",
                        "_private_constant", "Private: never documented.",
                        "Private class.", "Not documented."):
            self.assertNotIn(private, self.text, private)
        for imported in ("- `os`", "- `Dict`", "- `field`", "import os"):
            self.assertNotIn(imported, self.text, imported)

    def test_async_definitions_keep_their_keyword(self):
        self.assertIn('`async def later(x: "os.PathLike[str]") -> None`', self.text)

    def test_docstring_blocks_are_fenced_only_when_they_open_one(self):
        self.assertIn(ZETA_DOC, self.text)
        self.assertEqual(self.text.count("```text"), 3)  # zeta, exit codes, Widget

    def test_exported_names_say_so_only_where_they_are_defined(self):
        """`__init__` re-exports zeta's `shared`; the same name in `other`
        is a different function that happens to share it."""
        self.assertIn("| [`shared`](#ctxtrim.other.shared) | function | "
                      "`ctxtrim.other` | `ctxtrim.other` |", self.text)
        self.assertIn("| [`shared`](#ctxtrim.zeta.shared) | function | "
                      "`ctxtrim` | `ctxtrim.zeta` |", self.text)
        self.assertEqual(self.text.count("*Exported: `from ctxtrim import shared`*"), 1)
        zeta = self.text[self.text.index("## `ctxtrim.zeta`"):]
        self.assertIn("*Exported: `from ctxtrim import shared`*", zeta)
        self.assertEqual(self.text.count("*Exported: `from ctxtrim import zeta`*"), 1)
        self.assertEqual(self.text.count("*Exported: `from ctxtrim import Widget`*"), 1)

    def test_the_package_surface_is_spelled_out(self):
        self.assertIn("ctxtrim 9.9.9", self.text)
        self.assertIn("`__all__` (5 names): `shared`, `zeta`, `Widget`, "
                      "`__version__`, `ghost`.", self.text)
        self.assertIn("| `__version__` | constant | `ctxtrim` | `ctxtrim` | The "
                      "release version, `9.9.9`. |", self.text)
        self.assertIn("| `ghost` | — | `ctxtrim` | — | Not found in the sources. |",
                      self.text)
        self.assertIn("| [`Pair`](#ctxtrim.zeta.Pair) | dataclass | `ctxtrim.zeta` |",
                      self.text)
        self.assertIn("| [`Widget`](#ctxtrim.zeta.Widget) | class | `ctxtrim` |",
                      self.text)
        self.assertIn("| [`later`](#ctxtrim.zeta.later) | async function |",
                      self.text)

    def test_index_rows_are_sorted_by_name_and_summaries_survive_pipes(self):
        rows = [ln for ln in self.text.split("\n") if ln.startswith("| [`")]
        names = [re.match(r"\| \[`([^`]+)`\]", ln).group(1) for ln in rows]
        self.assertEqual(names, sorted(names, key=str.lower))
        self.assertIn("Summaries escape a \\| b pipes — and keep a ✓ mark.", self.text)

    def test_constants_show_short_values_only(self):
        self.assertIn("- `LIMIT` = `3`", self.text)
        self.assertIn("- `RATE`: `float` = `1.5`", self.text)
        self.assertIn("- `LONG_VALUE`\n", self.text)
        self.assertNotIn("0123456789", self.text)

    def test_plain_class_constructor_members_and_nested_class(self):
        block = self.text[self.text.index("#### `class Widget`"):]
        self.assertIn("| Attribute | Type | Default |", block)
        self.assertIn("| `size` | `int` | — |", block)
        self.assertIn('| `label` | `str` | `"w"` |', block)
        self.assertIn("##### `Widget(size: int = 1, name: Optional[str] = None)`\n\n"
                      "Build a widget.", block)
        self.assertIn("##### `doubled -> int`\n\n*property*\n\nTwice the size.", block)
        self.assertIn('##### `make(items: "List[str]") -> "Widget"`\n\n*classmethod*',
                      block)
        self.assertIn("##### `check() -> bool`\n\n*staticmethod*", block)
        self.assertIn("##### `class Inner`", block)
        self.assertIn("###### `ping() -> str`\n\npong", block)
        # the constructor reads first, then the members by name
        order = _positions(block, "##### `Widget(", "##### `check(", "##### `doubled ",
                           "##### `class Inner`", "##### `make(")
        self.assertEqual(order, sorted(order))

    def test_dataclass_fields_keep_source_order(self):
        block = self.text[self.text.index("#### `class Pair`"):
                          self.text.index("#### `class Widget`")]
        rows = re.findall(r"^\| `(\w+)` \| `([^`]+)` \| (.+) \|$", block, re.M)
        self.assertEqual(rows, [("first", "int", "—"),
                                ("rest", "List[int]", "`field(default_factory=list)`"),
                                ("note", "str", '`""`')])

    def test_entry_point_module_says_so(self):
        block = self.text[self.text.index("## `ctxtrim.__main__`"):
                          self.text.index("## `ctxtrim.other`")]
        self.assertIn("python -m ctxtrim entry point.", block)
        self.assertIn("No public functions, classes or constants.", block)

    def test_index_links_resolve_to_unique_anchors(self):
        anchors = re.findall(r'<a id="([^"]+)"></a>', self.text)
        self.assertEqual(len(anchors), len(set(anchors)))
        for link in re.findall(r"\]\(#([^)]+)\)", self.text):
            self.assertIn(link, anchors, link)
        self.assertIn('<a id="ctxtrim.zeta.Widget.Inner.ping"></a>', self.text)

    def test_tool_reads_sources_only(self):
        """No importing, no dynamic execution: the reference must depend on
        the sources alone, on every Python version the suite runs on."""
        with open(TOOL, "r", encoding="utf-8") as fh:
            source = fh.read()
        ast.parse(source, feature_version=(3, 9))
        for banned in (r"\b(?:exec|eval|compile|__import__)\s*\(",
                       r"\b(?:importlib|subprocess|runpy)\b",
                       r"^\s*(?:from|import)\s+ctxtrim\b", r"sys\.path"):
            self.assertIsNone(re.search(banned, source, re.M), banned)


class TestRealPackage(unittest.TestCase):
    """The reference for the real package, cross-checked against an
    independent walk of the sources."""

    @classmethod
    def setUpClass(cls):
        cls.gen = _load()
        cls.text = cls.gen.render(SRC)

    def _expected_headings(self):
        """One regex per public definition, from an independent walk of the
        sources: top-level functions and classes; inside public classes the
        constructor, the public methods and properties (nested classes too)."""
        expected = []

        def is_property(node):
            names = [d.func if isinstance(d, ast.Call) else d for d in node.decorator_list]
            return any(getattr(d, "attr", getattr(d, "id", "")) == "property" for d in names)

        def walk(body, owner, depth):
            hashes = "#" * (4 + depth)
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if owner and node.name == "__init__":
                        expected.append((r"^{} `{}\(".format(hashes, re.escape(owner)), "init"))
                    elif not node.name.startswith("_"):
                        if is_property(node):
                            expected.append((r"^{} `{}(?: ->|`\s*$)".format(
                                hashes, re.escape(node.name)), "property"))
                        else:
                            keyword = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
                            if not owner:       # only top-level headings spell `def`
                                keyword += "def "
                            expected.append((r"^{} `{}{}\(".format(
                                hashes, keyword, re.escape(node.name)), node.name))
                elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                    expected.append((r"^{} `class {{}}\b".format(hashes).format(
                        re.escape(node.name)), node.name))
                    walk(node.body, node.name, depth + 1)
        for fname in sorted(os.listdir(os.path.join(SRC, "ctxtrim"))):
            if fname.endswith(".py"):
                with open(os.path.join(SRC, "ctxtrim", fname), "r", encoding="utf-8") as fh:
                    walk(ast.parse(fh.read()).body, "", 0)
        return expected

    def test_deterministic_and_self_contained(self):
        self.assertEqual(self.gen.render(SRC), self.text)
        self.assertIsNone(re.search(r"0x[0-9a-f]{6,}", self.text))   # no addresses
        self.assertNotIn(os.path.abspath(ROOT), self.text)            # no local paths
        self.assertNotIn(ROOT.replace("\\", "/"), self.text)
        self.assertNotIn("\n\n\n", self.text)

    def test_every_public_definition_has_a_heading(self):
        missing = [name for pattern, name in self._expected_headings()
                   if not re.search(pattern, self.text, re.M)]
        self.assertEqual(missing, [])

    def test_private_names_are_not_documented(self):
        leaked = [ln for ln in self.text.split("\n")
                  if re.match(r"^#{4,6} `(?:def |async def |class )?_", ln)]
        self.assertEqual(leaked, [])
        self.assertNotIn("`_RULES`", self.text)

    def test_every_exported_name_is_in_the_index(self):
        with open(os.path.join(SRC, "ctxtrim", "__init__.py"), "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        exported = next(ast.literal_eval(node.value) for node in tree.body
                        if isinstance(node, ast.Assign)
                        and getattr(node.targets[0], "id", "") == "__all__")
        for name in exported:
            self.assertRegex(self.text, r"(?m)^\| (?:\[`{0}`\]\(#|`{0}` \|)".format(
                re.escape(name)))

    def test_stable_signatures_are_verbatim(self):
        for signature in (
                'def audit(text: str, min_severity: str = "low") -> List[Finding]',
                'def redact(text: str) -> Tuple[str, int]',
                'def risk_score(findings: List[Finding]) -> int',
                'class Journal', 'def verify(path: str) -> Dict[str, Any]'):
            self.assertIn("`{}`".format(signature), self.text)

    def test_committed_reference_is_up_to_date(self):
        """The quality gate for docs/api.md — active once the file exists."""
        if not os.path.isfile(DOC):
            self.skipTest("docs/api.md not generated yet")
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = self.gen.main(["--check"])
        self.assertEqual(code, 0, out.getvalue())


class TestCommandLine(unittest.TestCase):

    def setUp(self):  # a fresh package and output file per test
        self.tmp = tempfile.TemporaryDirectory()
        self.src = _write_package(self.tmp.name)
        self.out = os.path.join(self.tmp.name, "api.md")
        self.text = _load().render(self.src)

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, *args):
        return subprocess.run([sys.executable, TOOL] + list(args),
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=60)

    def _write(self, text):
        with open(self.out, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)

    def _read(self):
        with open(self.out, "r", encoding="utf-8", newline="") as fh:
            return fh.read()

    def test_stdout_prints_the_reference_and_writes_nothing(self):
        p = self.run_tool("--stdout", "--src", self.src, "--out", self.out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, self.text)
        self.assertFalse(os.path.exists(self.out))

    def test_piped_output_is_utf8_whatever_the_console_codepage(self):
        # ✓ is in no legacy codepage: without the switch to UTF-8 it would
        # come out as "?" on a cp1252 or cp936 machine
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        p = subprocess.run([sys.executable, TOOL, "--stdout", "--src", self.src],
                           capture_output=True, env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertEqual(p.stdout.decode("utf-8"), self.text)

    def test_default_mode_writes_the_file_then_check_passes(self):
        p = self.run_tool("--src", self.src, "--out", self.out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("wrote", p.stdout)
        self.assertEqual(self._read(), self.text)
        with open(self.out, "rb") as fh:  # LF whatever the platform
            self.assertEqual(fh.read(), self.text.encode("utf-8"))
        p = self.run_tool("--check", "--src", self.src, "--out", self.out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("up to date", p.stdout)

    def test_check_fails_on_a_missing_or_stale_file_and_writes_nothing(self):
        p = self.run_tool("--check", "--src", self.src, "--out", self.out)
        self.assertEqual(p.returncode, 1)
        self.assertIn("does not exist", p.stdout)
        self.assertFalse(os.path.exists(self.out))
        self._write("stale\n")
        p = self.run_tool("--check", "--src", self.src, "--out", self.out)
        self.assertEqual(p.returncode, 1)
        self.assertIn("is stale", p.stdout)
        self.assertIn("line 1", p.stdout)
        self.assertIn("Run: python tools/gen_api_docs.py", p.stdout)
        self.assertEqual(self._read(), "stale\n")

    def test_check_reports_the_first_differing_line_with_a_diff(self):
        lines = self.text.split("\n")
        self._write("\n".join(lines[:10] + ["<!-- hand edit -->"] + lines[10:]))
        p = self.run_tool("--check", "--src", self.src, "--out", self.out)
        self.assertEqual(p.returncode, 1)
        self.assertIn("from line 11 on", p.stdout)
        self.assertIn("-<!-- hand edit -->", p.stdout)  # what the file has extra

    def test_check_tolerates_the_checkout_s_line_endings(self):
        self._write(self.text.replace("\n", "\r\n"))  # a CRLF working copy
        p = self.run_tool("--check", "--src", self.src, "--out", self.out)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_mode_flags_are_exclusive_and_a_bad_source_dir_is_an_error(self):
        self.assertEqual(self.run_tool("--check", "--stdout", "--src", self.src).returncode, 2)
        missing = os.path.join(self.tmp.name, "nope")
        p = self.run_tool("--stdout", "--src", missing)
        self.assertEqual(p.returncode, 2)
        self.assertIn("gen_api_docs:", p.stderr)


if __name__ == "__main__":
    unittest.main()
