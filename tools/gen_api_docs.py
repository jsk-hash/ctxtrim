"""Generate docs/api.md, the API reference, from the package sources.

Reads src/ctxtrim/*.py with `ast` — every public module-level function,
class (with its public methods, properties and fields) and constant, each
with the signature exactly as written — and tidies docstrings with
`inspect.cleandoc`. The package is never imported, so the result depends on
the sources alone: names are sorted, nothing carries a timestamp, a file path
or a memory address, and the same sources give the same file on every
supported Python version.

Usage:
    python tools/gen_api_docs.py              # (re)write docs/api.md
    python tools/gen_api_docs.py --check      # exit 1 when docs/api.md is stale
    python tools/gen_api_docs.py --stdout     # print the reference instead

Exit codes: 0 ok, 1 stale (--check), 2 usage error.
"""
from __future__ import annotations

import argparse
import ast
import difflib
import inspect
import io
import os
import re
import sys
import tokenize
from typing import Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = "ctxtrim"
DEFAULT_OUT = os.path.join(ROOT, "docs", "api.md")
DIFF_LINES = 40           # how much of a stale diff --check prints
VALUE_WIDTH = 80          # longer constant values are listed by name only
PROPERTY = ("property", "cached_property")
TAGS = ("classmethod", "staticmethod")
DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


# ------------------------------------------------------------ reading the AST

def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8-sig") as fh:
        return fh.read()


def _one_line(text: str) -> str:
    """An expression written across several lines, joined into one: the lines
    are separated by single spaces, and the line breaks leave no gap inside
    brackets or in front of a comma."""
    if "\n" not in text:
        return text.strip()
    joined = " ".join(part.strip() for part in text.split("\n") if part.strip())
    for pattern, repl in ((r"([\(\[\{])\s+", r"\1"), (r"\s+([\)\]\}])", r"\1"),
                          (r"\s+,", ",")):
        joined = re.sub(pattern, repl, joined)
    return joined


def _without_comments(source: str) -> str:
    """The source with every comment blanked out — same length, same lines —
    so a signature laid out one parameter per line may carry trailing
    comments without them leaking into the rendered text."""
    chars = list(source)
    starts = [0] + [m.end() for m in re.finditer(r"\n", source)]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                offset = starts[tok.start[0] - 1] + tok.start[1]
                chars[offset:offset + len(tok.string)] = " " * len(tok.string)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return source
    return "".join(chars)


def _expr(clean: str, node: ast.expr) -> str:
    """Source text of an expression node (annotation, default, base), on one line."""
    text = ast.get_source_segment(clean, node)
    if text is None:  # only synthetic nodes have no source segment
        raise ValueError("no source text for {}".format(type(node).__name__))
    return _one_line(text)


def _doc(node: ast.AST) -> str:
    raw = ast.get_docstring(node)
    return inspect.cleandoc(raw) if raw else ""


def _decorators(node: ast.AST) -> list:
    """Bare names of a definition's decorators:
    `@dataclasses.dataclass(frozen=True)` becomes ["dataclass"]."""
    names = []
    for dec in getattr(node, "decorator_list", []):
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, ast.Attribute):
            names.append(target.attr)
    return names


# ------------------------------------------------------------------ signatures

def _argument(clean: str, arg: ast.arg, default: Optional[ast.expr]) -> str:
    text = arg.arg
    if arg.annotation is not None:
        text += ": " + _expr(clean, arg.annotation)
    if default is not None:
        text += " = " + _expr(clean, default)
    return text


def _signature(clean: str, node: ast.FunctionDef, drop_first: bool) -> str:
    """`name(pos, /, *args, kw=None, **kwargs) -> return` as written in the
    source. `drop_first` leaves out the receiver of a method."""
    spec = node.args
    positional = list(spec.posonlyargs) + list(spec.args)
    if drop_first and positional:
        positional = positional[1:]
    # defaults line up with the tail of the positional parameters
    defaults = [None] * (len(positional) - len(spec.defaults)) + list(spec.defaults)
    parts = [_argument(clean, a, d) for a, d in zip(positional, defaults)]
    kept = len(spec.posonlyargs) - (1 if drop_first and spec.posonlyargs else 0)
    if kept:
        parts.insert(kept, "/")
    if spec.vararg is not None:
        parts.append("*" + _argument(clean, spec.vararg, None))
    elif spec.kwonlyargs:
        parts.append("*")
    parts.extend(_argument(clean, a, d)
                 for a, d in zip(spec.kwonlyargs, spec.kw_defaults))
    if spec.kwarg is not None:
        parts.append("**" + _argument(clean, spec.kwarg, None))
    text = node.name + "(" + ", ".join(parts) + ")"
    if node.returns is not None:
        text += " -> " + _expr(clean, node.returns)
    return text


def _definition(clean: str, node: ast.AST, prefix: str) -> dict:
    """One documented thing: a function, a method, a property or a class
    (with its fields and public members, nested classes included)."""
    if isinstance(node, ast.ClassDef):
        members, fields = [], []
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) \
                    and not item.target.id.startswith("_"):
                fields.append((
                    item.target.id,
                    _expr(clean, item.annotation) if item.annotation else "",
                    _expr(clean, item.value) if item.value else None))
            elif isinstance(item, DEFINITIONS) and \
                    (item.name == "__init__" or not item.name.startswith("_")):
                member = _definition(clean, item, prefix + node.name + ".")
                if item.name == "__init__":  # the one dunder that is API
                    member["kind"] = "constructor"
                    member["signature"] = node.name + \
                        member["signature"][len("__init__"):].split(" -> ")[0]
                members.append(member)
        bases = ", ".join(_expr(clean, base) for base in node.bases)
        members.sort(key=lambda item: (item["qual"].lower(), item["qual"]))
        return {"kind": "class", "qual": prefix + node.name,
                "signature": "class " + node.name + ("(" + bases + ")" if bases else ""),
                "doc": _doc(node), "dataclass": "dataclass" in _decorators(node),
                "fields": fields, "members": members, "tags": [], "async": False}
    decorators = _decorators(node)
    first = node.args.posonlyargs + node.args.args
    drop = bool(first) and first[0].arg in ("self", "cls")
    return {"kind": "property" if set(decorators) & set(PROPERTY) else "function",
            "toplevel": not prefix, "tags": [d for d in decorators if d in TAGS],
            "qual": prefix + node.name, "signature": _signature(clean, node, drop),
            "doc": _doc(node), "async": isinstance(node, ast.AsyncFunctionDef),
            "dataclass": False, "fields": [], "members": []}


def _relative_target(module: str, is_package: bool, node: ast.ImportFrom) -> str:
    """Dotted name a relative import written in *module* refers to, or ""
    when it points outside the package (level 1 is the containing package)."""
    parts = module.split(".")
    if not is_package:
        parts = parts[:-1]
    parts = parts[:len(parts) - (node.level - 1)]
    if not parts:
        return ""
    return ".".join(parts + ([node.module] if node.module else []))


def _module(name: str, source: str, is_package: bool = False) -> dict:
    clean = _without_comments(source)
    tree = ast.parse(source, filename=name)
    mod = {"name": name, "doc": _doc(tree), "all": [], "version": "",
           "items": [], "constants": [], "imports": {}, "defined": set()}
    for node in tree.body:
        if isinstance(node, DEFINITIONS):
            mod["defined"].add(node.name)
            if not node.name.startswith("_"):
                mod["items"].append(_definition(clean, node, ""))
        elif isinstance(node, ast.ImportFrom) and node.level > 0:
            # what `from .x import y` binds: the package's __init__ decides
            # which definition an `__all__` name re-exports
            target = _relative_target(name, is_package, node)
            if target:
                for alias in node.names:
                    bound = alias.asname or alias.name
                    mod["imports"][bound] = target if node.module \
                        else target + "." + alias.name
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            target = node.targets[0].id
            mod["defined"].add(target)
            if target in ("__all__", "__version__"):
                try:
                    literal = ast.literal_eval(node.value)
                except (ValueError, TypeError, SyntaxError):
                    continue
                if target == "__all__":
                    mod["all"] = [str(n) for n in literal]
                else:
                    mod["version"] = str(literal)
            elif not target.startswith("_"):
                mod["constants"].append((target, "", _expr(clean, node.value)))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            mod["defined"].add(node.target.id)
            if not node.target.id.startswith("_"):
                mod["constants"].append((
                    node.target.id,
                    _expr(clean, node.annotation),
                    _expr(clean, node.value) if node.value else None))
    mod["items"].sort(key=lambda item: (item["qual"].lower(), item["qual"]))
    mod["constants"].sort()
    return mod


# -------------------------------------------------------------------- markdown

def _anchor(scope: str) -> str:
    return '<a id="{}"></a>'.format(scope)


def _cell(text: str) -> str:
    """Text for a Markdown table cell: a pipe would end the cell."""
    return text.replace("|", "\\|")


def _summary(doc: str, width: int = 100) -> str:
    """The opening paragraph of a docstring on one line, for the index table."""
    text = " ".join(doc.split("\n\n")[0].split())
    if len(text) > width:
        text = text[:width].rsplit(" ", 1)[0] + "…"
    return _cell(text) or "—"


def _markdown(doc: str) -> str:
    """A tidied docstring as Markdown: prose reflows as prose. A run of
    indented lines goes verbatim into a code fence only when it opens a
    paragraph or follows a line ending in a colon (an exit-code list, a
    usage example); an indented continuation line inside a sentence stays
    prose, whatever the author's hanging indent was."""
    out, block = [], []
    for line in doc.split("\n"):
        if line[:1] in (" ", "\t"):
            if block or not out or out[-1] == "" or out[-1].endswith(":"):
                block.append(line)
                continue
            out.append(line.strip())
            continue
        if block:
            out.extend(["```text"] + block + ["```"])
            block = []
        out.append(line.rstrip())
    if block:
        out.extend(["```text"] + block + ["```"])
    return "\n".join(out).strip("\n")


def _kind(item: dict) -> str:
    if item["kind"] == "class":
        return "dataclass" if item["dataclass"] else "class"
    return "async function" if item["async"] else "function"


def _heading(item: dict) -> str:
    text = item["signature"]
    if item["kind"] in ("class", "constructor"):
        return text
    if item["kind"] == "property":
        return text.replace("()", "", 1)      # `ratio` -> float, no receiver
    prefix = "async " if item["async"] else ""
    return prefix + ("def " if item["toplevel"] else "") + text


def _extend(out: list, block: list) -> None:
    """Append a block of lines without stacking two blank lines."""
    if out and out[-1] == "" and block[:1] == [""]:
        block = block[1:]
    out.extend(block)


def _entry(item: dict, module: str, exported: dict, package: str, level: int) -> list:
    """The block for one definition: anchor, heading, where to import it from,
    docstring — and for a class its fields and members one level deeper."""
    lines = [_anchor("{}.{}".format(module, item["qual"])),
             "{} `{}`".format("#" * level, _heading(item)), ""]
    if exported.get(item["qual"]) == module:
        lines += ["*Exported: `from {} import {}`*".format(package, item["qual"]), ""]
    notes = (["property"] if item["kind"] == "property" else []) + item["tags"]
    if notes:
        lines += ["*" + ", ".join(notes) + "*", ""]
    if item["doc"]:
        lines += [_markdown(item["doc"]), ""]
    if item["kind"] == "class":
        if item["fields"]:
            title = "Field" if item["dataclass"] else "Attribute"
            lines += ["| {} | Type | Default |".format(title), "|---|---|---|"]
            for name, annotation, default in item["fields"]:
                lines.append("| `{}` | `{}` | {} |".format(
                    _cell(name), _cell(annotation),
                    "`{}`".format(_cell(default)) if default else "—"))
            lines.append("")
        for member in item["members"]:
            _extend(lines, _entry(member, module, exported, package, level + 1))
    return lines


def _index_rows(modules: list, exported: dict, package: str) -> list:
    """(name, row) per public top-level function and class."""
    rows = []
    for mod in modules:
        for item in mod["items"]:
            name = item["qual"]
            is_exported = exported.get(name) == mod["name"]
            rows.append((name, "| [`{0}`](#{1}.{0}) | {2} | `{3}` | `{4}` | {5} |".format(
                name, mod["name"], _kind(item),
                package if is_exported else mod["name"], mod["name"],
                _summary(item["doc"]))))
    return rows


# ---------------------------------------------------------------------- render

def render(src_dir: str = os.path.join(ROOT, "src"), package: str = PACKAGE) -> str:
    """The whole reference for the package under *src_dir*, as one string."""
    pkg_dir = os.path.join(src_dir, package)
    modules = []
    for fname in sorted(os.listdir(pkg_dir)):
        if fname.endswith(".py"):
            is_package = fname == "__init__.py"
            name = package if is_package else package + "." + fname[:-3]
            modules.append(_module(name, _read(os.path.join(pkg_dir, fname)),
                                   is_package))
    # the package itself first, then the modules by name
    modules.sort(key=lambda mod: (mod["name"] != package, mod["name"]))
    root = next((mod for mod in modules if mod["name"] == package), None)
    version = root["version"] if root else ""
    # where each public top-level name is defined
    defined = {}
    for mod in modules:
        for item in mod["items"]:
            defined.setdefault(item["qual"], []).append(mod["name"])
    # an `__all__` name is importable from the package through what the
    # package's __init__ binds: its own definitions and its relative imports
    exported = {}
    for name in (root["all"] if root else []):
        if name in root["imports"]:
            exported[name] = root["imports"][name]
        elif name in root["defined"]:
            exported[name] = package
        elif len(defined.get(name, [])) == 1:
            exported[name] = defined[name][0]

    out = [
        "<!-- Generated by tools/gen_api_docs.py — do not edit by hand.",
        "     Regenerate: python tools/gen_api_docs.py",
        "     Verify:     python tools/gen_api_docs.py --check -->",
        "",
        "# {} API reference".format(package),
        "",
        "{} {}".format(package, version or "(version unknown)"),
        "",
        "Every public module-level function, class (with its public methods,",
        "properties and fields) and constant is listed with the signature exactly",
        "as written and its docstring. Names that start with an underscore are not",
        "part of the API. **Import from** names the module to import a name from:",
        "`{}` alone for the names in `__all__`, otherwise the submodule that".format(
            package),
        "defines it.",
        "",
        "## Index",
        "",
        "| Name | Kind | Import from | Defined in | Summary |",
        "|---|---|---|---|---|",
    ]
    rows = _index_rows(modules, exported, package)
    listed = {name for name, _ in rows}
    for name in (root["all"] if root else []):
        if name == "__version__":
            rows.append((name, "| `__version__` | constant | `{0}` | `{0}` | The release "
                               "version, `{1}`. |".format(package, version)))
        elif name not in listed:
            rows.append((name, "| `{}` | — | `{}` | {} | Not found in the sources. |".format(
                name, package, "`{}`".format(exported[name]) if name in exported else "—")))
    # by name; the row text settles same-named functions from different modules
    rows.sort(key=lambda row: (row[0].lower(), row[0], row[1]))
    out += [row[1] for row in rows]
    for mod in modules:
        if out[-1] != "":
            out.append("")
        _extend(out, [_anchor(mod["name"]), "## `{}`".format(mod["name"]), ""])
        if mod["doc"]:
            _extend(out, [_markdown(mod["doc"]), ""])
        if mod["name"] == package and mod["all"]:
            _extend(out, ["`__all__` ({} names): {}.".format(
                len(mod["all"]), ", ".join("`{}`".format(n) for n in mod["all"])), ""])
        if mod["constants"]:
            out += ["### Constants", ""]
            for name, annotation, value in mod["constants"]:
                cell = "`{}`".format(name)
                if annotation:
                    cell += ": `{}`".format(annotation)
                if value is not None and len(value) <= VALUE_WIDTH:
                    cell += " = `{}`".format(value)
                out.append("- " + cell)
            out.append("")
        functions = [item for item in mod["items"] if item["kind"] != "class"]
        classes = [item for item in mod["items"] if item["kind"] == "class"]
        for title, items in (("Functions", functions), ("Classes", classes)):
            if items:
                out += ["### " + title, ""]
                for item in items:
                    _extend(out, _entry(item, mod["name"], exported, package, 4))
        listed = mod["constants"] or mod["items"] or (mod["name"] == package and mod["all"])
        if not listed:
            out += ["No public functions, classes or constants.", ""]
    return "\n".join(out).rstrip("\n") + "\n"


# ------------------------------------------------------------------------- CLI

def _shown(path: str) -> str:
    """The path as written in messages: relative to the repository when inside it."""
    try:
        return os.path.relpath(path, ROOT).replace(os.sep, "/")
    except ValueError:  # different drive on Windows
        return path


def _stale(path: str, current: str, text: str) -> int:
    old, new = current.split("\n"), text.split("\n")
    line = next((n for n, (a, b) in enumerate(zip(old, new), 1) if a != b),
                min(len(old), len(new)) + 1)
    print("{} is stale: it differs from the sources from line {} on. "
          "Run: python tools/gen_api_docs.py".format(_shown(path), line))
    diff = list(difflib.unified_diff(old, new, fromfile=_shown(path),
                                     tofile=_shown(path) + " (generated)",
                                     lineterm="", n=1))
    for ln in diff[:DIFF_LINES]:
        print(ln)
    if len(diff) > DIFF_LINES:
        print("... ({} more lines)".format(len(diff) - DIFF_LINES))
    return 1


def _safe_output() -> None:
    """Docstrings may hold any character: piped output switches to UTF-8 (the
    lingua franca of pipes), a console keeps its encoding — and neither ever
    crashes. Line breaks are LF on every platform, like the generated file."""
    for stream in (sys.stdout, sys.stderr):
        try:
            encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
            if not stream.isatty() and encoding not in ("utf8", "utf8mb4"):
                stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")
            else:
                stream.reconfigure(errors="replace", newline="\n")
        except (AttributeError, ValueError, OSError):
            pass  # replaced streams (in tests) stay untouched


def main(argv=None) -> int:
    _safe_output()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=DEFAULT_OUT, metavar="FILE",
                        help="where the reference lives (default: docs/api.md)")
    parser.add_argument("--src", default=os.path.join(ROOT, "src"), metavar="DIR",
                        help="directory that holds the package (default: src)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true",
                      help="exit 1 when FILE is missing or out of date; writes nothing")
    mode.add_argument("--stdout", action="store_true",
                      help="print the reference instead of writing it")
    args = parser.parse_args(argv)
    try:
        text = render(args.src)
    except (OSError, SyntaxError, ValueError) as exc:
        print("gen_api_docs: {}".format(exc), file=sys.stderr)
        return 2
    if args.stdout:
        sys.stdout.write(text)
        return 0
    if args.check:
        try:
            with open(args.out, "r", encoding="utf-8") as fh:
                current = fh.read()
        except FileNotFoundError:
            print("{} does not exist. Run: python tools/gen_api_docs.py".format(
                _shown(args.out)))
            return 1
        if current != text:
            return _stale(args.out, current, text)
        print("check ok: {} is up to date ({} lines)".format(
            _shown(args.out), text.count("\n")))
        return 0
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("wrote {} ({} lines)".format(_shown(args.out), text.count("\n")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
