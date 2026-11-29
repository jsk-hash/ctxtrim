"""ctxtrim.completions — generate shell completion scripts (bash/zsh/fish).

Pure stdlib: the scripts are assembled from the live argparse tree, so a new
subcommand or flag automatically appears in generated completions.
"""
from __future__ import annotations

import argparse
from typing import List, Tuple

from .cli import build_parser


def _walk(parser: argparse.ArgumentParser) -> Tuple[List[str], List[str]]:
    """Return (subcommands, options) visible on this parser level."""
    subs: List[str] = []
    opts: List[str] = []
    for action in parser._actions:  # argparse internals; stable for decades
        if isinstance(action, argparse._SubParsersAction):
            subs.extend(sorted(action.choices))
        elif action.option_strings:
            opts.extend(action.option_strings)
    return subs, opts


def _subcommand_options(prog: str) -> List[Tuple[str, List[str]]]:
    """(subcommand, its options) for every subcommand, plus the root."""
    parser = build_parser()
    pairs: List[Tuple[str, List[str]]] = [("", _walk(parser)[1])]
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name in sorted(action.choices):
                pairs.append((name, _walk(action.choices[name])[1]))
    return pairs


def _bash(prog: str) -> str:
    words: List[str] = []
    root_opts = _walk(build_parser())[1]
    sub_names = []
    for sub, opts in _subcommand_options(prog):
        if sub:
            sub_names.append(sub)
            words.append('      {}) COMPREPLY=($(compgen -W "{}" -- "$cur")); return 0 ;;'.format(
                sub, " ".join(opts + ["--help"])))
    tmpl = """# bash completion for {prog}
_{prog}_complete() {{
  local cur prev sub
  cur="${{COMP_WORDS[COMP_CWORD]}}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=($(compgen -W "{subs} {root_opts} --help --version" -- "$cur"))
    return 0
  fi
  prev="${{COMP_WORDS[COMP_CWORD-1]}}"
  case "${{COMP_WORDS[1]}}" in
{words}
  esac
  COMPREPLY=($(compgen -W "--help" -- "$cur"))
  return 0
}}
complete -F _{prog}_complete {prog}
"""
    return tmpl.format(prog=prog, subs=" ".join(sub_names),
                       root_opts=" ".join(root_opts), words="\n".join(words))


def _zsh(prog: str) -> str:
    sub_blocks: List[str] = []
    sub_lines: List[str] = []
    for sub, opts in _subcommand_options(prog):
        if not sub:
            continue
        opt_list = " ".join("{{{},}}".format(o) for o in opts + ["--help"])
        sub_blocks.append("""  {sub})
    _arguments '{opt_list}' && return 0 ;;""".format(sub=sub, opt_list=opt_list))
        sub_lines.append("    '{sub}[ctxtrim {sub}]'".format(sub=sub))
    tmpl = """#compdef {prog}
# zsh completion for {prog}
_{prog}() {{
  local curcontext="$curcontext" state line
  _arguments -C \\
    '(-h --help){{-h,--help}}[show help]' \\
    '(-V --version){{-V,--version}}[show version]' \\
    '1:sub:->subcommand' \\
    '*::arg:->args'
  case $state in
    subcommand)
      _values 'subcommand' \\
{sub_list}
      ;;
    args)
      case $line[1] in
{sub_blocks}
      esac
      ;;
  esac
}}
_{prog} "$@"
"""
    return tmpl.format(prog=prog, sub_list="\n".join(sub_lines),
                       sub_blocks="\n".join(sub_blocks))


def _fish(prog: str) -> str:
    out = ["# fish completion for {0}".format(prog)]
    out.append("complete -c {0} -n \"__fish_use_subcommand\" -a \"{1}\"".format(
        prog, " ".join(sub for sub, _ in _subcommand_options(prog))))
    for sub, opts in _subcommand_options(prog):
        for o in opts + ["--help"]:
            cond = "-n \"__fish_seen_subcommand_from {0}\" ".format(sub) if sub else ""
            out.append("complete -c {0} {1}{2}".format(prog, cond, o))
    out.sort()
    return "\n".join(out) + "\n"


def generate(shell: str, prog: str = "ctxtrim") -> str:
    """Return the completion script for `shell` (bash/zsh/fish)."""
    shells = {"bash": _bash, "zsh": _zsh, "fish": _fish}
    if shell not in shells:
        raise ValueError("unknown shell: {} (expected bash, zsh or fish)".format(shell))
    return shells[shell](prog)


SHELLS = ("bash", "zsh", "fish")


def main(argv: List[str]) -> int:
    """CLI entry for `ctxtrim completions`; returns a process exit code."""
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: ctxtrim completions {bash|zsh|fish}")
        return 0
    shell = argv[0]
    try:
        print(generate(shell))
    except ValueError as exc:
        print("error: {}".format(exc))
        return 3
    return 0
